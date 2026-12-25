import { parseHtmlDocument, type ParsedHtml } from '../html.js';
import { parseAndValidatePublicUrl, safeFetch } from '../network.js';
import { InputError, type Args } from '../schemas.js';
import { formatLlmsTxtMarkdown } from './llmsTxt.js';

export const AI_BOTS = [
  'GPTBot',
  'ClaudeBot',
  'PerplexityBot',
  'Google-Extended',
  'OAI-SearchBot',
] as const;

export type AiBotName = (typeof AI_BOTS)[number];

interface RobotsRule {
  allow: boolean;
  pattern: string;
}

interface RobotsGroup {
  agents: string[];
  rules: RobotsRule[];
}

export interface BotAccessResult {
  bot: AiBotName;
  status: 'allowed' | 'blocked' | 'restricted';
  matchedAgent: string | null;
  matchedRule: string | null;
  targetPath: string;
}

export interface GeoFixItem {
  priority: 'high' | 'medium' | 'low';
  category: 'ai-crawlers' | 'llms-txt' | 'structured-data' | 'metadata' | 'headings' | 'ssr-content';
  issue: string;
  recommendation: string;
  snippet?: string;
}

export function parseRobotsTxt(content: string): { groups: RobotsGroup[]; sitemaps: string[] } {
  const groups: RobotsGroup[] = [];
  const sitemaps: string[] = [];
  let current: RobotsGroup | null = null;
  let seenRule = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) {
      if (current && seenRule) {
        current = null;
        seenRule = false;
      }
      continue;
    }
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const field = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();

    if (field === 'sitemap') {
      if (value) sitemaps.push(value);
      continue;
    }
    if (field === 'user-agent') {
      if (!value) continue;
      if (!current || seenRule) {
        current = { agents: [], rules: [] };
        groups.push(current);
        seenRule = false;
      }
      current.agents.push(value.toLowerCase());
      continue;
    }
    if ((field === 'allow' || field === 'disallow') && current) {
      seenRule = true;
      if (field === 'disallow' && value === '') {
        current.rules.push({ allow: true, pattern: '/' });
      } else if (value) {
        current.rules.push({ allow: field === 'allow', pattern: value });
      }
    }
  }
  return { groups, sitemaps };
}

function robotsPatternMatches(pattern: string, path: string): boolean {
  const anchored = pattern.endsWith('$');
  const raw = anchored ? pattern.slice(0, -1) : pattern;
  const escaped = raw
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  const regex = new RegExp(`^${escaped}${anchored ? '$' : ''}`);
  return regex.test(path);
}

export function evaluateBotRobots(
  robotsTxt: string | null,
  bot: AiBotName,
  targetPath: string,
): BotAccessResult {
  if (!robotsTxt || !robotsTxt.trim()) {
    return {
      bot,
      status: 'allowed',
      matchedAgent: null,
      matchedRule: null,
      targetPath,
    };
  }

  const { groups } = parseRobotsTxt(robotsTxt);
  const botLower = bot.toLowerCase();
  const specific = groups.filter((g) => g.agents.includes(botLower));
  const wildcard = groups.filter((g) => g.agents.includes('*'));
  const activeGroups = specific.length ? specific : wildcard;
  const matchedAgent = specific.length ? bot : wildcard.length ? '*' : null;

  if (!activeGroups.length) {
    return { bot, status: 'allowed', matchedAgent: null, matchedRule: null, targetPath };
  }

  const allRules = activeGroups.flatMap((g) => g.rules);
  let best: RobotsRule | null = null;
  let bestLen = -1;

  for (const rule of allRules) {
    if (!robotsPatternMatches(rule.pattern, targetPath)) continue;
    const specificity = rule.pattern.replace(/\*/g, '').length;
    if (
      specificity > bestLen ||
      (specificity === bestLen && rule.allow && best && !best.allow)
    ) {
      best = rule;
      bestLen = specificity;
    }
  }

  if (best && !best.allow) {
    return {
      bot,
      status: 'blocked',
      matchedAgent,
      matchedRule: `Disallow: ${best.pattern}`,
      targetPath,
    };
  }

  const hasOtherDisallow = allRules.some((r) => !r.allow && r.pattern !== '/');
  return {
    bot,
    status: hasOtherDisallow ? 'restricted' : 'allowed',
    matchedAgent,
    matchedRule: best ? `Allow: ${best.pattern}` : null,
    targetPath,
  };
}

function analyzeLlmsTxt(content: string | null) {
  if (!content || !content.trim()) {
    return {
      present: false,
      sizeBytes: 0,
      hasH1Title: false,
      hasSummaryBlockquote: false,
      sectionCount: 0,
      linkCount: 0,
      warnings: ['No /llms.txt file found'],
    };
  }

  const trimmed = content.trim();
  const isHtmlSoft404 = /^<!doctype\s+html|^<html\b/i.test(trimmed);
  if (isHtmlSoft404) {
    return {
      present: false,
      sizeBytes: Buffer.byteLength(content, 'utf8'),
      hasH1Title: false,
      hasSummaryBlockquote: false,
      sectionCount: 0,
      linkCount: 0,
      warnings: ['/llms.txt returned an HTML page (likely a soft 404)'],
    };
  }

  const lines = content.split(/\r?\n/);
  const hasH1Title = lines.some((l) => /^#\s+\S/.test(l));
  const hasSummaryBlockquote = lines.some((l) => /^>\s+\S/.test(l));
  const sectionCount = lines.filter((l) => /^##\s+\S/.test(l)).length;
  const linkMatches = content.match(/\[[^\]]+\]\(https?:\/\/[^)\s]+\)/g) ?? [];
  const warnings: string[] = [];

  if (!hasH1Title) warnings.push('Missing top-level "# Site Name" H1 heading');
  if (!hasSummaryBlockquote) warnings.push('Missing "> Summary" blockquote below the H1 heading');
  if (linkMatches.length === 0) warnings.push('No Markdown links ([Title](https://...)) listed');

  return {
    present: true,
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    hasH1Title,
    hasSummaryBlockquote,
    sectionCount,
    linkCount: linkMatches.length,
    warnings,
  };
}

function extractJsonLd(rawBlocks: string[]) {
  const schemaTypes = new Set<string>();
  const parseErrors: string[] = [];
  let validCount = 0;

  function collectTypes(node: unknown) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) collectTypes(item);
      return;
    }
    const obj = node as Record<string, unknown>;
    const typeVal = obj['@type'];
    if (typeof typeVal === 'string' && typeVal.trim()) {
      schemaTypes.add(typeVal.trim());
    } else if (Array.isArray(typeVal)) {
      for (const t of typeVal) {
        if (typeof t === 'string' && t.trim()) schemaTypes.add(t.trim());
      }
    }
    if (Array.isArray(obj['@graph'])) {
      collectTypes(obj['@graph']);
    }
  }

  for (let i = 0; i < rawBlocks.length; i++) {
    try {
      const parsed = JSON.parse(rawBlocks[i]);
      validCount++;
      collectTypes(parsed);
    } catch (err) {
      parseErrors.push(
        `JSON-LD block #${i + 1} invalid: ${err instanceof Error ? err.message : 'parse error'}`,
      );
    }
  }

  return {
    totalBlocks: rawBlocks.length,
    validBlocks: validCount,
    invalidBlocks: parseErrors.length,
    schemaTypes: [...schemaTypes],
    parseErrors,
  };
}

function analyzeHeadings(parsed: ParsedHtml) {
  const counts: Record<string, number> = { h1: 0, h2: 0, h3: 0, h4: 0, h5: 0, h6: 0 };
  let skippedLevels = false;
  let prevLevel = 0;

  for (const h of parsed.headings) {
    counts[`h${h.level}`] = (counts[`h${h.level}`] ?? 0) + 1;
    if (prevLevel > 0 && h.level > prevLevel + 1) {
      skippedLevels = true;
    }
    prevLevel = h.level;
  }

  return {
    counts,
    total: parsed.headings.length,
    hasSingleH1: counts.h1 === 1,
    hasSkippedLevels: skippedLevels,
    outline: parsed.headings.slice(0, 30),
    landmarks: parsed.landmarks,
  };
}

function buildStarterLlmsTxt(parsed: ParsedHtml, effectiveBaseUrl: string): string {
  const originUrl = new URL(effectiveBaseUrl);
  const siteName =
    parsed.openGraph['og:site_name'] ||
    parsed.title?.split(/\s[|—–-]\s/)[0]?.trim() ||
    originUrl.hostname;
  const summary =
    parsed.metaDescription ||
    parsed.openGraph['og:description'] ||
    `Official documentation and key resources for ${siteName}.`;

  const seen = new Set<string>();
  const pages: Array<{ title: string; url: string; description?: string; section?: string }> = [];

  for (const link of parsed.links) {
    if (pages.length >= 12) break;
    if (/^(mailto:|tel:|javascript:|data:|#)/i.test(link.href)) continue;
    let resolved: URL;
    try {
      resolved = new URL(link.href, effectiveBaseUrl);
    } catch {
      continue;
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
    if (resolved.origin !== originUrl.origin) continue;
    resolved.hash = '';
    const href = resolved.href;
    if (seen.has(href)) continue;
    seen.add(href);
    const label =
      link.text ||
      resolved.pathname
        .split('/')
        .filter(Boolean)
        .pop()
        ?.replace(/[-_]+/g, ' ') ||
      'Home';
    pages.push({
      title: label.slice(0, 120),
      url: href,
      section: 'Key Pages',
    });
  }

  if (pages.length === 0) {
    pages.push({
      title: siteName,
      url: originUrl.href,
      description: summary.slice(0, 200),
      section: 'Key Pages',
    });
  }

  return formatLlmsTxtMarkdown({
    siteName,
    summary,
    pages,
  });
}

function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export async function auditGeoAiReadiness(input: Args<'audit_geo_ai_readiness'>) {
  if (input.url) parseAndValidatePublicUrl(input.url);
  if (input.baseUrl) parseAndValidatePublicUrl(input.baseUrl);

  let html = input.html;
  let robotsTxt: string | null = input.robotsTxt ?? null;
  let llmsTxt: string | null = input.llmsTxt ?? null;
  let effectiveUrl = input.url ?? input.baseUrl ?? 'https://example.com/';
  let fetchedStatusCode: number | null = null;
  let robotsStatusCode: number | null = null;
  let llmsStatusCode: number | null = null;

  if (html === undefined) {
    if (!input.url) throw new InputError('Provide either url or inline html');
    const pageRes = await safeFetch(input.url, { timeoutMs: input.timeoutMs });
    html = pageRes.body;
    effectiveUrl = pageRes.finalUrl;
    fetchedStatusCode = pageRes.statusCode;

    const origin = new URL(effectiveUrl).origin;
    const [robotsRes, llmsRes] = await Promise.all([
      robotsTxt === null
        ? safeFetch(`${origin}/robots.txt`, {
            timeoutMs: Math.min(input.timeoutMs, 6000),
            maxBytes: 512 * 1024,
          }).catch((err) => {
            if (err instanceof InputError) throw err;
            return null;
          })
        : Promise.resolve(null),
      llmsTxt === null
        ? safeFetch(`${origin}/llms.txt`, {
            timeoutMs: Math.min(input.timeoutMs, 6000),
            maxBytes: 512 * 1024,
          }).catch((err) => {
            if (err instanceof InputError) throw err;
            return null;
          })
        : Promise.resolve(null),
    ]);

    if (robotsRes) {
      robotsStatusCode = robotsRes.statusCode;
      if (robotsRes.statusCode >= 200 && robotsRes.statusCode < 300) {
        robotsTxt = robotsRes.body;
      }
    }
    if (llmsRes) {
      llmsStatusCode = llmsRes.statusCode;
      if (
        llmsRes.statusCode >= 200 &&
        llmsRes.statusCode < 300 &&
        !(llmsRes.headers['content-type'] ?? '').toLowerCase().includes('text/html')
      ) {
        llmsTxt = llmsRes.body;
      }
    }
  }

  const parsedUrl = new URL(effectiveUrl);
  const targetPath = parsedUrl.pathname || '/';
  const parsed = parseHtmlDocument(html);
  const robotsParsed = robotsTxt ? parseRobotsTxt(robotsTxt) : { groups: [], sitemaps: [] };
  const botAccess = AI_BOTS.map((bot) => evaluateBotRobots(robotsTxt, bot, targetPath));
  const llmsReport = analyzeLlmsTxt(llmsTxt);
  const jsonLd = extractJsonLd(parsed.jsonLdRaw);
  const headings = analyzeHeadings(parsed);

  const metaRobotsLower = (parsed.metaRobots ?? '').toLowerCase();
  const blocksAiViaMeta = /\b(noindex|noai|noimageai)\b/.test(metaRobotsLower);

  const checklist: GeoFixItem[] = [];

  // 1. AI Crawler Access (25 pts)
  let crawlerScore = 0;
  const blockedBots = botAccess.filter((b) => b.status === 'blocked');
  for (const b of botAccess) {
    if (b.status === 'allowed') crawlerScore += 5;
    else if (b.status === 'restricted') crawlerScore += 4;
  }
  if (blocksAiViaMeta) {
    crawlerScore = Math.min(crawlerScore, 5);
    checklist.push({
      priority: 'high',
      category: 'ai-crawlers',
      issue: `Meta robots directive ("${parsed.metaRobots}") restricts indexing or AI training/search`,
      recommendation: 'Remove noindex/noai directives on public pages you want surfaced in AI answers.',
    });
  }
  if (blockedBots.length > 0) {
    const names = blockedBots.map((b) => b.bot).join(', ');
    checklist.push({
      priority: 'high',
      category: 'ai-crawlers',
      issue: `robots.txt blocks AI crawlers: ${names}`,
      recommendation:
        'Allow AI search bots (especially OAI-SearchBot, PerplexityBot, ClaudeBot, GPTBot) on public marketing/docs paths.',
      snippet: blockedBots.map((b) => `User-agent: ${b.bot}\nAllow: /`).join('\n\n'),
    });
  }

  // 2. /llms.txt Presence & Spec Quality (20 pts)
  let llmsScore = 0;
  if (llmsReport.present) {
    llmsScore += 10;
    if (llmsReport.hasH1Title) llmsScore += 4;
    if (llmsReport.hasSummaryBlockquote) llmsScore += 3;
    if (llmsReport.linkCount > 0 && llmsReport.sectionCount > 0) llmsScore += 3;
    else if (llmsReport.linkCount > 0) llmsScore += 2;
    if (llmsReport.warnings.length > 0) {
      checklist.push({
        priority: 'medium',
        category: 'llms-txt',
        issue: `/llms.txt has formatting issues: ${llmsReport.warnings.join('; ')}`,
        recommendation:
          'Follow the llmstxt.org specification: H1 title, blockquote summary, H2 sections, and Markdown links with descriptions.',
      });
    }
  } else {
    checklist.push({
      priority: 'high',
      category: 'llms-txt',
      issue: 'Missing /llms.txt file at site root',
      recommendation:
        'Deploy the generated starter /llms.txt at the domain root so LLMs can discover canonical docs, pricing, and key URLs.',
    });
  }

  // 3. Structured Data / JSON-LD (15 pts)
  let schemaScore = 0;
  const highValueTypes = new Set([
    'Organization',
    'WebSite',
    'Article',
    'BlogPosting',
    'FAQPage',
    'Product',
    'SoftwareApplication',
    'HowTo',
    'TechArticle',
    'WebPage',
  ]);
  if (jsonLd.validBlocks > 0) {
    schemaScore += 10;
    if (jsonLd.schemaTypes.some((t) => highValueTypes.has(t))) {
      schemaScore += 5;
    } else {
      schemaScore += 2;
    }
  } else {
    checklist.push({
      priority: 'high',
      category: 'structured-data',
      issue: 'No valid JSON-LD Schema.org structured data detected',
      recommendation:
        'Embed JSON-LD markup (Organization, WebSite, SoftwareApplication, Article, or FAQPage) to improve entity grounding.',
      snippet: JSON.stringify(
        {
          '@context': 'https://schema.org',
          '@type': 'Organization',
          name: parsed.title ?? parsedUrl.hostname,
          url: parsedUrl.origin,
        },
        null,
        2,
      ),
    });
  }
  if (jsonLd.invalidBlocks > 0) {
    schemaScore = Math.max(0, schemaScore - 4);
    checklist.push({
      priority: 'medium',
      category: 'structured-data',
      issue: `${jsonLd.invalidBlocks} JSON-LD script block(s) failed JSON parsing`,
      recommendation: 'Fix syntax errors in <script type="application/ld+json"> blocks.',
    });
  }

  // 4. Metadata & OpenGraph (15 pts)
  let metadataScore = 0;
  if (parsed.title) {
    metadataScore += 3;
    if (parsed.title.length >= 20 && parsed.title.length <= 70) metadataScore += 1;
  } else {
    checklist.push({
      priority: 'high',
      category: 'metadata',
      issue: 'Missing <title> tag',
      recommendation: 'Add a concise, descriptive 30-60 character <title> tag.',
    });
  }
  if (parsed.metaDescription) {
    metadataScore += 3;
    if (parsed.metaDescription.length >= 50 && parsed.metaDescription.length <= 170) metadataScore += 1;
  } else {
    checklist.push({
      priority: 'medium',
      category: 'metadata',
      issue: 'Missing <meta name="description"> tag',
      recommendation: 'Add a factual 70-160 character meta description summarizing page value.',
    });
  }
  if (parsed.canonical) {
    metadataScore += 2;
  } else {
    checklist.push({
      priority: 'low',
      category: 'metadata',
      issue: 'Missing <link rel="canonical"> tag',
      recommendation: 'Declare a canonical URL to prevent duplicate-page dilution in AI citations.',
    });
  }
  if (parsed.lang) metadataScore += 1;
  const ogCore = ['og:title', 'og:description', 'og:image'].filter((k) => Boolean(parsed.openGraph[k]));
  metadataScore += Math.round((ogCore.length / 3) * 4);
  if (ogCore.length < 3) {
    checklist.push({
      priority: 'low',
      category: 'metadata',
      issue: `Incomplete OpenGraph tags (present: ${ogCore.length}/3 core tags)`,
      recommendation: 'Include og:title, og:description, and og:image for rich previews and AI card extraction.',
    });
  }

  // 5. Heading Hierarchy & Landmarks (10 pts)
  let headingScore = 0;
  if (headings.hasSingleH1) {
    headingScore += 4;
  } else {
    checklist.push({
      priority: 'medium',
      category: 'headings',
      issue:
        headings.counts.h1 === 0
          ? 'Missing <h1> heading'
          : `Multiple <h1> headings found (${headings.counts.h1})`,
      recommendation: 'Use exactly one descriptive <h1> heading representing the primary page topic.',
    });
  }
  if (headings.counts.h2 > 0) headingScore += 2;
  if (!headings.hasSkippedLevels && headings.total > 0) {
    headingScore += 2;
  } else if (headings.hasSkippedLevels) {
    checklist.push({
      priority: 'low',
      category: 'headings',
      issue: 'Heading hierarchy skips levels (e.g., H1 directly to H3)',
      recommendation: 'Nest headings sequentially (H1 -> H2 -> H3) so AI chunkers map sections accurately.',
    });
  }
  if (headings.landmarks.includes('main') || headings.landmarks.includes('article')) {
    headingScore += 2;
  } else {
    checklist.push({
      priority: 'low',
      category: 'headings',
      issue: 'Missing semantic <main> or <article> landmark',
      recommendation: 'Wrap primary content in <main> or <article> to separate core copy from navigation boilerplate.',
    });
  }

  // 6. SSR Content & Text-to-HTML Ratio (15 pts)
  let ssrScore = 0;
  if (parsed.wordCount >= 150) ssrScore += 6;
  else if (parsed.wordCount >= 50) ssrScore += 4;
  else if (parsed.wordCount >= 20) ssrScore += 2;
  else {
    checklist.push({
      priority: 'high',
      category: 'ssr-content',
      issue: `Very low server-rendered text (${parsed.wordCount} words)`,
      recommendation:
        'Ensure core copy is server-side rendered (SSR/SSG) rather than hydrated client-side only; most AI crawlers do not execute JS.',
    });
  }

  if (parsed.textToHtmlRatio >= 0.1) ssrScore += 6;
  else if (parsed.textToHtmlRatio >= 0.05) ssrScore += 4;
  else if (parsed.textToHtmlRatio >= 0.02) ssrScore += 2;
  else {
    checklist.push({
      priority: 'medium',
      category: 'ssr-content',
      issue: `Low text-to-HTML ratio (${(parsed.textToHtmlRatio * 100).toFixed(2)}%)`,
      recommendation: 'Reduce inline script/style bloat and expose concise factual copy in initial HTML.',
    });
  }

  if (!parsed.csrShellDetected) {
    ssrScore += 3;
  } else {
    checklist.push({
      priority: 'high',
      category: 'ssr-content',
      issue: 'Client-side SPA shell detected (empty root container or JS-required noscript)',
      recommendation: 'Enable SSR or static pre-rendering for public routes crawled by AI search bots.',
    });
  }

  const score = Math.max(
    0,
    Math.min(100, crawlerScore + llmsScore + schemaScore + metadataScore + headingScore + ssrScore),
  );
  const grade = scoreToGrade(score);
  const starterLlmsTxt = buildStarterLlmsTxt(parsed, effectiveUrl);

  return {
    target: effectiveUrl,
    mode: input.html !== undefined ? 'offline' : 'live',
    score,
    grade,
    scoreBreakdown: {
      aiCrawlers: { score: crawlerScore, max: 25 },
      llmsTxt: { score: llmsScore, max: 20 },
      structuredData: { score: schemaScore, max: 15 },
      metadata: { score: metadataScore, max: 15 },
      headings: { score: headingScore, max: 10 },
      ssrContent: { score: ssrScore, max: 15 },
    },
    httpStatus: {
      page: fetchedStatusCode,
      robotsTxt: robotsStatusCode,
      llmsTxt: llmsStatusCode,
    },
    aiCrawlers: {
      robotsTxtPresent: Boolean(robotsTxt && robotsTxt.trim()),
      metaRobots: parsed.metaRobots,
      blocksAiViaMeta,
      sitemaps: robotsParsed.sitemaps,
      bots: botAccess,
    },
    llmsTxt: llmsReport,
    structuredData: jsonLd,
    metadata: {
      lang: parsed.lang,
      title: parsed.title,
      titleLength: parsed.title?.length ?? 0,
      metaDescription: parsed.metaDescription,
      metaDescriptionLength: parsed.metaDescription?.length ?? 0,
      canonical: parsed.canonical,
      openGraph: parsed.openGraph,
      twitter: parsed.twitter,
    },
    headings,
    ssrContent: {
      htmlBytes: parsed.htmlBytes,
      visibleTextBytes: parsed.visibleTextBytes,
      wordCount: parsed.wordCount,
      textToHtmlRatio: parsed.textToHtmlRatio,
      csrShellDetected: parsed.csrShellDetected,
    },
    checklist,
    starterLlmsTxt,
  };
}
