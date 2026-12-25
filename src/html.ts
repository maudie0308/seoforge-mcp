import { parse } from 'parse5';

export interface HtmlHeading {
  level: number;
  text: string;
}

export interface HtmlLink {
  href: string;
  text: string;
  tag: 'a' | 'link' | 'img' | 'script';
  rel?: string;
}

export interface ParsedHtml {
  lang: string | null;
  baseHref: string | null;
  title: string | null;
  metaDescription: string | null;
  metaRobots: string | null;
  canonical: string | null;
  openGraph: Record<string, string>;
  twitter: Record<string, string>;
  jsonLdRaw: string[];
  headings: HtmlHeading[];
  landmarks: string[];
  links: HtmlLink[];
  assetLinks: HtmlLink[];
  visibleText: string;
  visibleTextBytes: number;
  wordCount: number;
  htmlBytes: number;
  textToHtmlRatio: number;
  csrShellDetected: boolean;
}

interface AstAttr {
  name: string;
  value: string;
}

interface AstNode {
  nodeName: string;
  tagName?: string;
  attrs?: AstAttr[];
  value?: string;
  childNodes?: AstNode[];
}

const SKIP_TEXT_TAGS = new Set(['script', 'style', 'noscript', 'template', 'svg', 'head']);
const LANDMARK_TAGS = new Set(['main', 'article', 'nav', 'header', 'footer', 'aside']);
const HEADING_TAGS = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
const SPA_ROOT_IDS = new Set(['root', 'app', '__next', '__nuxt', 'svelte', 'gatsby-focus-wrapper']);

function getAttr(node: AstNode, attrName: string): string | undefined {
  return node.attrs?.find((a) => a.name.toLowerCase() === attrName)?.value;
}

function extractText(node: AstNode, skipInvisible = true): string {
  if (node.nodeName === '#text') return node.value ?? '';
  const tag = node.tagName?.toLowerCase();
  if (skipInvisible && tag && SKIP_TEXT_TAGS.has(tag)) return '';
  if (!node.childNodes?.length) return '';
  const parts: string[] = [];
  for (const child of node.childNodes) {
    const t = extractText(child, skipInvisible);
    if (t) parts.push(t);
  }
  return parts.join(' ');
}

function cleanWhitespace(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

export function parseHtmlDocument(html: string): ParsedHtml {
  const doc = parse(html) as unknown as AstNode;

  let lang: string | null = null;
  let baseHref: string | null = null;
  let title: string | null = null;
  let metaDescription: string | null = null;
  let metaRobots: string | null = null;
  let canonical: string | null = null;
  const openGraph: Record<string, string> = {};
  const twitter: Record<string, string> = {};
  const jsonLdRaw: string[] = [];
  const headings: HtmlHeading[] = [];
  const landmarksSet = new Set<string>();
  const links: HtmlLink[] = [];
  const assetLinks: HtmlLink[] = [];
  const visibleParts: string[] = [];
  let hasEmptySpaRoot = false;
  let hasJsRequiredNoscript = false;

  function walk(node: AstNode, insideSkipped: boolean) {
    if (node.nodeName === '#text') {
      if (!insideSkipped && node.value) {
        visibleParts.push(node.value);
      }
      return;
    }

    const tag = node.tagName?.toLowerCase();
    if (tag) {
      if (tag === 'html' && !lang) {
        const l = getAttr(node, 'lang')?.trim();
        if (l) lang = l;
      } else if (tag === 'base' && !baseHref) {
        const href = getAttr(node, 'href')?.trim();
        if (href) baseHref = href;
      } else if (tag === 'title' && title === null) {
        const t = cleanWhitespace(extractText(node, false));
        if (t) title = t;
      } else if (tag === 'meta') {
        const name = getAttr(node, 'name')?.trim().toLowerCase();
        const prop = getAttr(node, 'property')?.trim().toLowerCase();
        const content = getAttr(node, 'content')?.trim();
        if (content) {
          if (name === 'description' && metaDescription === null) metaDescription = content;
          if (name === 'robots') {
            metaRobots = metaRobots ? `${metaRobots}, ${content}` : content;
          }
          if (prop?.startsWith('og:')) openGraph[prop] = content;
          if (name?.startsWith('og:') && !openGraph[name]) openGraph[name] = content;
          if (name?.startsWith('twitter:')) twitter[name] = content;
          if (prop?.startsWith('twitter:') && !twitter[prop]) twitter[prop] = content;
        }
      } else if (tag === 'link') {
        const rel = getAttr(node, 'rel')?.trim().toLowerCase() ?? '';
        const href = getAttr(node, 'href')?.trim();
        if (href) {
          if (rel.split(/\s+/).includes('canonical') && !canonical) {
            canonical = href;
          }
          assetLinks.push({ href, text: '', tag: 'link', rel });
        }
      } else if (tag === 'script') {
        const type = getAttr(node, 'type')?.trim().toLowerCase() ?? '';
        if (type.startsWith('application/ld+json')) {
          const raw = extractText(node, false).trim();
          if (raw) jsonLdRaw.push(raw);
        }
        const src = getAttr(node, 'src')?.trim();
        if (src) assetLinks.push({ href: src, text: '', tag: 'script' });
      } else if (tag === 'img') {
        const src = getAttr(node, 'src')?.trim();
        if (src) assetLinks.push({ href: src, text: getAttr(node, 'alt')?.trim() ?? '', tag: 'img' });
      } else if (tag === 'a') {
        const href = getAttr(node, 'href')?.trim();
        if (href) {
          links.push({
            href,
            text: cleanWhitespace(extractText(node, true)).slice(0, 160),
            tag: 'a',
            rel: getAttr(node, 'rel')?.trim().toLowerCase(),
          });
        }
      } else if (tag === 'noscript') {
        const nsText = cleanWhitespace(extractText(node, false)).toLowerCase();
        if (/enable javascript|requires? javascript|javascript (is )?required/.test(nsText)) {
          hasJsRequiredNoscript = true;
        }
      }

      if (LANDMARK_TAGS.has(tag)) {
        landmarksSet.add(tag);
      }

      if (HEADING_TAGS.has(tag)) {
        const headingText = cleanWhitespace(extractText(node, true));
        if (headingText) {
          headings.push({ level: Number(tag.slice(1)), text: headingText.slice(0, 200) });
        }
      }

      if (tag === 'div' || tag === 'main') {
        const id = getAttr(node, 'id')?.trim().toLowerCase();
        if (id && SPA_ROOT_IDS.has(id)) {
          const inner = cleanWhitespace(extractText(node, true));
          if (!inner) hasEmptySpaRoot = true;
        }
      }
    }

    const nextSkipped = insideSkipped || (tag !== undefined && SKIP_TEXT_TAGS.has(tag));
    if (node.childNodes) {
      for (const child of node.childNodes) {
        walk(child, nextSkipped);
      }
    }
  }

  walk(doc, false);

  const visibleText = cleanWhitespace(visibleParts.join(' '));
  const visibleTextBytes = Buffer.byteLength(visibleText, 'utf8');
  const htmlBytes = Buffer.byteLength(html, 'utf8');
  const words = visibleText ? visibleText.split(/\s+/).filter(Boolean) : [];
  const wordCount = words.length;
  const textToHtmlRatio = htmlBytes > 0 ? Number((visibleTextBytes / htmlBytes).toFixed(4)) : 0;
  const csrShellDetected = (hasEmptySpaRoot && wordCount < 50) || (hasJsRequiredNoscript && wordCount < 30);

  return {
    lang,
    baseHref,
    title,
    metaDescription,
    metaRobots,
    canonical,
    openGraph,
    twitter,
    jsonLdRaw,
    headings,
    landmarks: [...landmarksSet],
    links,
    assetLinks,
    visibleText,
    visibleTextBytes,
    wordCount,
    htmlBytes,
    textToHtmlRatio,
    csrShellDetected,
  };
}
