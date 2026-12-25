import { InputError, type Args } from '../schemas.js';

export interface LlmsPageInput {
  title: string;
  url: string;
  description?: string;
  section?: string;
}

export interface LlmsFormatInput {
  siteName: string;
  summary: string;
  details?: string;
  siteUrl?: string;
  pages: LlmsPageInput[];
}

function sanitizeLine(text: string): string {
  return text.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
}

function escapeLinkTitle(title: string): string {
  return sanitizeLine(title).replace(/([[\]])/g, '\\$1');
}

function resolvePageUrl(rawUrl: string, siteUrl?: string): string {
  let parsed: URL;
  try {
    parsed = siteUrl ? new URL(rawUrl, siteUrl) : new URL(rawUrl);
  } catch {
    throw new InputError(`Invalid page URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new InputError(`Blocked page URL protocol (${parsed.protocol}) in generate_llms_txt`);
  }
  return parsed.href.replace(/\(/g, '%28').replace(/\)/g, '%29').replace(/\s/g, '%20');
}

export function formatLlmsTxtMarkdown(input: LlmsFormatInput): string {
  if (input.siteUrl) {
    let base: URL;
    try {
      base = new URL(input.siteUrl);
    } catch {
      throw new InputError(`Invalid siteUrl: ${input.siteUrl}`);
    }
    if (base.protocol !== 'http:' && base.protocol !== 'https:') {
      throw new InputError(`Blocked siteUrl protocol: ${base.protocol}`);
    }
  }

  const lines: string[] = [];
  lines.push(`# ${sanitizeLine(input.siteName)}`);
  lines.push('');
  lines.push(`> ${sanitizeLine(input.summary)}`);

  if (input.details?.trim()) {
    lines.push('');
    lines.push(input.details.trim().replace(/\r\n/g, '\n'));
  }

  const sectionOrder: string[] = [];
  const grouped = new Map<string, LlmsPageInput[]>();

  for (const page of input.pages) {
    const section = sanitizeLine(page.section ?? '') || 'Key Pages';
    if (!grouped.has(section)) {
      grouped.set(section, []);
      sectionOrder.push(section);
    }
    grouped.get(section)!.push(page);
  }

  // Per llmstxt.org convention, keep an "Optional" section last if present.
  const orderedSections = [
    ...sectionOrder.filter((s) => s.toLowerCase() !== 'optional'),
    ...sectionOrder.filter((s) => s.toLowerCase() === 'optional'),
  ];

  for (const section of orderedSections) {
    const items = grouped.get(section)!;
    lines.push('');
    lines.push(`## ${section}`);
    lines.push('');
    for (const page of items) {
      const title = escapeLinkTitle(page.title);
      const url = resolvePageUrl(page.url, input.siteUrl);
      const desc = page.description ? sanitizeLine(page.description) : '';
      lines.push(desc ? `- [${title}](${url}): ${desc}` : `- [${title}](${url})`);
    }
  }

  return lines.join('\n') + '\n';
}

export function generateLlmsTxt(input: Args<'generate_llms_txt'>) {
  const content = formatLlmsTxtMarkdown(input);
  const buffer = Buffer.from(content, 'utf8');
  const sections = [
    ...new Set(input.pages.map((p) => sanitizeLine(p.section ?? '') || 'Key Pages')),
  ];

  return {
    buffer,
    target: input.siteUrl ?? input.siteName,
    siteName: sanitizeLine(input.siteName),
    pageCount: input.pages.length,
    sectionCount: sections.length,
    sections,
    content,
  };
}
