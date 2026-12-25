import { parseHtmlDocument } from '../html.js';
import { parseAndValidatePublicUrl, safeFetch, type RedirectHop } from '../network.js';
import { InputError, type Args } from '../schemas.js';

export type LinkCategory = '2xx' | '3xx' | '4xx' | '5xx' | 'timeout' | 'error';

export interface LinkCheckResult {
  url: string;
  finalUrl: string;
  methodUsed: 'HEAD' | 'GET' | 'MOCK';
  initialStatus: number | null;
  finalStatus: number | null;
  category: LinkCategory;
  ok: boolean;
  redirected: boolean;
  redirectChain: RedirectHop[];
  latencyMs: number;
  error?: string;
}

const HEAD_FALLBACK_STATUSES = new Set([400, 403, 405, 501]);

function classifyStatus(status: number): LinkCategory {
  if (status >= 200 && status < 300) return '2xx';
  if (status >= 300 && status < 400) return '3xx';
  if (status >= 400 && status < 500) return '4xx';
  if (status >= 500 && status < 600) return '5xx';
  return 'error';
}

function checkMockUrl(
  rawUrl: string,
  mockStatuses: NonNullable<Args<'check_broken_links'>['mockStatuses']>,
  maxRedirects: number,
  strictSsrf: boolean,
): LinkCheckResult {
  let current = rawUrl;
  try {
    current = parseAndValidatePublicUrl(rawUrl).href;
  } catch (err) {
    if (strictSsrf) throw err;
    return {
      url: rawUrl,
      finalUrl: rawUrl,
      methodUsed: 'MOCK',
      initialStatus: null,
      finalStatus: null,
      category: 'error',
      ok: false,
      redirected: false,
      redirectChain: [],
      latencyMs: 0,
      error: err instanceof Error ? err.message : 'Blocked URL',
    };
  }

  const chain: RedirectHop[] = [];
  let initialStatus: number | null = null;
  let totalLatency = 0;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const entry = mockStatuses[current] ?? mockStatuses[rawUrl];
    if (!entry) {
      return {
        url: rawUrl,
        finalUrl: current,
        methodUsed: 'MOCK',
        initialStatus,
        finalStatus: null,
        category: 'error',
        ok: false,
        redirected: chain.length > 0,
        redirectChain: chain,
        latencyMs: totalLatency,
        error: `No mockStatus entry for ${current}`,
      };
    }

    totalLatency += entry.latencyMs ?? 15;
    if (entry.error === 'timeout') {
      return {
        url: rawUrl,
        finalUrl: current,
        methodUsed: 'MOCK',
        initialStatus,
        finalStatus: null,
        category: 'timeout',
        ok: false,
        redirected: chain.length > 0,
        redirectChain: chain,
        latencyMs: totalLatency,
        error: 'Request timed out',
      };
    }
    if (entry.error) {
      return {
        url: rawUrl,
        finalUrl: current,
        methodUsed: 'MOCK',
        initialStatus,
        finalStatus: null,
        category: 'error',
        ok: false,
        redirected: chain.length > 0,
        redirectChain: chain,
        latencyMs: totalLatency,
        error: entry.error === 'dns' ? 'DNS lookup failed' : 'Network connection failed',
      };
    }

    const status = entry.status ?? 200;
    if (initialStatus === null) initialStatus = status;

    if (status >= 300 && status < 400 && entry.redirectTo && hop < maxRedirects) {
      let nextUrl: string;
      try {
        nextUrl = parseAndValidatePublicUrl(new URL(entry.redirectTo, current).href).href;
      } catch (err) {
        if (strictSsrf) throw err;
        return {
          url: rawUrl,
          finalUrl: current,
          methodUsed: 'MOCK',
          initialStatus,
          finalStatus: status,
          category: 'error',
          ok: false,
          redirected: chain.length > 0,
          redirectChain: chain,
          latencyMs: totalLatency,
          error: err instanceof Error ? err.message : 'Blocked redirect target',
        };
      }
      chain.push({ url: current, status, location: nextUrl });
      current = nextUrl;
      continue;
    }

    const category = classifyStatus(status);
    return {
      url: rawUrl,
      finalUrl: current,
      methodUsed: 'MOCK',
      initialStatus,
      finalStatus: status,
      category,
      ok: category === '2xx',
      redirected: chain.length > 0,
      redirectChain: chain,
      latencyMs: totalLatency,
    };
  }

  return {
    url: rawUrl,
    finalUrl: current,
    methodUsed: 'MOCK',
    initialStatus,
    finalStatus: chain.length ? chain[chain.length - 1].status : 302,
    category: '3xx',
    ok: false,
    redirected: true,
    redirectChain: chain,
    latencyMs: totalLatency,
    error: 'Maximum redirects exceeded',
  };
}

async function checkLiveUrl(
  rawUrl: string,
  timeoutMs: number,
  maxRedirects: number,
  strictSsrf: boolean,
): Promise<LinkCheckResult> {
  try {
    parseAndValidatePublicUrl(rawUrl);
  } catch (err) {
    if (strictSsrf) throw err;
    return {
      url: rawUrl,
      finalUrl: rawUrl,
      methodUsed: 'HEAD',
      initialStatus: null,
      finalStatus: null,
      category: 'error',
      ok: false,
      redirected: false,
      redirectChain: [],
      latencyMs: 0,
      error: err instanceof Error ? err.message : 'Blocked URL',
    };
  }

  const startedAt = Date.now();
  try {
    let methodUsed: 'HEAD' | 'GET' = 'HEAD';
    let res = await safeFetch(rawUrl, {
      method: 'HEAD',
      timeoutMs,
      maxRedirects,
      readBody: false,
    });

    if (HEAD_FALLBACK_STATUSES.has(res.statusCode)) {
      methodUsed = 'GET';
      res = await safeFetch(rawUrl, {
        method: 'GET',
        timeoutMs,
        maxRedirects,
        readBody: false,
      });
    }

    const category = classifyStatus(res.statusCode);
    const initialStatus = res.redirectChain.length ? res.redirectChain[0].status : res.statusCode;

    return {
      url: rawUrl,
      finalUrl: res.finalUrl,
      methodUsed,
      initialStatus,
      finalStatus: res.statusCode,
      category,
      ok: category === '2xx',
      redirected: res.redirectChain.length > 0,
      redirectChain: res.redirectChain,
      latencyMs: res.latencyMs,
    };
  } catch (err) {
    if (err instanceof InputError && strictSsrf) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : 'Request failed';
    const isTimeout = /timed out|timeout|aborted/i.test(msg);
    return {
      url: rawUrl,
      finalUrl: rawUrl,
      methodUsed: 'HEAD',
      initialStatus: null,
      finalStatus: null,
      category: isTimeout ? 'timeout' : 'error',
      ok: false,
      redirected: false,
      redirectChain: [],
      latencyMs: Date.now() - startedAt,
      error: msg,
    };
  }
}

export async function checkBrokenLinks(input: Args<'check_broken_links'>) {
  if (input.baseUrl) parseAndValidatePublicUrl(input.baseUrl);

  const strictSsrf = Boolean(input.urls?.length);
  const targets: string[] = [];
  const seen = new Set<string>();
  let extractedCount = 0;
  let skippedNonHttpCount = 0;
  let truncatedCount = 0;

  if (input.urls?.length) {
    for (const raw of input.urls) {
      const parsed = parseAndValidatePublicUrl(raw);
      if (!seen.has(parsed.href)) {
        seen.add(parsed.href);
        targets.push(parsed.href);
      }
    }
  } else if (input.html !== undefined) {
    const parsedHtml = parseHtmlDocument(input.html);
    const effectiveBase = input.baseUrl ?? parsedHtml.baseHref ?? undefined;
    if (effectiveBase) parseAndValidatePublicUrl(effectiveBase);

    const rawLinks = input.includeAssets
      ? [...parsedHtml.links, ...parsedHtml.assetLinks]
      : parsedHtml.links;

    for (const link of rawLinks) {
      const href = link.href.trim();
      if (!href || /^(mailto:|tel:|sms:|javascript:|data:|blob:|#)/i.test(href)) {
        skippedNonHttpCount++;
        continue;
      }
      let resolved: URL;
      try {
        resolved = effectiveBase ? new URL(href, effectiveBase) : new URL(href);
      } catch {
        skippedNonHttpCount++;
        continue;
      }
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
        skippedNonHttpCount++;
        continue;
      }
      resolved.hash = '';
      if (seen.has(resolved.href)) continue;
      seen.add(resolved.href);
      extractedCount++;
      if (targets.length < 50) {
        targets.push(resolved.href);
      } else {
        truncatedCount++;
      }
    }
  } else {
    throw new InputError('Provide either urls (max 50) or inline html');
  }

  const results: LinkCheckResult[] = new Array(targets.length);
  const workerCount = Math.max(1, Math.min(input.concurrency, targets.length || 1));
  let cursor = 0;

  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (true) {
        const index = cursor++;
        if (index >= targets.length) break;
        const target = targets[index];
        results[index] = input.mockStatuses
          ? checkMockUrl(target, input.mockStatuses, input.maxRedirects, strictSsrf)
          : await checkLiveUrl(target, input.timeoutMs, input.maxRedirects, strictSsrf);
      }
    }),
  );

  const summary = {
    total: results.length,
    ok2xx: 0,
    redirect3xx: 0,
    clientError4xx: 0,
    serverError5xx: 0,
    timeout: 0,
    error: 0,
    brokenTotal: 0,
    redirected: 0,
  };

  for (const r of results) {
    if (r.redirected) summary.redirected++;
    switch (r.category) {
      case '2xx':
        summary.ok2xx++;
        break;
      case '3xx':
        summary.redirect3xx++;
        break;
      case '4xx':
        summary.clientError4xx++;
        summary.brokenTotal++;
        break;
      case '5xx':
        summary.serverError5xx++;
        summary.brokenTotal++;
        break;
      case 'timeout':
        summary.timeout++;
        summary.brokenTotal++;
        break;
      case 'error':
        summary.error++;
        summary.brokenTotal++;
        break;
    }
  }

  const brokenLinks = results.filter((r) => !r.ok);
  const passRatio = summary.total > 0 ? Math.round((summary.ok2xx / summary.total) * 100) : 100;
  const grade: 'A' | 'B' | 'C' | 'D' | 'F' =
    passRatio >= 95 ? 'A' : passRatio >= 85 ? 'B' : passRatio >= 75 ? 'C' : passRatio >= 60 ? 'D' : 'F';

  return {
    target: input.baseUrl ?? targets[0] ?? 'inline-html',
    mode: input.mockStatuses ? 'offline' : 'live',
    score: passRatio,
    grade,
    checkedCount: results.length,
    extractedCount,
    skippedNonHttpCount,
    truncatedCount,
    summary,
    brokenLinks,
    results,
  };
}
