import { resolveMx, resolveTxt } from 'node:dns/promises';
import ipaddr from 'ipaddr.js';
import { normalizeDomain, type Args } from '../schemas.js';

export interface DnsFixRecord {
  recordType: 'MX' | 'TXT';
  host: string;
  value: string;
  priority: 'high' | 'medium' | 'low';
  reason: string;
}

interface MxRecord {
  exchange: string;
  priority: number;
}

interface DnsQueryResult<T> {
  records: T[];
  error?: string;
}

const NOT_FOUND_CODES = new Set(['ENODATA', 'ENOTFOUND', 'NXDOMAIN', 'NODATA']);

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`DNS query timed out after ${timeoutMs}ms`)), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function safeResolveMx(domain: string, timeoutMs: number): Promise<DnsQueryResult<MxRecord>> {
  try {
    const records = await withTimeout(resolveMx(domain), timeoutMs);
    return { records };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code ?? '';
    if (NOT_FOUND_CODES.has(code)) return { records: [] };
    return { records: [], error: err instanceof Error ? err.message : 'MX lookup failed' };
  }
}

async function safeResolveTxt(domain: string, timeoutMs: number): Promise<DnsQueryResult<string>> {
  try {
    const chunks = await withTimeout(resolveTxt(domain), timeoutMs);
    return { records: chunks.map((parts) => parts.join('')) };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code ?? '';
    if (NOT_FOUND_CODES.has(code)) return { records: [] };
    return { records: [], error: err instanceof Error ? err.message : 'TXT lookup failed' };
  }
}

function detectMailProvider(mxRecords: MxRecord[]): string | null {
  const joined = mxRecords.map((m) => m.exchange.toLowerCase()).join(' ');
  if (/google\.com|googlemail\.com/.test(joined)) return 'Google Workspace';
  if (/protection\.outlook\.com|mail\.eo\.outlook\.com/.test(joined)) return 'Microsoft 365';
  if (/protonmail\.ch/.test(joined)) return 'Proton Mail';
  if (/messagingengine\.com/.test(joined)) return 'Fastmail';
  if (/mx\.cloudflare\.net/.test(joined)) return 'Cloudflare Email Routing';
  if (/zoho\.com|zoho\.eu/.test(joined)) return 'Zoho Mail';
  if (/amazonses\.com/.test(joined)) return 'Amazon SES';
  if (/mailgun\.org/.test(joined)) return 'Mailgun';
  if (/mimecast\.com/.test(joined)) return 'Mimecast';
  if (/pphosted\.com/.test(joined)) return 'Proofpoint';
  return mxRecords.length ? 'Custom / Other' : null;
}

function validateCidr(value: string, expectedKind: 'ipv4' | 'ipv6'): boolean {
  try {
    if (value.includes('/')) {
      const [addr, prefix] = ipaddr.parseCIDR(value);
      return addr.kind() === expectedKind && prefix >= 0;
    }
    const addr = ipaddr.parse(value);
    return addr.kind() === expectedKind;
  } catch {
    return false;
  }
}

interface SpfAnalysis {
  present: boolean;
  recordCount: number;
  record: string | null;
  allQualifier: '-all' | '~all' | '?all' | '+all' | 'missing';
  dnsLookupCount: number;
  exceedsRfc7208Limit: boolean;
  hasDeprecatedPtr: boolean;
  includes: string[];
  syntaxErrors: string[];
  warnings: string[];
}

async function analyzeSpf(
  domain: string,
  rootTxt: string[],
  fetchTxt: (host: string) => Promise<string[]>,
): Promise<SpfAnalysis> {
  const spfRecords = rootTxt.filter((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
  if (spfRecords.length === 0) {
    return {
      present: false,
      recordCount: 0,
      record: null,
      allQualifier: 'missing',
      dnsLookupCount: 0,
      exceedsRfc7208Limit: false,
      hasDeprecatedPtr: false,
      includes: [],
      syntaxErrors: ['No v=spf1 TXT record found'],
      warnings: [],
    };
  }

  const primary = spfRecords[0].trim();
  const syntaxErrors: string[] = [];
  const warnings: string[] = [];
  const includes: string[] = [];
  let hasDeprecatedPtr = false;
  let allQualifier: SpfAnalysis['allQualifier'] = 'missing';
  let dnsLookupCount = 0;

  if (spfRecords.length > 1) {
    syntaxErrors.push(
      `Multiple SPF records found (${spfRecords.length}); RFC 7208 requires at most one v=spf1 record (PermError).`,
    );
  }

  const visited = new Set<string>([domain.toLowerCase()]);

  async function inspectRecord(record: string, depth: number, isPolicyScope: boolean) {
    const tokens = record.trim().split(/\s+/).slice(1);
    for (const token of tokens) {
      if (!token) continue;
      const lower = token.toLowerCase();

      if (lower.startsWith('redirect=')) {
        const target = lower.slice('redirect='.length).replace(/\.+$/, '');
        if (!target) {
          syntaxErrors.push(`Invalid redirect modifier: ${token}`);
          continue;
        }
        dnsLookupCount++;
        includes.push(target);
        if (depth < 10 && dnsLookupCount <= 25 && !visited.has(target)) {
          visited.add(target);
          const nested = await fetchTxt(target);
          const nestedSpf = nested.find((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
          if (nestedSpf) await inspectRecord(nestedSpf, depth + 1, isPolicyScope);
          else warnings.push(`SPF redirect target "${target}" has no v=spf1 record`);
        }
        continue;
      }

      if (lower.startsWith('exp=')) continue;

      const match = /^([+\-~?]?)([a-z0-9]+)(?::([^\s/]+))?(?:\/(\d+(?:\/\/\d+)?))?$/i.exec(token);
      if (!match) {
        if (isPolicyScope) syntaxErrors.push(`Malformed SPF token: "${token}"`);
        continue;
      }
      const qualifier = match[1] || '+';
      const mech = match[2].toLowerCase();
      const value = match[3] ?? '';
      const cidrSuffix = match[4] ? `/${match[4]}` : '';

      switch (mech) {
        case 'all':
          if (isPolicyScope) {
            allQualifier = `${qualifier}all` as SpfAnalysis['allQualifier'];
            if (qualifier === '+') {
              syntaxErrors.push('SPF uses "+all", allowing any server worldwide to spoof your domain');
            } else if (qualifier === '?') {
              warnings.push('SPF uses neutral "?all"; tighten to "~all" or "-all"');
            }
          }
          break;
        case 'include': {
          if (!value) {
            if (isPolicyScope) syntaxErrors.push(`Empty include mechanism: "${token}"`);
            break;
          }
          dnsLookupCount++;
          const target = value.toLowerCase().replace(/\.+$/, '');
          includes.push(target);
          if (depth < 10 && dnsLookupCount <= 25 && !visited.has(target)) {
            visited.add(target);
            const nested = await fetchTxt(target);
            const nestedSpf = nested.find((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
            if (nestedSpf) await inspectRecord(nestedSpf, depth + 1, false);
          }
          break;
        }
        case 'a':
        case 'mx':
        case 'exists':
          dnsLookupCount++;
          break;
        case 'ptr':
          dnsLookupCount++;
          hasDeprecatedPtr = true;
          warnings.push('SPF uses deprecated "ptr" mechanism (discouraged by RFC 7208)');
          break;
        case 'ip4': {
          const full = `${value}${cidrSuffix}`;
          if (!value || !validateCidr(full, 'ipv4')) {
            if (isPolicyScope) syntaxErrors.push(`Invalid ip4 mechanism: "${token}"`);
          }
          break;
        }
        case 'ip6': {
          const full = `${value}${cidrSuffix}`;
          if (!value || !validateCidr(full, 'ipv6')) {
            if (isPolicyScope) syntaxErrors.push(`Invalid ip6 mechanism: "${token}"`);
          }
          break;
        }
        default:
          if (isPolicyScope) syntaxErrors.push(`Unknown SPF mechanism: "${token}"`);
      }
    }
  }

  await inspectRecord(primary, 0, true);

  if (allQualifier === 'missing' && !primary.toLowerCase().includes('redirect=')) {
    warnings.push('SPF lacks a terminal "-all" or "~all" mechanism');
  }

  const exceedsRfc7208Limit = dnsLookupCount > 10;
  if (exceedsRfc7208Limit) {
    syntaxErrors.push(
      `SPF requires ${dnsLookupCount} DNS lookups, exceeding RFC 7208 maximum of 10 (PermError)`,
    );
  }

  return {
    present: true,
    recordCount: spfRecords.length,
    record: primary,
    allQualifier,
    dnsLookupCount,
    exceedsRfc7208Limit,
    hasDeprecatedPtr,
    includes: [...new Set(includes)],
    syntaxErrors,
    warnings,
  };
}

function parseTagList(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    const val = trimmed.slice(eq + 1).trim();
    if (key) tags[key] = val;
  }
  return tags;
}

function analyzeDmarc(records: string[]) {
  const dmarcRecords = records.filter((r) => /^v=DMARC1\b/i.test(r.trim()));
  if (!dmarcRecords.length) {
    return {
      present: false,
      recordCount: 0,
      record: null,
      policy: null as 'none' | 'quarantine' | 'reject' | null,
      subdomainPolicy: null as string | null,
      pct: 100,
      rua: [] as string[],
      ruf: [] as string[],
      errors: ['No v=DMARC1 record found at _dmarc'],
    };
  }

  const primary = dmarcRecords[0].trim();
  const tags = parseTagList(primary);
  const errors: string[] = [];

  if (dmarcRecords.length > 1) {
    errors.push(`Multiple DMARC records found (${dmarcRecords.length}); only one is permitted.`);
  }
  const policyRaw = (tags.p ?? '').toLowerCase();
  const policy =
    policyRaw === 'none' || policyRaw === 'quarantine' || policyRaw === 'reject'
      ? policyRaw
      : null;
  if (!policy) {
    errors.push('Missing or invalid DMARC policy tag (p=none|quarantine|reject)');
  }
  const pct = tags.pct !== undefined ? Number(tags.pct) : 100;
  if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
    errors.push(`Invalid DMARC pct value: ${tags.pct}`);
  }
  const rua = (tags.rua ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const ruf = (tags.ruf ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    present: true,
    recordCount: dmarcRecords.length,
    record: primary,
    policy,
    subdomainPolicy: tags.sp ?? null,
    pct: Number.isFinite(pct) ? pct : 100,
    rua,
    ruf,
    errors,
  };
}

function analyzeMtaSts(records: string[]) {
  const match = records.find((r) => /^v=STSv1\b/i.test(r.trim()));
  if (!match) {
    return { present: false, record: null, id: null, valid: false };
  }
  const tags = parseTagList(match);
  const id = tags.id ?? null;
  const valid = Boolean(id && /^[a-zA-Z0-9]{1,32}$/.test(id));
  return { present: true, record: match.trim(), id, valid };
}

function analyzeTlsRpt(records: string[]) {
  const match = records.find((r) => /^v=TLSRPTv1\b/i.test(r.trim()));
  if (!match) {
    return { present: false, record: null, rua: [] as string[], valid: false };
  }
  const tags = parseTagList(match);
  const rua = (tags.rua ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const valid = rua.some((u) => /^(mailto:|https:)/i.test(u));
  return { present: true, record: match.trim(), rua, valid };
}

function analyzeBimi(records: string[]) {
  const match = records.find((r) => /^v=BIMI1\b/i.test(r.trim()));
  if (!match) {
    return { present: false, record: null, logoUrl: null, authorityUrl: null, valid: false };
  }
  const tags = parseTagList(match);
  const logoUrl = tags.l ?? null;
  const authorityUrl = tags.a ?? null;
  const valid = Boolean(logoUrl && /^https:\/\/.+\.svg(\?.*)?$/i.test(logoUrl));
  return { present: true, record: match.trim(), logoUrl, authorityUrl, valid };
}

function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export async function auditEmailDeliverability(input: Args<'audit_email_deliverability'>) {
  const domain = normalizeDomain(input.domain);
  const mock = input.mockDns;
  const timeoutMs = input.timeoutMs;
  const lookupErrors: Record<string, string> = {};

  let mxRecords: MxRecord[];
  let rootTxt: string[];
  let dmarcTxt: string[];
  let mtaStsTxt: string[];
  let tlsRptTxt: string[];
  let bimiTxt: string[];
  const dkimResults: Record<string, { present: boolean; record: string | null; revoked: boolean }> = {};

  if (mock) {
    mxRecords = [...(mock.mx ?? [])];
    rootTxt = [...(mock.txt ?? [])];
    dmarcTxt = [...(mock.dmarc ?? [])];
    mtaStsTxt = [...(mock.mtaSts ?? [])];
    tlsRptTxt = [...(mock.tlsRpt ?? [])];
    bimiTxt = [...(mock.bimi ?? [])];
    for (const sel of input.dkimSelectors) {
      const recs = mock.dkim?.[sel] ?? [];
      const rec = recs.find((r) => /v=DKIM1|p=/i.test(r)) ?? null;
      const tags = rec ? parseTagList(rec) : {};
      dkimResults[sel] = { present: Boolean(rec), record: rec, revoked: Boolean(rec && tags.p === '') };
    }
  } else {
    const [mxRes, txtRes, dmarcRes, stsRes, rptRes, bimiRes] = await Promise.all([
      safeResolveMx(domain, timeoutMs),
      safeResolveTxt(domain, timeoutMs),
      safeResolveTxt(`_dmarc.${domain}`, timeoutMs),
      safeResolveTxt(`_mta-sts.${domain}`, timeoutMs),
      safeResolveTxt(`_smtp._tls.${domain}`, timeoutMs),
      safeResolveTxt(`default._bimi.${domain}`, timeoutMs),
    ]);
    mxRecords = mxRes.records;
    rootTxt = txtRes.records;
    dmarcTxt = dmarcRes.records;
    mtaStsTxt = stsRes.records;
    tlsRptTxt = rptRes.records;
    bimiTxt = bimiRes.records;
    if (mxRes.error) lookupErrors.mx = mxRes.error;
    if (txtRes.error) lookupErrors.txt = txtRes.error;
    if (dmarcRes.error) lookupErrors.dmarc = dmarcRes.error;
    if (stsRes.error) lookupErrors.mtaSts = stsRes.error;
    if (rptRes.error) lookupErrors.tlsRpt = rptRes.error;
    if (bimiRes.error) lookupErrors.bimi = bimiRes.error;

    if (input.dkimSelectors.length > 0) {
      const dkimLookups = await Promise.all(
        input.dkimSelectors.map(async (sel) => {
          const r = await safeResolveTxt(`${sel}._domainkey.${domain}`, timeoutMs);
          return [sel, r.records] as const;
        }),
      );
      for (const [sel, recs] of dkimLookups) {
        const rec = recs.find((r) => /v=DKIM1|p=/i.test(r)) ?? null;
        const tags = rec ? parseTagList(rec) : {};
        dkimResults[sel] = { present: Boolean(rec), record: rec, revoked: Boolean(rec && tags.p === '') };
      }
    }
  }

  mxRecords.sort((a, b) => a.priority - b.priority);
  const isNullMx =
    mxRecords.length === 1 &&
    mxRecords[0].priority === 0 &&
    (mxRecords[0].exchange === '' || mxRecords[0].exchange === '.');
  const hasValidMx = mxRecords.length > 0 && !isNullMx;
  const provider = hasValidMx ? detectMailProvider(mxRecords) : null;

  const fetchSpfIncludeTxt = async (host: string): Promise<string[]> => {
    if (mock) return mock.spfIncludes?.[host] ?? [];
    const res = await safeResolveTxt(host, Math.min(timeoutMs, 4000));
    return res.records;
  };

  const spf = await analyzeSpf(domain, rootTxt, fetchSpfIncludeTxt);
  const dmarc = analyzeDmarc(dmarcTxt);
  const mtaSts = analyzeMtaSts(mtaStsTxt);
  const tlsRpt = analyzeTlsRpt(tlsRptTxt);
  const bimi = analyzeBimi(bimiTxt);

  const fixRecords: DnsFixRecord[] = [];

  // Scoring (100 total): MX 20, SPF 25, DMARC 30, MTA-STS 10, TLS-RPT 10, BIMI 5
  const mxScore = hasValidMx ? 20 : isNullMx ? 15 : 0;
  if (!hasValidMx && !isNullMx) {
    fixRecords.push({
      recordType: 'MX',
      host: domain,
      value: `10 mail.${domain}`,
      priority: 'high',
      reason: 'No MX records found — domain cannot receive bounce reports or inbound mail (or add null MX "0 ." if intentionally non-mail).',
    });
  }

  let spfScore = 0;
  if (spf.present) {
    if (spf.recordCount === 1) spfScore += 10;
    else spfScore += 2;
    if (!spf.exceedsRfc7208Limit) spfScore += 6;
    if (spf.syntaxErrors.length === 0 && !spf.hasDeprecatedPtr) spfScore += 4;
    if (spf.allQualifier === '-all') spfScore += 5;
    else if (spf.allQualifier === '~all') spfScore += 4;
    else if (spf.allQualifier === '?all') spfScore += 1;
    else if (spf.allQualifier === '+all') spfScore = Math.min(spfScore, 5);
  }
  if (!spf.present) {
    fixRecords.push({
      recordType: 'TXT',
      host: domain,
      value: 'v=spf1 include:_spf.google.com ~all',
      priority: 'high',
      reason: 'Missing SPF record. Replace include with your actual ESP(s) and end with ~all or -all.',
    });
  } else if (spf.recordCount > 1 || spf.exceedsRfc7208Limit || spf.allQualifier === '+all' || spf.allQualifier === 'missing') {
    const baseTokens = spf.includes.slice(0, 5).map((inc) => `include:${inc}`).join(' ');
    fixRecords.push({
      recordType: 'TXT',
      host: domain,
      value: `v=spf1 ${baseTokens ? baseTokens + ' ' : ''}-all`,
      priority: 'high',
      reason: spf.syntaxErrors[0] ?? 'Tighten SPF to a single record with <=10 DNS lookups and -all/~all.',
    });
  }

  let dmarcScore = 0;
  if (dmarc.present) {
    if (dmarc.recordCount === 1 && dmarc.errors.length === 0) dmarcScore += 8;
    else dmarcScore += 3;
    if (dmarc.policy === 'reject') dmarcScore += 14;
    else if (dmarc.policy === 'quarantine') dmarcScore += 10;
    else if (dmarc.policy === 'none') dmarcScore += 4;
    if (dmarc.rua.length > 0) dmarcScore += 5;
    if (dmarc.pct === 100) dmarcScore += 3;
    else if (dmarc.pct >= 50) dmarcScore += 1;
  }
  if (!dmarc.present || dmarc.policy === 'none' || !dmarc.policy) {
    fixRecords.push({
      recordType: 'TXT',
      host: `_dmarc.${domain}`,
      value: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}; pct=100`,
      priority: 'high',
      reason: !dmarc.present
        ? 'Missing DMARC record — required by Google and Yahoo bulk-sender rules.'
        : 'DMARC is in monitor-only mode (p=none); upgrade to p=quarantine or p=reject once aligned.',
    });
  } else if (dmarc.rua.length === 0) {
    fixRecords.push({
      recordType: 'TXT',
      host: `_dmarc.${domain}`,
      value: `v=DMARC1; p=${dmarc.policy}; rua=mailto:dmarc@${domain}; pct=100`,
      priority: 'medium',
      reason: 'Add a rua= mailbox to receive daily DMARC aggregate compliance reports.',
    });
  }

  const mtaStsScore = mtaSts.present && mtaSts.valid ? 10 : mtaSts.present ? 5 : 0;
  if (!mtaSts.present || !mtaSts.valid) {
    fixRecords.push({
      recordType: 'TXT',
      host: `_mta-sts.${domain}`,
      value: 'v=STSv1; id=20260101T000000Z',
      priority: 'medium',
      reason: 'Publish MTA-STS DNS record (alongside https://mta-sts.' + domain + '/.well-known/mta-sts.txt) to enforce TLS on inbound SMTP.',
    });
  }

  const tlsRptScore = tlsRpt.present && tlsRpt.valid ? 10 : tlsRpt.present ? 5 : 0;
  if (!tlsRpt.present || !tlsRpt.valid) {
    fixRecords.push({
      recordType: 'TXT',
      host: `_smtp._tls.${domain}`,
      value: `v=TLSRPTv1; rua=mailto:tlsrpt@${domain}`,
      priority: 'medium',
      reason: 'Publish SMTP TLS Reporting (RFC 8460) to receive TLS negotiation failure diagnostics.',
    });
  }

  const bimiScore = bimi.present && bimi.valid ? 5 : bimi.present ? 2 : 0;
  if (!bimi.present || !bimi.valid) {
    fixRecords.push({
      recordType: 'TXT',
      host: `default._bimi.${domain}`,
      value: `v=BIMI1; l=https://${domain}/brand/logo.svg`,
      priority: 'low',
      reason: 'Optional BIMI record displays your verified brand SVG logo in supporting inboxes (requires DMARC p=quarantine or p=reject).',
    });
  }

  const score = Math.max(
    0,
    Math.min(100, mxScore + spfScore + dmarcScore + mtaStsScore + tlsRptScore + bimiScore),
  );
  const grade = scoreToGrade(score);

  return {
    target: domain,
    domain,
    mode: mock ? 'offline' : 'live',
    score,
    grade,
    scoreBreakdown: {
      mx: { score: mxScore, max: 20 },
      spf: { score: spfScore, max: 25 },
      dmarc: { score: dmarcScore, max: 30 },
      mtaSts: { score: mtaStsScore, max: 10 },
      tlsRpt: { score: tlsRptScore, max: 10 },
      bimi: { score: bimiScore, max: 5 },
    },
    mx: {
      present: hasValidMx,
      isNullMx,
      provider,
      records: mxRecords,
    },
    spf,
    dmarc,
    mtaSts,
    tlsRpt,
    bimi,
    ...(input.dkimSelectors.length ? { dkim: dkimResults } : {}),
    ...(Object.keys(lookupErrors).length ? { lookupErrors } : {}),
    fixRecords,
  };
}
