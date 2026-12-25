import {
  inspectTlsCertificate,
  parseAndValidatePublicUrl,
  safeFetch,
  type TlsInspection,
} from '../network.js';
import { InputError, type Args } from '../schemas.js';

export interface HeaderCheckResult {
  header: string;
  present: boolean;
  value: string | null;
  status: 'pass' | 'warn' | 'fail';
  score: number;
  maxScore: number;
  notes: string[];
}

export interface RemediationItem {
  priority: 'high' | 'medium' | 'low';
  area: 'tls' | 'header';
  item: string;
  issue: string;
  recommendedValue: string;
}

function scoreToGrade(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function normalizeHeaderMap(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = v;
  }
  return out;
}

export async function auditTlsHeaders(input: Args<'audit_tls_headers'>) {
  if (input.url) parseAndValidatePublicUrl(input.url);
  if (input.mockResponse?.url) parseAndValidatePublicUrl(input.mockResponse.url);

  let finalUrl: string;
  let statusCode: number;
  let headers: Record<string, string>;
  let tlsInfo: TlsInspection | null = null;
  let httpToHttpsRedirect = false;

  if (input.mockResponse) {
    finalUrl = input.mockResponse.url ?? input.url ?? 'https://example.com/';
    statusCode = input.mockResponse.statusCode;
    headers = normalizeHeaderMap(input.mockResponse.headers);
    if (input.mockResponse.tls) {
      const t = input.mockResponse.tls;
      const parsedValidTo = t.validTo ? Date.parse(t.validTo) : Number.NaN;
      const daysRemaining =
        t.daysRemaining !== undefined
          ? t.daysRemaining
          : Number.isFinite(parsedValidTo)
            ? Math.floor((parsedValidTo - Date.now()) / 86_400_000)
            : null;
      tlsInfo = {
        protocol: t.protocol ?? null,
        cipher: t.cipher ?? null,
        authorized: t.authorized ?? true,
        authorizationError: t.authorizationError ?? null,
        issuer: t.issuer ?? null,
        subject: t.subject ?? null,
        subjectAltNames: t.subjectAltNames ?? [],
        validFrom: t.validFrom ?? null,
        validTo: t.validTo ?? null,
        daysRemaining,
      };
    }
  } else {
    if (!input.url) throw new InputError('Provide either url or mockResponse');
    const initialProtocol = new URL(input.url).protocol;
    const res = await safeFetch(input.url, {
      method: 'GET',
      timeoutMs: input.timeoutMs,
      readBody: false,
    });
    finalUrl = res.finalUrl;
    statusCode = res.statusCode;
    headers = res.headers;
    const finalProtocol = new URL(finalUrl).protocol;
    httpToHttpsRedirect = initialProtocol === 'http:' && finalProtocol === 'https:';

    if (finalProtocol === 'https:') {
      tlsInfo = await inspectTlsCertificate(finalUrl, input.timeoutMs);
    }
  }

  const isHttps = new URL(finalUrl).protocol === 'https:';
  const remediation: RemediationItem[] = [];
  let gradeCapReason: string | null = null;

  // 1. TLS Audit (40 points)
  let tlsScore = 0;
  const tlsIssues: string[] = [];

  if (!isHttps || !tlsInfo) {
    tlsIssues.push('Site is served over unencrypted HTTP without TLS');
    gradeCapReason = 'Unencrypted HTTP endpoint (no TLS)';
    remediation.push({
      priority: 'high',
      area: 'tls',
      item: 'HTTPS / TLS',
      issue: 'Endpoint does not use HTTPS',
      recommendedValue: 'Provision a TLS certificate (e.g., Let’s Encrypt) and redirect all HTTP traffic (301) to HTTPS.',
    });
  } else {
    if (tlsInfo.authorized) {
      tlsScore += 20;
    } else {
      tlsIssues.push(`TLS certificate not trusted: ${tlsInfo.authorizationError ?? 'verification failed'}`);
      gradeCapReason = `Untrusted TLS certificate (${tlsInfo.authorizationError ?? 'unauthorized'})`;
      remediation.push({
        priority: 'high',
        area: 'tls',
        item: 'TLS Certificate Trust',
        issue: tlsInfo.authorizationError ?? 'Certificate chain or hostname validation failed',
        recommendedValue: 'Install a valid CA-signed certificate matching the domain and serve full intermediate chain.',
      });
    }

    if (tlsInfo.daysRemaining !== null) {
      if (tlsInfo.daysRemaining <= 0) {
        tlsIssues.push(`TLS certificate expired (${tlsInfo.daysRemaining} days remaining)`);
        gradeCapReason = 'Expired TLS certificate';
        remediation.push({
          priority: 'high',
          area: 'tls',
          item: 'TLS Certificate Expiry',
          issue: `Certificate expired on ${tlsInfo.validTo}`,
          recommendedValue: 'Renew TLS certificate immediately and configure automated ACME renewal.',
        });
      } else if (tlsInfo.daysRemaining <= 14) {
        tlsScore += 2;
        tlsIssues.push(`TLS certificate expires critically soon (${tlsInfo.daysRemaining} days)`);
        remediation.push({
          priority: 'high',
          area: 'tls',
          item: 'TLS Certificate Expiry',
          issue: `Certificate expires in ${tlsInfo.daysRemaining} days`,
          recommendedValue: 'Renew certificate immediately and automate renewal at 30 days before expiry.',
        });
      } else if (tlsInfo.daysRemaining <= 30) {
        tlsScore += 6;
        tlsIssues.push(`TLS certificate expires within 30 days (${tlsInfo.daysRemaining} days)`);
        remediation.push({
          priority: 'medium',
          area: 'tls',
          item: 'TLS Certificate Expiry',
          issue: `Certificate expires in ${tlsInfo.daysRemaining} days`,
          recommendedValue: 'Schedule automatic certificate renewal at least 30 days before expiration.',
        });
      } else {
        tlsScore += 10;
      }
    } else {
      tlsScore += 5;
    }

    const proto = (tlsInfo.protocol ?? '').toUpperCase();
    if (proto === 'TLSV1.3') {
      tlsScore += 10;
    } else if (proto === 'TLSV1.2') {
      tlsScore += 8;
      remediation.push({
        priority: 'low',
        area: 'tls',
        item: 'TLS Protocol',
        issue: 'Negotiated TLSv1.2 instead of TLSv1.3',
        recommendedValue: 'Enable TLS 1.3 alongside TLS 1.2 for faster handshakes and modern AEAD ciphers.',
      });
    } else if (proto) {
      tlsIssues.push(`Deprecated TLS protocol negotiated: ${tlsInfo.protocol}`);
      gradeCapReason = gradeCapReason ?? `Deprecated TLS protocol (${tlsInfo.protocol})`;
      remediation.push({
        priority: 'high',
        area: 'tls',
        item: 'TLS Protocol',
        issue: `Insecure legacy protocol ${tlsInfo.protocol}`,
        recommendedValue: 'Disable SSLv3, TLS 1.0, and TLS 1.1; enforce minimum TLS 1.2 with TLS 1.3 enabled.',
      });
    }
  }

  // 2. OWASP Security Headers Audit (60 points — 10 points each for 6 core headers)
  const headerChecks: HeaderCheckResult[] = [];

  // HSTS
  const hsts = headers['strict-transport-security'] ?? null;
  {
    const notes: string[] = [];
    let pts = 0;
    let status: HeaderCheckResult['status'] = 'fail';
    if (!hsts) {
      notes.push('Header missing');
      remediation.push({
        priority: 'high',
        area: 'header',
        item: 'Strict-Transport-Security',
        issue: 'HSTS header is missing',
        recommendedValue: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      });
    } else {
      const maxAgeMatch = /max-age=(\d+)/i.exec(hsts);
      const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
      const hasSubdomains = /includesubdomains/i.test(hsts);
      const hasPreload = /preload/i.test(hsts);
      if (maxAge >= 31536000) {
        pts = hasSubdomains ? 10 : 8;
        status = hasSubdomains ? 'pass' : 'warn';
        if (!hasSubdomains) notes.push('Consider adding includeSubDomains');
        if (hasPreload) notes.push('Preload directive enabled');
      } else if (maxAge >= 15768000) {
        pts = 6;
        status = 'warn';
        notes.push(`max-age=${maxAge} is below recommended 31536000 (1 year)`);
      } else {
        pts = 2;
        status = 'warn';
        notes.push(`max-age=${maxAge} is too short`);
      }
      if (status !== 'pass') {
        remediation.push({
          priority: 'medium',
          area: 'header',
          item: 'Strict-Transport-Security',
          issue: notes.join('; '),
          recommendedValue: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
        });
      }
    }
    headerChecks.push({
      header: 'Strict-Transport-Security',
      present: Boolean(hsts),
      value: hsts,
      status,
      score: pts,
      maxScore: 10,
      notes,
    });
  }

  // CSP
  const csp = headers['content-security-policy'] ?? null;
  const hasCspFrameAncestors = Boolean(csp && /\bframe-ancestors\b/i.test(csp));
  {
    const notes: string[] = [];
    let pts = 0;
    let status: HeaderCheckResult['status'] = 'fail';
    if (!csp) {
      notes.push('Header missing');
      remediation.push({
        priority: 'high',
        area: 'header',
        item: 'Content-Security-Policy',
        issue: 'Content-Security-Policy header is missing',
        recommendedValue:
          "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      });
    } else {
      const hasUnsafeInline = /'unsafe-inline'/i.test(csp);
      const hasUnsafeEval = /'unsafe-eval'/i.test(csp);
      const hasDefaultOrScript = /\b(default-src|script-src)\b/i.test(csp);
      if (!hasDefaultOrScript) notes.push('Missing default-src or script-src directive');
      if (hasUnsafeInline) notes.push("Allows 'unsafe-inline' scripts/styles");
      if (hasUnsafeEval) notes.push("Allows 'unsafe-eval'");

      if (hasDefaultOrScript && !hasUnsafeInline && !hasUnsafeEval) {
        pts = 10;
        status = 'pass';
      } else if (hasDefaultOrScript) {
        pts = 6;
        status = 'warn';
        remediation.push({
          priority: 'medium',
          area: 'header',
          item: 'Content-Security-Policy',
          issue: notes.join('; '),
          recommendedValue:
            "Replace 'unsafe-inline'/'unsafe-eval' with cryptographic nonces or hashes in script-src.",
        });
      } else {
        pts = 4;
        status = 'warn';
        remediation.push({
          priority: 'medium',
          area: 'header',
          item: 'Content-Security-Policy',
          issue: 'CSP lacks default-src/script-src fallback',
          recommendedValue: "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        });
      }
    }
    headerChecks.push({
      header: 'Content-Security-Policy',
      present: Boolean(csp),
      value: csp,
      status,
      score: pts,
      maxScore: 10,
      notes,
    });
  }

  // X-Content-Type-Options
  const xcto = headers['x-content-type-options'] ?? null;
  {
    const pass = xcto?.trim().toLowerCase() === 'nosniff';
    const notes = pass ? [] : [xcto ? `Unexpected value "${xcto}"` : 'Header missing'];
    if (!pass) {
      remediation.push({
        priority: 'medium',
        area: 'header',
        item: 'X-Content-Type-Options',
        issue: notes[0],
        recommendedValue: 'X-Content-Type-Options: nosniff',
      });
    }
    headerChecks.push({
      header: 'X-Content-Type-Options',
      present: Boolean(xcto),
      value: xcto,
      status: pass ? 'pass' : 'fail',
      score: pass ? 10 : 0,
      maxScore: 10,
      notes,
    });
  }

  // X-Frame-Options (or CSP frame-ancestors)
  const xfo = headers['x-frame-options'] ?? null;
  {
    const xfoValid = Boolean(xfo && /^(deny|sameorigin)$/i.test(xfo.trim()));
    let pts = 0;
    let status: HeaderCheckResult['status'] = 'fail';
    const notes: string[] = [];
    if (xfoValid) {
      pts = 10;
      status = 'pass';
    } else if (hasCspFrameAncestors) {
      pts = 10;
      status = 'pass';
      notes.push('Protected via CSP frame-ancestors directive');
    } else {
      notes.push(xfo ? `Weak or deprecated value "${xfo}"` : 'Header missing (and no CSP frame-ancestors)');
      remediation.push({
        priority: 'medium',
        area: 'header',
        item: 'X-Frame-Options',
        issue: notes[0],
        recommendedValue: 'X-Frame-Options: DENY',
      });
    }
    headerChecks.push({
      header: 'X-Frame-Options',
      present: Boolean(xfo),
      value: xfo,
      status,
      score: pts,
      maxScore: 10,
      notes,
    });
  }

  // Referrer-Policy
  const rp = headers['referrer-policy'] ?? null;
  {
    const strongPolicies = new Set([
      'no-referrer',
      'same-origin',
      'strict-origin',
      'strict-origin-when-cross-origin',
    ]);
    const rpLower = rp?.trim().toLowerCase() ?? '';
    const tokens = rpLower.split(',').map((t) => t.trim()).filter(Boolean);
    const effective = tokens[tokens.length - 1] ?? '';
    let pts = 0;
    let status: HeaderCheckResult['status'] = 'fail';
    const notes: string[] = [];

    if (!rp) {
      notes.push('Header missing');
    } else if (strongPolicies.has(effective)) {
      pts = 10;
      status = 'pass';
    } else if (effective === 'unsafe-url') {
      pts = 0;
      status = 'fail';
      notes.push('unsafe-url leaks full URL path and query parameters to third parties');
    } else {
      pts = 5;
      status = 'warn';
      notes.push(`Moderate policy "${effective}"; prefer strict-origin-when-cross-origin or no-referrer`);
    }
    if (status !== 'pass') {
      remediation.push({
        priority: 'low',
        area: 'header',
        item: 'Referrer-Policy',
        issue: notes[0] ?? 'Missing or weak Referrer-Policy',
        recommendedValue: 'Referrer-Policy: strict-origin-when-cross-origin',
      });
    }
    headerChecks.push({
      header: 'Referrer-Policy',
      present: Boolean(rp),
      value: rp,
      status,
      score: pts,
      maxScore: 10,
      notes,
    });
  }

  // Permissions-Policy
  const pp = headers['permissions-policy'] ?? null;
  {
    const pass = Boolean(pp && pp.trim().length >= 5 && pp.includes('='));
    const notes = pass ? [] : [pp ? 'Permissions-Policy syntax appears incomplete' : 'Header missing'];
    if (!pass) {
      remediation.push({
        priority: 'low',
        area: 'header',
        item: 'Permissions-Policy',
        issue: notes[0],
        recommendedValue: 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
      });
    }
    headerChecks.push({
      header: 'Permissions-Policy',
      present: Boolean(pp),
      value: pp,
      status: pass ? 'pass' : 'fail',
      score: pass ? 10 : 0,
      maxScore: 10,
      notes,
    });
  }

  // Info leak observations
  const infoLeakHeaders: Record<string, string> = {};
  if (headers['x-powered-by']) {
    infoLeakHeaders['x-powered-by'] = headers['x-powered-by'];
    remediation.push({
      priority: 'low',
      area: 'header',
      item: 'X-Powered-By',
      issue: `Reveals backend stack ("${headers['x-powered-by']}")`,
      recommendedValue: 'Remove X-Powered-By response header.',
    });
  }
  if (headers['server'] && /\d+\.\d+/.test(headers['server'])) {
    infoLeakHeaders['server'] = headers['server'];
    remediation.push({
      priority: 'low',
      area: 'header',
      item: 'Server',
      issue: `Exposes exact software version ("${headers['server']}")`,
      recommendedValue: 'Strip version numbers from the Server header.',
    });
  }

  const headersScore = headerChecks.reduce((sum, h) => sum + h.score, 0);
  let score = Math.max(0, Math.min(100, tlsScore + headersScore));
  if (gradeCapReason) {
    score = Math.min(score, 55);
  }
  const grade = scoreToGrade(score);

  return {
    target: finalUrl,
    mode: input.mockResponse ? 'offline' : 'live',
    statusCode,
    isHttps,
    httpToHttpsRedirect,
    score,
    grade,
    gradeCapReason,
    scoreBreakdown: {
      tls: { score: tlsScore, max: 40 },
      securityHeaders: { score: headersScore, max: 60 },
    },
    tls: tlsInfo
      ? {
          ...tlsInfo,
          issues: tlsIssues,
        }
      : {
          protocol: null,
          cipher: null,
          authorized: false,
          authorizationError: 'No TLS (HTTP)',
          issuer: null,
          subject: null,
          subjectAltNames: [],
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          issues: tlsIssues,
        },
    headers: headerChecks,
    infoLeakHeaders,
    remediation,
  };
}
