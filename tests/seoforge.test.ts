import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { Actor } from 'apify';
import { actions, maxBytes, schemas } from '../src/schemas.js';
import { isPublicIp, parseAndValidatePublicUrl, resolvePublicHost } from '../src/network.js';
import { auditGeoAiReadiness, evaluateBotRobots } from '../src/tools/geoAudit.js';
import { auditEmailDeliverability } from '../src/tools/emailAudit.js';
import { auditTlsHeaders } from '../src/tools/tlsHeadersAudit.js';
import { checkBrokenLinks } from '../src/tools/brokenLinks.js';
import { generateLlmsTxt } from '../src/tools/llmsTxt.js';
import { createApp } from '../src/mcp.js';
import { execute } from '../src/execute.js';
import { chargeSuccess, events } from '../src/billing.js';
import { safeName, storeArtifact } from '../src/storage.js';

const GOOD_HTML = `<!doctype html>
<html lang="en">
<head>
  <title>Acme Analytics — AI-Ready Product Intelligence</title>
  <meta name="description" content="Acme Analytics delivers real-time retention metrics, cohort diagnostics, and anomaly alerts for modern SaaS teams.">
  <link rel="canonical" href="https://acme.example/">
  <meta property="og:title" content="Acme Analytics">
  <meta property="og:description" content="Real-time retention intelligence for SaaS teams.">
  <meta property="og:image" content="https://acme.example/og.png">
  <meta property="og:site_name" content="Acme Analytics">
  <script type="application/ld+json">
    {"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Acme Analytics"},{"@type":"SoftwareApplication","name":"Acme Analytics"}]}
  </script>
</head>
<body>
  <main>
    <h1>Product Intelligence Built for AI Search</h1>
    <p>${'Acme Analytics tracks SaaS retention, activation cohorts, net dollar retention, and funnel anomalies in real time. '.repeat(12)}</p>
    <h2>Core Capabilities</h2>
    <p>Deterministic telemetry pipelines give revenue, product, and engineering leaders reliable metrics across every quarterly review.</p>
    <a href="/docs">Documentation</a>
    <a href="/pricing">Pricing</a>
  </main>
</body>
</html>`;

const GOOD_ROBOTS = `
User-agent: *
Allow: /

User-agent: GPTBot
Allow: /

Sitemap: https://acme.example/sitemap.xml
`;

const GOOD_LLMS = `# Acme Analytics

> Real-time retention intelligence for SaaS teams.

## Documentation

- [Quickstart](https://acme.example/docs): Setup guide
- [Pricing](https://acme.example/pricing): Plans
`;

test('Tool 1: audit_geo_ai_readiness scores optimized SSR site and detects GEO gaps', async () => {
  const high = await auditGeoAiReadiness(
    schemas.audit_geo_ai_readiness.parse({
      baseUrl: 'https://acme.example',
      html: GOOD_HTML,
      robotsTxt: GOOD_ROBOTS,
      llmsTxt: GOOD_LLMS,
    }),
  );
  assert.equal(high.mode, 'offline');
  assert.ok(high.score >= 95, `expected score >= 95, got ${high.score}`);
  assert.equal(high.grade, 'A');
  assert.equal(high.aiCrawlers.bots.length, 5);
  assert.ok(high.aiCrawlers.bots.every((b) => b.status === 'allowed'));
  assert.deepEqual(high.aiCrawlers.sitemaps, ['https://acme.example/sitemap.xml']);
  assert.equal(high.llmsTxt.present, true);
  assert.equal(high.llmsTxt.hasH1Title, true);
  assert.equal(high.llmsTxt.hasSummaryBlockquote, true);
  assert.equal(high.llmsTxt.linkCount, 2);
  assert.deepEqual(high.structuredData.schemaTypes.sort(), ['Organization', 'SoftwareApplication']);
  assert.equal(high.headings.hasSingleH1, true);
  assert.equal(high.headings.hasSkippedLevels, false);
  assert.ok(high.ssrContent.wordCount >= 150);
  assert.ok(high.ssrContent.textToHtmlRatio > 0.1);
  assert.match(high.starterLlmsTxt, /^# Acme Analytics\n\n> /);
  assert.match(high.starterLlmsTxt, /https:\/\/acme\.example\/docs/);

  // Poor CSR page with blocked AI crawlers, broken JSON-LD, skipped headings, no llms.txt
  const poor = await auditGeoAiReadiness(
    schemas.audit_geo_ai_readiness.parse({
      baseUrl: 'https://spa.example/app',
      html: `<html><head><meta name="robots" content="noindex, noai"><script type="application/ld+json">{bad json</script></head><body><div id="root"></div><noscript>Please enable JavaScript</noscript><h1>A</h1><h1>B</h1><h3>Skipped</h3></body></html>`,
      robotsTxt: `User-agent: *\nDisallow: /\n\nUser-agent: PerplexityBot\nAllow: /app\n`,
      llmsTxt: '<!doctype html><html><body>Not found</body></html>',
    }),
  );
  assert.ok(poor.score < 30, `expected low score, got ${poor.score}`);
  assert.equal(poor.grade, 'F');
  assert.equal(poor.llmsTxt.present, false);
  assert.equal(poor.structuredData.invalidBlocks, 1);
  assert.equal(poor.headings.hasSingleH1, false);
  assert.equal(poor.headings.hasSkippedLevels, true);
  assert.equal(poor.ssrContent.csrShellDetected, true);
  assert.equal(poor.aiCrawlers.blocksAiViaMeta, true);
  const gpt = poor.aiCrawlers.bots.find((b) => b.bot === 'GPTBot')!;
  const pplx = poor.aiCrawlers.bots.find((b) => b.bot === 'PerplexityBot')!;
  assert.equal(gpt.status, 'blocked');
  assert.equal(pplx.status, 'allowed');
  assert.ok(poor.checklist.some((c) => c.category === 'ai-crawlers'));
  assert.ok(poor.checklist.some((c) => c.category === 'llms-txt'));
  assert.ok(poor.checklist.some((c) => c.category === 'ssr-content'));

  // RFC 9309 longest-match specificity check
  const specRule = evaluateBotRobots(
    'User-agent: ClaudeBot\nDisallow: /private\nAllow: /private/public-guide\n',
    'ClaudeBot',
    '/private/public-guide',
  );
  assert.equal(specRule.status, 'restricted');
  assert.equal(specRule.matchedRule, 'Allow: /private/public-guide');
});

test('Tool 2: audit_email_deliverability checks MX, SPF RFC 7208 lookups, DMARC, MTA-STS, TLS-RPT, BIMI', async () => {
  const perfect = await auditEmailDeliverability(
    schemas.audit_email_deliverability.parse({
      domain: 'Acme.Example.',
      dkimSelectors: ['google', 'old'],
      mockDns: {
        mx: [
          { exchange: 'alt1.aspmx.l.google.com', priority: 5 },
          { exchange: 'aspmx.l.google.com', priority: 1 },
        ],
        txt: ['v=spf1 include:_spf.google.com -all'],
        spfIncludes: {
          '_spf.google.com': ['v=spf1 ip4:209.85.128.0/17 ip6:2001:4860:4000::/36 ~all'],
        },
        dmarc: ['v=DMARC1; p=reject; rua=mailto:dmarc@acme.example; pct=100'],
        mtaSts: ['v=STSv1; id=20260501T000000Z'],
        tlsRpt: ['v=TLSRPTv1; rua=mailto:tlsrpt@acme.example'],
        bimi: ['v=BIMI1; l=https://acme.example/logo.svg'],
        dkim: {
          google: ['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A'],
          old: ['v=DKIM1; p='],
        },
      },
    }),
  );
  assert.equal(perfect.domain, 'acme.example');
  assert.equal(perfect.score, 100);
  assert.equal(perfect.grade, 'A');
  assert.equal(perfect.mx.provider, 'Google Workspace');
  assert.equal(perfect.mx.records[0].priority, 1);
  assert.equal(perfect.spf.dnsLookupCount, 1);
  assert.equal(perfect.spf.exceedsRfc7208Limit, false);
  assert.equal(perfect.fixRecords.length, 0);
  assert.equal(perfect.dkim?.google.present, true);
  assert.equal(perfect.dkim?.old.revoked, true);

  // Broken domain: >10 SPF lookups, duplicate SPF, +all, ptr, invalid ip4, missing MX/DMARC/MTA-STS/TLS-RPT/BIMI
  const broken = await auditEmailDeliverability(
    schemas.audit_email_deliverability.parse({
      domain: 'broken.example',
      mockDns: {
        mx: [],
        txt: [
          'v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example include:j.example ptr ip4:999.999.1.1 +all',
          'v=spf1 -all',
        ],
        spfIncludes: {
          'a.example': ['v=spf1 mx a ~all'],
        },
        dmarc: ['v=DMARC1; p=none'],
      },
    }),
  );
  assert.ok(broken.score < 35, `expected low score, got ${broken.score}`);
  assert.equal(broken.grade, 'F');
  assert.equal(broken.spf.recordCount, 2);
  assert.equal(broken.spf.exceedsRfc7208Limit, true);
  assert.ok(broken.spf.dnsLookupCount > 10);
  assert.equal(broken.spf.hasDeprecatedPtr, true);
  assert.equal(broken.spf.allQualifier, '+all');
  assert.ok(broken.spf.syntaxErrors.some((e) => e.includes('Multiple SPF')));
  assert.ok(broken.spf.syntaxErrors.some((e) => e.includes('Invalid ip4')));
  assert.ok(broken.spf.syntaxErrors.some((e) => e.includes('RFC 7208')));
  assert.ok(broken.fixRecords.some((r) => r.recordType === 'MX'));
  assert.ok(broken.fixRecords.some((r) => r.host === '_dmarc.broken.example'));
  assert.ok(broken.fixRecords.some((r) => r.host === '_mta-sts.broken.example'));
  assert.ok(broken.fixRecords.some((r) => r.host === '_smtp._tls.broken.example'));
  assert.ok(broken.fixRecords.some((r) => r.host === 'default._bimi.broken.example'));

  await assert.rejects(
    auditEmailDeliverability(schemas.audit_email_deliverability.parse({ domain: 'localhost' })),
    /Invalid domain|Blocked/,
  );

  // SPF redirect= inherits target policy
  const redirectedSpf = await auditEmailDeliverability(
    schemas.audit_email_deliverability.parse({
      domain: 'sub.acme.example',
      mockDns: {
        mx: [{ exchange: 'mail.acme.example', priority: 10 }],
        txt: ['v=spf1 redirect=_spf.acme.example'],
        spfIncludes: { '_spf.acme.example': ['v=spf1 ip4:203.0.113.10 -all'] },
        dmarc: ['v=DMARC1; p=reject; rua=mailto:dmarc@acme.example'],
      },
    }),
  );
  assert.equal(redirectedSpf.spf.allQualifier, '-all');
  assert.equal(redirectedSpf.spf.dnsLookupCount, 1);
});

test('Tool 3: audit_tls_headers grades TLS certs & OWASP headers A-F with remediation', async () => {
  const gradeA = await auditTlsHeaders(
    schemas.audit_tls_headers.parse({
      mockResponse: {
        url: 'https://secure.example/',
        statusCode: 200,
        headers: {
          'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
          'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'strict-origin-when-cross-origin',
          'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
        },
        tls: {
          protocol: 'TLSv1.3',
          cipher: 'TLS_AES_256_GCM_SHA384',
          authorized: true,
          issuer: "Let's Encrypt R10",
          subject: 'secure.example',
          validFrom: '2026-01-01T00:00:00Z',
          validTo: '2026-04-01T00:00:00Z',
          daysRemaining: 80,
        },
      },
    }),
  );
  assert.equal(gradeA.score, 100);
  assert.equal(gradeA.grade, 'A');
  assert.equal(gradeA.gradeCapReason, null);
  assert.equal(gradeA.remediation.length, 0);
  // CSP frame-ancestors satisfies X-Frame-Options check
  const xfo = gradeA.headers.find((h) => h.header === 'X-Frame-Options')!;
  assert.equal(xfo.status, 'pass');

  // Expired cert + weak headers + info leaks -> capped at Grade F
  const gradeF = await auditTlsHeaders(
    schemas.audit_tls_headers.parse({
      mockResponse: {
        url: 'https://weak.example/',
        statusCode: 200,
        headers: {
          'Content-Security-Policy': "default-src * 'unsafe-inline' 'unsafe-eval'",
          'Referrer-Policy': 'unsafe-url',
          'X-Powered-By': 'Express 4.18',
          Server: 'nginx/1.18.0',
        },
        tls: {
          protocol: 'TLSv1.1',
          authorized: false,
          authorizationError: 'CERT_HAS_EXPIRED',
          issuer: 'Self-Signed',
          subject: 'weak.example',
          validTo: '2025-01-01T00:00:00Z',
          daysRemaining: -30,
        },
      },
    }),
  );
  assert.equal(gradeF.grade, 'F');
  assert.ok(gradeF.gradeCapReason);
  assert.ok(gradeF.score <= 55);
  assert.equal(gradeF.infoLeakHeaders['x-powered-by'], 'Express 4.18');
  assert.equal(gradeF.infoLeakHeaders['server'], 'nginx/1.18.0');
  assert.ok(gradeF.remediation.some((r) => r.item === 'Strict-Transport-Security'));
  assert.ok(gradeF.remediation.some((r) => r.item === 'TLS Certificate Expiry'));

  // Plain HTTP endpoint without TLS is capped at Grade F
  const plainHttp = await auditTlsHeaders(
    schemas.audit_tls_headers.parse({
      mockResponse: {
        url: 'http://insecure.example/',
        statusCode: 200,
        headers: {
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Referrer-Policy': 'no-referrer',
          'Permissions-Policy': 'camera=()',
        },
      },
    }),
  );
  assert.equal(plainHttp.isHttps, false);
  assert.equal(plainHttp.grade, 'F');
  assert.match(plainHttp.gradeCapReason ?? '', /HTTP/);
});

test('Tool 4: check_broken_links extracts HTML links, tracks redirects, classifies 2xx/3xx/4xx/5xx/timeout/error', async () => {
  const html = `
    <a href="/ok">OK</a>
    <a href="/ok#section">Duplicate with hash</a>
    <a href="/old">Redirected</a>
    <a href="/loop">Loop</a>
    <a href="/missing">404</a>
    <a href="/boom">500</a>
    <a href="/slow">Timeout</a>
    <a href="/nx">DNS Error</a>
    <a href="mailto:hi@acme.example">Email</a>
    <a href="javascript:void(0)">JS</a>
    <a href="#top">Anchor</a>
  `;
  const result = await checkBrokenLinks(
    schemas.check_broken_links.parse({
      baseUrl: 'https://acme.example',
      html,
      concurrency: 3,
      maxRedirects: 2,
      mockStatuses: {
        'https://acme.example/ok': { status: 200, latencyMs: 12 },
        'https://acme.example/old': { status: 301, redirectTo: '/new', latencyMs: 10 },
        'https://acme.example/new': { status: 200, latencyMs: 15 },
        'https://acme.example/loop': { status: 302, redirectTo: '/loop', latencyMs: 5 },
        'https://acme.example/missing': { status: 404, latencyMs: 20 },
        'https://acme.example/boom': { status: 503, latencyMs: 25 },
        'https://acme.example/slow': { error: 'timeout', latencyMs: 8000 },
        'https://acme.example/nx': { error: 'dns', latencyMs: 40 },
      },
    }),
  );
  assert.equal(result.checkedCount, 7);
  assert.equal(result.skippedNonHttpCount, 3);
  assert.equal(result.summary.ok2xx, 2);
  assert.equal(result.summary.redirect3xx, 1);
  assert.equal(result.summary.clientError4xx, 1);
  assert.equal(result.summary.serverError5xx, 1);
  assert.equal(result.summary.timeout, 1);
  assert.equal(result.summary.error, 1);
  assert.equal(result.summary.redirected, 2);
  assert.equal(result.summary.brokenTotal, 4);

  const redirectedItem = result.results.find((r) => r.url === 'https://acme.example/old')!;
  assert.equal(redirectedItem.finalUrl, 'https://acme.example/new');
  assert.equal(redirectedItem.initialStatus, 301);
  assert.equal(redirectedItem.finalStatus, 200);
  assert.equal(redirectedItem.redirectChain.length, 1);

  // Max 50 URLs enforcement
  const fiftyOne = Array.from({ length: 51 }, (_, i) => `https://acme.example/p/${i}`);
  assert.throws(() => schemas.check_broken_links.parse({ urls: fiftyOne }));

  const htmlMany = Array.from({ length: 55 }, (_, i) => `<a href="/p/${i}">${i}</a>`).join('');
  const mocksMany = Object.fromEntries(
    Array.from({ length: 55 }, (_, i) => [`https://acme.example/p/${i}`, { status: 200 }]),
  );
  const capped = await checkBrokenLinks(
    schemas.check_broken_links.parse({
      baseUrl: 'https://acme.example',
      html: htmlMany,
      mockStatuses: mocksMany,
    }),
  );
  assert.equal(capped.checkedCount, 50);
  assert.equal(capped.truncatedCount, 5);
});

test('Tool 5: generate_llms_txt generates spec-compliant Markdown and rejects unsafe protocols', () => {
  const out = generateLlmsTxt(
    schemas.generate_llms_txt.parse({
      siteName: 'SEOForge',
      summary: 'Technical SEO and GEO auditing tools for AI agents.',
      details: 'Pure Node.js with zero browser dependencies.',
      siteUrl: 'https://seoforge.example',
      pages: [
        { title: 'Optional Notes', url: '/notes', description: 'Extra context', section: 'Optional' },
        { title: 'API [v1]', url: '/docs/api(1)', description: 'Endpoint spec', section: 'Docs' },
        { title: 'Home', url: 'https://seoforge.example/', description: 'Overview' },
      ],
    }),
  );
  assert.equal(out.pageCount, 3);
  assert.equal(out.sectionCount, 3);
  assert.match(out.content, /^# SEOForge\n\n> Technical SEO and GEO auditing tools/);
  assert.match(out.content, /\[API \\\[v1\\\]\]\(https:\/\/seoforge\.example\/docs\/api%281%29\): Endpoint spec/);
  // Optional section must appear last per llmstxt.org spec
  assert.ok(out.content.indexOf('## Docs') < out.content.indexOf('## Optional'));

  assert.throws(
    () =>
      generateLlmsTxt(
        schemas.generate_llms_txt.parse({
          siteName: 'Bad',
          summary: 'Bad',
          pages: [{ title: 'XSS', url: 'javascript:alert(1)' }],
        }),
      ),
    /Blocked page URL protocol/,
  );
});

test('Strict SSRF protection blocks loopback, metadata, private IPs, localhost, file://, and DNS rebinding', async (t) => {
  t.mock.method(Actor, 'isAtHome', () => true);
  const charge = t.mock.method(Actor, 'charge', async () => {});

  // IP classifier checks
  for (const blockedIp of [
    '127.0.0.1',
    '127.255.255.254',
    '169.254.169.254',
    '168.63.129.16',
    '10.0.0.1',
    '172.16.0.1',
    '192.168.1.1',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    'fc00::1',
    'fe80::1',
    '2002:c000:0204::1',
  ]) {
    assert.equal(isPublicIp(blockedIp), false, `expected ${blockedIp} to be blocked`);
  }
  assert.equal(isPublicIp('93.184.216.34'), true);
  assert.equal(isPublicIp('2606:2800:220:1:248:1893:25c8:1946'), true);

  // DNS rebinding defense
  await assert.rejects(
    resolvePublicHost(new URL('https://rebind.example/'), async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '169.254.169.254', family: 4 },
    ]),
    /Blocked non-public resolved address/,
  );

  // URL validator & all URL-accepting tools block SSRF probes without charging
  const ssrfUrls = [
    'http://127.0.0.1/',
    'http://127.0.0.1:8080/admin',
    'http://169.254.169.254/latest/meta-data/',
    'http://localhost:3000/',
    'http://sub.localhost/',
    'file:///etc/passwd',
    'http://[::1]/',
    'http://[::ffff:127.0.0.1]/',
    'http://user:pass@example.com/',
  ];

  for (const badUrl of ssrfUrls) {
    assert.throws(() => parseAndValidatePublicUrl(badUrl), /Blocked/);
    await assert.rejects(execute('audit_geo_ai_readiness', { url: badUrl }), /Blocked/);
    await assert.rejects(execute('audit_tls_headers', { url: badUrl }), /Blocked/);
    await assert.rejects(execute('check_broken_links', { urls: [badUrl] }), /Blocked/);
  }

  // Redirect to cloud metadata IP is blocked
  await assert.rejects(
    execute('check_broken_links', {
      urls: ['https://public.example/bounce'],
      mockStatuses: {
        'https://public.example/bounce': {
          status: 302,
          redirectTo: 'http://169.254.169.254/latest/meta-data/',
        },
      },
    }),
    /Blocked/,
  );
  assert.equal(charge.mock.callCount(), 0);
});

test('Apify console prefills validate and execute offline cleanly for all 5 actions', async (t) => {
  t.mock.method(Actor, 'isAtHome', () => false);
  const ui = JSON.parse(await readFile('.actor/input_schema.json', 'utf8'));
  assert.deepEqual(ui.properties.action.enum, actions);
  for (const name of actions) {
    const prefill = ui.properties[name].prefill;
    schemas[name].parse(prefill);
    const result = await execute(name, prefill);
    assert.equal(result.action, name);
  }
});

test('Live HTTP /health, /openapi.json, stateless /mcp, /api/tools/*, and error responses', async (t) => {
  t.mock.method(Actor, 'isAtHome', () => false);
  const charge = t.mock.method(Actor, 'charge', async () => {});
  const server = createApp().listen(0, '127.0.0.1');
  t.after(
    () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        server.closeAllConnections();
      }),
  );
  await once(server, 'listening');
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  // Readiness & /health
  for (const path of ['/', '/health']) {
    const res = await fetch(baseUrl + path, {
      headers: { 'x-apify-container-server-readiness-probe': '1' },
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {
      status: 'ok',
      server: 'seoforge-mcp',
      version: '1.0.0',
      tools: actions,
    });
  }

  // /openapi.json
  const openapiRes = await fetch(baseUrl + '/openapi.json');
  assert.equal(openapiRes.status, 200);
  const openapi = (await openapiRes.json()) as { openapi: string; paths: Record<string, unknown> };
  assert.equal(openapi.openapi, '3.1.0');
  for (const path of ['/health', '/openapi.json', '/mcp', ...actions.map((a) => `/api/tools/${a}`)]) {
    assert.ok(openapi.paths[path], `missing OpenAPI path ${path}`);
  }

  const post = (path: string, body: unknown) =>
    fetch(baseUrl + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify(body),
    });

  async function rpc(id: number, method: string, params: object, expectError = false) {
    const res = await post('/mcp', { jsonrpc: '2.0', id, method, params });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('mcp-session-id'), null);
    const body = (await res.json()) as {
      id: number;
      result?: { isError?: boolean; content?: Array<{ text: string }>; structuredContent?: Record<string, unknown>; serverInfo?: { name: string }; tools?: Array<{ name: string }> };
      error?: unknown;
    };
    assert.equal(body.id, id);
    if (!expectError) {
      assert.ok(
        body.result && !body.result.isError,
        JSON.stringify(body.error ?? body.result?.content ?? null).slice(0, 500),
      );
    }
    return body.result!;
  }

  const init = await rpc(1, 'initialize', {
    protocolVersion: '2025-03-26',
    capabilities: {},
    clientInfo: { name: 'tests', version: '1' },
  });
  assert.equal(init.serverInfo?.name, 'seoforge-mcp');

  const list = await rpc(2, 'tools/list', {});
  assert.deepEqual(
    list.tools?.map((x) => x.name).sort(),
    [...actions].sort(),
  );

  // Parallel MCP tool calls for all 5 tools
  const ui = JSON.parse(await readFile('.actor/input_schema.json', 'utf8'));
  const mcpResults = await Promise.all(
    actions.map((name, idx) =>
      rpc(10 + idx, 'tools/call', { name, arguments: ui.properties[name].prefill }),
    ),
  );
  for (let i = 0; i < actions.length; i++) {
    assert.equal(mcpResults[i].structuredContent?.action, actions[i]);
  }

  // MCP SSRF error returns isError: true
  const ssrfMcp = await rpc(
    99,
    'tools/call',
    { name: 'audit_tls_headers', arguments: { url: 'http://169.254.169.254/latest/meta-data/' } },
    true,
  );
  assert.equal(ssrfMcp.isError, true);
  assert.match(ssrfMcp.content?.[0]?.text ?? '', /Blocked/);

  // GET /mcp SSE, DELETE /mcp, unsupported method 405
  const stream = await fetch(baseUrl + '/mcp', { headers: { Accept: 'text/event-stream' } });
  assert.equal(stream.status, 200);
  await stream.body?.cancel();
  assert.equal((await fetch(baseUrl + '/mcp', { method: 'DELETE' })).status, 200);
  assert.equal((await fetch(baseUrl + '/mcp', { method: 'PUT' })).status, 405);

  // REST /api/tools/* for all 5 tools
  for (const name of actions) {
    const payload =
      name === 'generate_llms_txt'
        ? { ...ui.properties[name].prefill, includeBase64: true }
        : ui.properties[name].prefill;
    const res = await post(`/api/tools/${name}`, payload);
    assert.equal(res.status, 200, `REST failed for ${name}`);
    const data = (await res.json()) as Record<string, unknown>;
    assert.equal(data.action, name);
    if (name === 'generate_llms_txt') {
      assert.ok(typeof data.base64 === 'string');
      assert.match(Buffer.from(data.base64, 'base64').toString('utf8'), /^# Acme Analytics/);
    }
  }

  // Error statuses: 400 validation, 400 SSRF, 400 invalid JSON, 404 unknown tool, 413 >5MB
  assert.equal((await post('/api/tools/audit_geo_ai_readiness', {})).status, 400);
  assert.equal(
    (await post('/api/tools/audit_geo_ai_readiness', { url: 'http://127.0.0.1/' })).status,
    400,
  );
  assert.equal((await post('/api/tools/unknown_tool', {})).status, 404);
  assert.equal(
    (
      await fetch(baseUrl + '/api/tools/audit_geo_ai_readiness', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{bad json',
      })
    ).status,
    400,
  );
  assert.equal(
    (await post('/api/tools/audit_geo_ai_readiness', { html: 'x'.repeat(maxBytes) })).status,
    413,
  );
  assert.equal(charge.mock.callCount(), 0);
});

test('Batch billing order, event names, path sanitization, and non-billable failures', async (t) => {
  t.mock.method(Actor, 'isAtHome', () => true);
  const steps: string[] = [];

  t.mock.method(
    Actor,
    'setValue',
    async (name: string, buffer: Buffer, options: { contentType: string }) => {
      assert.equal(name, 'llms.txt');
      assert.equal(options.contentType, 'text/plain; charset=utf-8');
      assert.ok(buffer.length > 0);
      steps.push('stored');
    },
  );
  t.mock.method(Actor, 'openKeyValueStore', async () => ({
    getPublicUrl: (key: string) => `https://api.apify.com/v2/key-value-stores/test/records/${key}`,
  }));
  const dataset = t.mock.method(Actor, 'pushData', async () => {
    steps.push('dataset');
  });
  const charge = t.mock.method(Actor, 'charge', async ({ eventName }: { eventName: string }) => {
    steps.push(eventName);
  });

  // Path traversal sanitization & empty artifact guard
  assert.equal(safeName('..\\..\\/../llms.txt', 'txt'), 'llms.txt');
  await assert.rejects(storeArtifact(Buffer.alloc(0), 'txt', {}, false), /empty/);
  await chargeSuccess('generate_llms_txt', 0);
  assert.equal(charge.mock.callCount(), 0);

  // Batch success: store -> dataset -> charge
  const llmsInput = {
    siteName: 'SEOForge',
    summary: 'Audit tools',
    fileName: '../../llms.txt',
    pages: [{ title: 'Docs', url: 'https://seoforge.example/docs' }],
  };
  await execute('generate_llms_txt', llmsInput, true);
  assert.deepEqual(steps, ['stored', 'dataset', 'llms-txt-generated']);

  // Batch failure during Actor.pushData must NEVER charge
  dataset.mock.mockImplementationOnce(async () => {
    throw new Error('Dataset write failure');
  });
  await assert.rejects(execute('generate_llms_txt', llmsInput, true), /Dataset write failure/);
  assert.deepEqual(steps, ['stored', 'dataset', 'llms-txt-generated', 'stored']);

  // Validation error in batch must NEVER charge
  await assert.rejects(execute('audit_email_deliverability', { domain: 'not_valid' }, true));
  await assert.rejects(execute('check_broken_links', { urls: ['file:///etc/passwd'] }, true));
  assert.equal(charge.mock.callCount(), 1);

  // Verify all 5 exact billing event names
  charge.mock.resetCalls();
  for (const action of actions) await chargeSuccess(action, 128);
  assert.deepEqual(
    charge.mock.calls.map((c) => c.arguments[0]),
    [
      { eventName: events.audit_geo_ai_readiness, count: 1 },
      { eventName: events.audit_email_deliverability, count: 1 },
      { eventName: events.audit_tls_headers, count: 1 },
      { eventName: events.check_broken_links, count: 1 },
      { eventName: events.generate_llms_txt, count: 1 },
    ],
  );
  assert.deepEqual(Object.values(events), [
    'geo-audited',
    'email-dns-audited',
    'tls-headers-audited',
    'links-checked',
    'llms-txt-generated',
  ]);
});
