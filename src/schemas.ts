import { z } from 'zod';

export const maxBytes = 5 * 1024 * 1024;
export class InputError extends Error {}

export function checkSize(data: unknown) {
  if (Buffer.byteLength(JSON.stringify(data) ?? '') > maxBytes) {
    throw new InputError('Input exceeds 5 MB');
  }
}

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function normalizeDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!DOMAIN_REGEX.test(cleaned)) {
    throw new InputError('Invalid domain name (provide a valid public domain like example.com)');
  }
  if (/(^|\.)(localhost|local|internal|arpa)$/i.test(cleaned)) {
    throw new InputError('Blocked local or internal domain');
  }
  return cleaned;
}

const urlString = z.string().trim().min(1).max(2048);
const timeoutSchema = (def: number, max = 20000) =>
  z.number().int().min(1000).max(max).default(def);

const mockDnsSchema = z
  .object({
    mx: z
      .array(
        z.object({
          exchange: z.string().max(255),
          priority: z.number().int().min(0).max(65535),
        }),
      )
      .max(50)
      .optional(),
    txt: z.array(z.string().max(4096)).max(100).optional(),
    dmarc: z.array(z.string().max(4096)).max(20).optional(),
    mtaSts: z.array(z.string().max(4096)).max(20).optional(),
    tlsRpt: z.array(z.string().max(4096)).max(20).optional(),
    bimi: z.array(z.string().max(4096)).max(20).optional(),
    spfIncludes: z.record(z.string().max(255), z.array(z.string().max(4096)).max(50)).optional(),
    dkim: z.record(z.string().max(63), z.array(z.string().max(4096)).max(20)).optional(),
  })
  .optional();

const mockTlsSchema = z
  .object({
    protocol: z.string().max(64).optional(),
    cipher: z.string().max(128).optional(),
    authorized: z.boolean().optional(),
    authorizationError: z.string().max(500).optional(),
    issuer: z.string().max(500).optional(),
    subject: z.string().max(500).optional(),
    subjectAltNames: z.array(z.string().max(255)).max(100).optional(),
    validFrom: z.string().max(128).optional(),
    validTo: z.string().max(128).optional(),
    daysRemaining: z.number().int().min(-36500).max(36500).optional(),
  })
  .optional();

const mockResponseSchema = z
  .object({
    url: urlString.optional(),
    statusCode: z.number().int().min(100).max(599).default(200),
    headers: z.record(z.string().max(256), z.string().max(8192)),
    tls: mockTlsSchema,
  })
  .optional();

const mockLinkStatusSchema = z.object({
  status: z.number().int().min(100).max(599).optional(),
  redirectTo: urlString.optional(),
  error: z.enum(['timeout', 'network', 'dns']).optional(),
  latencyMs: z.number().int().min(0).max(60000).optional(),
});

const llmsPageSchema = z.object({
  title: z.string().trim().min(1).max(200),
  url: urlString,
  description: z.string().trim().max(500).optional(),
  section: z.string().trim().max(120).optional(),
});

export const schemas = {
  audit_geo_ai_readiness: z
    .object({
      url: urlString.optional(),
      html: z.string().max(2_000_000).optional(),
      robotsTxt: z.string().max(500_000).optional(),
      llmsTxt: z.string().max(500_000).optional(),
      baseUrl: urlString.optional(),
      timeoutMs: timeoutSchema(10000),
    })
    .refine((d) => Boolean(d.url) || d.html !== undefined, {
      message: 'Provide either url or inline html',
    }),

  audit_email_deliverability: z.object({
    domain: z.string().trim().min(1).max(255),
    dkimSelectors: z
      .array(z.string().trim().regex(/^[a-zA-Z0-9._-]{1,63}$/, 'Invalid DKIM selector'))
      .max(5)
      .default([]),
    timeoutMs: timeoutSchema(8000),
    mockDns: mockDnsSchema,
  }),

  audit_tls_headers: z
    .object({
      url: urlString.optional(),
      timeoutMs: timeoutSchema(10000),
      mockResponse: mockResponseSchema,
    })
    .refine((d) => Boolean(d.url) || Boolean(d.mockResponse), {
      message: 'Provide either url or mockResponse',
    }),

  check_broken_links: z
    .object({
      urls: z.array(urlString).min(1).max(50).optional(),
      html: z.string().max(2_000_000).optional(),
      baseUrl: urlString.optional(),
      includeAssets: z.boolean().default(false),
      concurrency: z.number().int().min(1).max(10).default(5),
      timeoutMs: timeoutSchema(8000, 15000),
      maxRedirects: z.number().int().min(0).max(10).default(5),
      mockStatuses: z.record(urlString, mockLinkStatusSchema).optional(),
    })
    .refine((d) => Boolean(d.urls?.length) || d.html !== undefined, {
      message: 'Provide either urls (max 50) or inline html',
    }),

  generate_llms_txt: z.object({
    siteName: z.string().trim().min(1).max(160),
    summary: z.string().trim().min(1).max(2000),
    details: z.string().trim().max(5000).optional(),
    siteUrl: urlString.optional(),
    pages: z.array(llmsPageSchema).min(1).max(500),
    fileName: z.string().trim().min(1).max(255).default('llms.txt'),
    includeBase64: z.boolean().default(false),
  }),
};

export type Action = keyof typeof schemas;
export type Args<K extends Action> = z.output<(typeof schemas)[K]>;
export const actions = Object.keys(schemas) as Action[];
