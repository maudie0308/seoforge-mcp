import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import tls from 'node:tls';
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib';
import ipaddr from 'ipaddr.js';
import { InputError } from './schemas.js';

const USER_AGENT = 'SEOForge-MCP/1.0 (+https://apify.com/juicy_attic/seoforge-mcp)';
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export interface RedirectHop {
  url: string;
  status: number;
  location: string;
}

export interface SafeFetchOptions {
  method?: 'GET' | 'HEAD';
  timeoutMs?: number;
  maxRedirects?: number;
  maxBytes?: number;
  readBody?: boolean;
  headers?: Record<string, string>;
}

export interface SafeFetchResult {
  url: string;
  finalUrl: string;
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  bodyBytes: number;
  redirectChain: RedirectHop[];
  latencyMs: number;
}

export interface TlsInspection {
  protocol: string | null;
  cipher: string | null;
  authorized: boolean;
  authorizationError: string | null;
  issuer: string | null;
  subject: string | null;
  subjectAltNames: string[];
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
}

export type DnsLookupFn = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = async (hostname) => {
  const results = await lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

export function isPublicIp(address: string): boolean {
  try {
    const cleaned = address.replace(/^\[|\]$/g, '').split('%')[0];
    const ip = ipaddr.process(cleaned);
    if (ip.range() !== 'unicast') return false;
    if (ip.kind() === 'ipv6') {
      const [first, second] = (ip as ipaddr.IPv6).parts;
      // Restrict IPv6 to global unicast (2000::/3), excluding 6to4 (2002::/16) and IETF assignments (2001:0000::/23).
      return (first & 0xe000) === 0x2000 && first !== 0x2002 && !(first === 0x2001 && second < 0x200);
    }
    // Block Azure Wireserver / IMDS endpoint.
    return ip.toString() !== '168.63.129.16';
  } catch {
    return false;
  }
}

export function parseAndValidatePublicUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new InputError(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new InputError(`Blocked URL protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new InputError('Blocked URL containing embedded credentials');
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const normalizedHost = host.replace(/\.+$/, '');
  if (!normalizedHost) {
    throw new InputError('Blocked empty hostname');
  }
  if (/(^|\.)(localhost|local|internal|arpa)$/i.test(normalizedHost)) {
    throw new InputError(`Blocked private or local hostname: ${host}`);
  }
  if (isIP(normalizedHost) && !isPublicIp(normalizedHost)) {
    throw new InputError(`Blocked non-public IP address: ${host}`);
  }
  return parsed;
}

export async function resolvePublicHost(
  url: URL,
  dnsLookup: DnsLookupFn = defaultDnsLookup,
): Promise<{ host: string; address: string; family: number }> {
  parseAndValidatePublicUrl(url.href);
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const ipFamily = isIP(host);
  if (ipFamily) {
    if (!isPublicIp(host)) {
      throw new InputError(`Blocked non-public IP address: ${host}`);
    }
    return { host, address: host, family: ipFamily };
  }
  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await dnsLookup(host);
  } catch {
    throw new Error(`DNS lookup failed for ${host}`);
  }
  if (!addresses.length) {
    throw new Error(`DNS returned no addresses for ${host}`);
  }
  for (const entry of addresses) {
    if (!isPublicIp(entry.address)) {
      throw new InputError(`Blocked non-public resolved address for ${host}`);
    }
  }
  return { host, address: addresses[0].address, family: addresses[0].family };
}

function normalizeHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
}

async function readStreamCapped(
  res: http.IncomingMessage,
  maxBytes: number,
  signal: AbortSignal,
): Promise<{ text: string; bytes: number }> {
  const contentLength = Number(res.headers['content-length']);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    res.destroy();
    throw new InputError(`Response exceeds ${Math.round(maxBytes / (1024 * 1024))} MB limit`);
  }

  const encoding = String(res.headers['content-encoding'] ?? '').toLowerCase().trim();
  let stream: NodeJS.ReadableStream = res;
  if (encoding === 'gzip') {
    stream = res.pipe(createGunzip());
  } else if (encoding === 'deflate') {
    stream = res.pipe(createInflate());
  } else if (encoding === 'br') {
    stream = res.pipe(createBrotliDecompress());
  }

  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const chunk of stream) {
      signal.throwIfAborted();
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        res.destroy();
        throw new InputError(`Response exceeds ${Math.round(maxBytes / (1024 * 1024))} MB limit`);
      }
      chunks.push(buf);
    }
  } finally {
    if (!res.destroyed) res.destroy();
  }
  const combined = Buffer.concat(chunks, total);
  return { text: combined.toString('utf8'), bytes: combined.length };
}

export async function safeFetch(
  rawUrl: string,
  options: SafeFetchOptions = {},
  dnsLookup: DnsLookupFn = defaultDnsLookup,
): Promise<SafeFetchResult> {
  const method = options.method ?? 'GET';
  const timeoutMs = options.timeoutMs ?? 10000;
  const maxRedirects = options.maxRedirects ?? 5;
  const maxBodyBytes = options.maxBytes ?? 2 * 1024 * 1024;
  const shouldReadBody = options.readBody ?? method !== 'HEAD';

  let currentUrl = parseAndValidatePublicUrl(rawUrl);
  const startMs = Date.now();
  const redirectChain: RedirectHop[] = [];
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error('TIMEOUT')), timeoutMs);

  try {
    for (let hops = 0; hops <= maxRedirects; hops++) {
      controller.signal.throwIfAborted();
      const resolved = await resolvePublicHost(currentUrl, dnsLookup);
      const secure = currentUrl.protocol === 'https:';

      const response = await new Promise<http.IncomingMessage>((resolveReq, rejectReq) => {
        const reqHeaders: Record<string, string> = {
          Host: currentUrl.host,
          'User-Agent': USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,text/plain,application/json,*/*;q=0.8',
          'Accept-Encoding': 'gzip, deflate, br',
          Connection: 'close',
          ...options.headers,
        };
        const reqOptions: https.RequestOptions = {
          hostname: resolved.address,
          family: resolved.family,
          port: currentUrl.port ? Number(currentUrl.port) : undefined,
          path: currentUrl.pathname + currentUrl.search,
          method,
          headers: reqHeaders,
          agent: false,
          signal: controller.signal,
          ...(secure && !isIP(resolved.host)
            ? {
                servername: resolved.host,
                checkServerIdentity: (_host: string, cert: tls.PeerCertificate) =>
                  tls.checkServerIdentity(resolved.host, cert),
              }
            : {}),
        };

        const req = (secure ? https : http).request(reqOptions, resolveReq);
        req.on('error', rejectReq);
        req.end();
      });

      const statusCode = response.statusCode ?? 0;
      const headers = normalizeHeaders(response.headers);

      if (REDIRECT_STATUSES.has(statusCode) && headers.location && hops < maxRedirects) {
        response.resume();
        response.destroy();
        let nextUrl: URL;
        try {
          nextUrl = parseAndValidatePublicUrl(new URL(headers.location, currentUrl).href);
        } catch (err) {
          throw err instanceof InputError ? err : new InputError('Blocked redirect target');
        }
        redirectChain.push({
          url: currentUrl.href,
          status: statusCode,
          location: nextUrl.href,
        });
        currentUrl = nextUrl;
        continue;
      }

      let body = '';
      let bodyBytes = 0;
      if (shouldReadBody && method !== 'HEAD') {
        const result = await readStreamCapped(response, maxBodyBytes, controller.signal);
        body = result.text;
        bodyBytes = result.bytes;
      } else {
        response.resume();
        response.destroy();
      }

      return {
        url: rawUrl,
        finalUrl: currentUrl.href,
        statusCode,
        headers,
        body,
        bodyBytes,
        redirectChain,
        latencyMs: Date.now() - startMs,
      };
    }

    throw new Error('Maximum redirects exceeded');
  } catch (error) {
    if (error instanceof InputError) throw error;
    if (controller.signal.aborted) {
      throw new Error(`Request timed out after ${timeoutMs}ms`);
    }
    throw error instanceof Error ? error : new Error('Network request failed');
  } finally {
    clearTimeout(timer);
  }
}

function formatX509Name(name: tls.Certificate | undefined): string | null {
  if (!name) return null;
  const parts: string[] = [];
  if (name.CN) parts.push(Array.isArray(name.CN) ? name.CN.join(', ') : name.CN);
  if (name.O) parts.push(Array.isArray(name.O) ? name.O.join(', ') : name.O);
  return parts.length ? parts.join(' — ') : null;
}

export async function inspectTlsCertificate(
  rawUrl: string,
  timeoutMs = 10000,
  dnsLookup: DnsLookupFn = defaultDnsLookup,
): Promise<TlsInspection> {
  const parsed = parseAndValidatePublicUrl(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new InputError('TLS inspection requires an https:// URL');
  }
  const resolved = await resolvePublicHost(parsed, dnsLookup);
  const port = parsed.port ? Number(parsed.port) : 443;

  return new Promise<TlsInspection>((resolveTls, rejectTls) => {
    let settled = false;
    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const socket = tls.connect({
      host: resolved.address,
      port,
      servername: isIP(resolved.host) ? undefined : resolved.host,
      rejectUnauthorized: false,
      checkServerIdentity: isIP(resolved.host)
        ? undefined
        : (_host, cert) => tls.checkServerIdentity(resolved.host, cert),
    });

    const timer = setTimeout(() => {
      socket.destroy();
      done(() => rejectTls(new Error(`TLS handshake timed out after ${timeoutMs}ms`)));
    }, timeoutMs);

    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate(false);
        const protocol = socket.getProtocol() ?? null;
        const cipherInfo = socket.getCipher();
        const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
        const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
        const daysRemaining =
          validTo !== null
            ? Math.floor((Date.parse(validTo) - Date.now()) / 86_400_000)
            : null;
        const sanRaw = cert.subjectaltname ?? '';
        const subjectAltNames = sanRaw
          ? sanRaw
              .split(',')
              .map((s) => s.trim().replace(/^DNS:/i, ''))
              .filter(Boolean)
          : [];
        const authorizationError = socket.authorizationError
          ? String(socket.authorizationError)
          : null;
        const result: TlsInspection = {
          protocol,
          cipher: cipherInfo?.name ?? null,
          authorized: socket.authorized,
          authorizationError,
          issuer: formatX509Name(cert.issuer),
          subject: formatX509Name(cert.subject),
          subjectAltNames,
          validFrom,
          validTo,
          daysRemaining,
        };
        socket.end();
        socket.destroy();
        done(() => resolveTls(result));
      } catch (err) {
        socket.destroy();
        done(() => rejectTls(err instanceof Error ? err : new Error('Failed reading TLS certificate')));
      }
    });

    socket.once('error', (err) => {
      socket.destroy();
      done(() => rejectTls(err));
    });
  });
}
