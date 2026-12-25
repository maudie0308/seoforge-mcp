import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type ErrorRequestHandler } from 'express';
import { ZodError } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { actions, InputError, maxBytes, schemas, type Action } from './schemas.js';
import { execute } from './execute.js';

const info = { name: 'seoforge-mcp', version: '1.0.0' };

const descriptions: Record<Action, string> = {
  audit_geo_ai_readiness:
    'Audit GEO & AI search readiness: robots.txt permissions for AI bots, /llms.txt, JSON-LD, OpenGraph, heading hierarchy, SSR ratio, 0-100 score, and starter llms.txt.',
  audit_email_deliverability:
    'Audit domain email deliverability DNS records (MX, SPF with RFC 7208 lookup count, DMARC, MTA-STS, TLS-RPT, BIMI) with a 0-100 score and exact DNS fix records.',
  audit_tls_headers:
    'Inspect HTTPS TLS certificate health (issuer, subject, expiry, protocol) and OWASP HTTP security headers (HSTS, CSP, XCTO, XFO, Referrer-Policy, Permissions-Policy) with Grade A-F.',
  check_broken_links:
    'Check up to 50 public URLs or extract links from inline HTML with bounded concurrent HEAD/GET requests, redirect chain tracking, and 2xx/3xx/4xx/5xx/timeout classification.',
  generate_llms_txt:
    'Generate a spec-compliant /llms.txt Markdown file from siteName, summary, and pages, stored in Key-Value Store with optional base64 output.',
};

const here = dirname(fileURLToPath(import.meta.url));
let cachedOpenApi: Record<string, unknown> | undefined;

function loadOpenApi(): Record<string, unknown> {
  if (cachedOpenApi) return cachedOpenApi;
  const candidates = [
    resolve(here, '..', '.actor', 'openapi.json'),
    resolve(here, '..', '..', '.actor', 'openapi.json'),
    resolve(process.cwd(), '.actor', 'openapi.json'),
  ];
  for (const path of candidates) {
    if (existsSync(path)) {
      cachedOpenApi = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
      return cachedOpenApi;
    }
  }
  throw new Error('OpenAPI schema file not found');
}

function formatError(error: unknown): string {
  if (error instanceof ZodError) {
    return error.issues
      .slice(0, 4)
      .map((i) => (i.path.length ? `${i.path.join('.')} ${i.message}` : i.message))
      .join(', ');
  }
  if (error instanceof InputError) return error.message;
  console.error('SEOForge failed', error);
  return 'Unable to complete request';
}

export function createMcpServer() {
  const server = new McpServer(info);
  for (const name of actions) {
    server.registerTool(
      name,
      { description: descriptions[name], inputSchema: schemas[name] },
      async (args: unknown) => {
        try {
          const result = await execute(name, args);
          return {
            content: [{ type: 'text' as const, text: JSON.stringify(result) }],
            structuredContent: result,
          };
        } catch (error) {
          return {
            isError: true,
            content: [{ type: 'text' as const, text: formatError(error) }],
          };
        }
      },
    );
  }
  return server;
}

export function createApp() {
  const app = express();
  app.disable('x-powered-by');

  app.get(['/', '/health'], (_req, res) => {
    res.json({ status: 'ok', server: info.name, version: info.version, tools: actions });
  });

  app.get('/openapi.json', (_req, res) => {
    res.json(loadOpenApi());
  });

  app.use(express.json({ limit: maxBytes }));

  app.post('/api/tools/:toolName', async (req, res) => {
    const name = req.params.toolName as Action;
    if (!actions.includes(name)) {
      res.status(404).json({ error: 'Unknown tool' });
      return;
    }
    res.json(await execute(name, req.body));
  });

  app.all('/mcp', async (req, res) => {
    if (!['POST', 'GET', 'DELETE'].includes(req.method)) {
      res.sendStatus(405);
      return;
    }
    const server = createMcpServer();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    res.once('close', () => {
      void server.close().catch(console.warn);
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  const handler: ErrorRequestHandler = (error, _req, res, next) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    if (error.status === 413) {
      res.status(413).json({ error: 'Input exceeds 5 MB' });
      return;
    }
    if (error.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Invalid JSON' });
      return;
    }
    res
      .status(error instanceof InputError || error instanceof ZodError ? 400 : 500)
      .json({ error: formatError(error) });
  };
  app.use(handler);
  return app;
}
