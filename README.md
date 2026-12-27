# SEOForge MCP — GEO/AI Readiness, Email DNS, TLS Security Headers & Broken Link Auditor

[![Run on Apify Store](https://img.shields.io/badge/Apify%20Store-Run%20SEOForge%20MCP-00A859?style=for-the-badge&logo=apify)](https://apify.com/juicy_attic/seoforge-mcp)
[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-5144DC?style=for-the-badge)](https://apify.com/juicy_attic/seoforge-mcp)

[![SEOForge MCP connector](https://glama.ai/mcp/connectors/io.github.maudie0308/seoforge-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.maudie0308/seoforge-mcp)

> **Hosted Cloud Endpoint (Live on Apify Store)**: [`https://apify.com/juicy_attic/seoforge-mcp`](https://apify.com/juicy_attic/seoforge-mcp) · **OAuth MCP Gateway**: `https://mcp.apify.com/?actors=juicy_attic/seoforge-mcp` · **Studio Catalog**: [`https://maudie0308.github.io/max-ai-studio/`](https://maudie0308.github.io/max-ai-studio/)

Give AI agents (**Claude Desktop, Cursor, Windsurf, VS Code, ChatGPT, Codex**) and automation workflows (**n8n, Make, Zapier**) instant, deterministic **Technical SEO, Generative Engine Optimization (GEO), Email Deliverability DNS, TLS/OWASP Security Header, and Broken Link** auditing — powered by pure Node.js (`dns`, `tls`, `http`/`https`, WHATWG `parse5`) with **zero headless browser overhead** and **strict DNS-pinned SSRF protection**.

Built as an **Apify Standby MCP Server + Batch Actor** with transparent **Pay-Per-Event (PPE)** billing. Validation errors, SSRF blocks, and failed runs are **never billed ($0)**.

---

## Free Trial & Transparent Pricing

- **Apify Free Plan includes $5/month in free platform credits** (no credit card required to start) — enough for **416 GEO/AI search readiness audits** (`$0.012`/call), **625 email DNS or TLS/header audits** (`$0.008`/call), **500 broken-link audits** (`$0.010`/call), or **833 `/llms.txt` generations** (`$0.006`/call) every month.
- **$0 billed on errors:** Invalid URLs/domains, SSRF blocks, and failed runs never trigger a tool charge (`Actor.charge()` runs only after an audit or file generation succeeds).
- **Zero-config batch demo:** Open [SEOForge MCP on Apify Store](https://apify.com/juicy_attic/seoforge-mcp), click **Try for free**, and hit **Start** — all five actions include offline-safe prefills.

| Tool / Action | Billing Event | Price (USD / Call) | Calls per $5 Credit | What It Delivers |
| :--- | :--- | :---: | :---: | :--- |
| **`audit_geo_ai_readiness`** | `geo-audited` | `$0.012` | 416 | Checks `robots.txt` rules for `GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, and `OAI-SearchBot`; checks `/llms.txt`; extracts JSON-LD Schema.org, OpenGraph, meta tags, heading hierarchy, and SSR text-to-HTML ratio; returns a `0–100` GEO score, prioritized fix checklist, and starter `llms.txt`. |
| **`audit_email_deliverability`** | `email-dns-audited` | `$0.008` | 625 | Inspects `MX`, `TXT` (`SPF` with recursive RFC 7208 10-lookup counting & syntax validation), `_dmarc.<domain>`, `_mta-sts.<domain>`, `_smtp._tls.<domain>`, and `default._bimi.<domain>`; returns a `0–100` deliverability score and exact copy-paste DNS fix records. |
| **`audit_tls_headers`** | `tls-headers-audited` | `$0.008` | 625 | Inspects HTTPS TLS certificate (issuer, subject, `validTo`, `daysRemaining`, protocol, authorization) and OWASP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`); returns Grade `A–F` and concrete remediation snippets. |
| **`check_broken_links`** | `links-checked` | `$0.010` | 500 | Verifies up to 50 public URLs (or extracts links from inline `html` + `baseUrl`) with bounded concurrent `HEAD` (auto-fallback to `GET`) and 8s per-URL timeout; classifies `2xx`, `3xx`, `4xx`, `5xx`, `timeout`, and full redirect chains. |
| **`generate_llms_txt`** | `llms-txt-generated` | `$0.006` | 833 | Generates a spec-compliant `/llms.txt` Markdown file from `siteName`, `summary`, and `pages`, saved to Apify Key-Value Store with a direct `downloadUrl` (plus inline `content` and optional `base64`). |

> *Pricing reflects Apify Free-tier PPE rates. Paid Apify tiers receive automatic volume discounts (Bronze 10% off, Silver 20% off, Gold 30% off). Apify platform actor-start fee (`apify-actor-start`) is `$0.00005` per GB start.*

---

## 1-Click MCP Connect (Claude Desktop, Cursor, Windsurf, VS Code, n8n)

### Option 1 — Apify Hosted OAuth Gateway (No Manual API Token Needed)

Use Apify's OAuth-enabled MCP endpoint in Claude Connectors, Cursor, or any OAuth-capable MCP client:

```text
https://mcp.apify.com/?actors=juicy_attic/seoforge-mcp
```

### Option 2 — Direct Standby Streamable HTTP (`/mcp`)

Use your Apify API token (`Authorization: Bearer <YOUR_APIFY_TOKEN>`) for sub-second stateless MCP calls:

- **Cursor (`~/.cursor/mcp.json`) / Windsurf (`~/.codeium/windsurf/mcp_config.json`):**

```json
{
  "mcpServers": {
    "seoforge": {
      "url": "https://juicy-attic--seoforge-mcp.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_APIFY_TOKEN>"
      }
    }
  }
}
```

- **VS Code (`.vscode/mcp.json`):**

```json
{
  "servers": {
    "seoforge": {
      "type": "http",
      "url": "https://juicy-attic--seoforge-mcp.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer ${input:apify_token}"
      }
    }
  }
}
```

- **Claude Desktop (`claude_desktop_config.json` via `mcp-remote`):**

```json
{
  "mcpServers": {
    "seoforge": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://juicy-attic--seoforge-mcp.apify.actor/mcp",
        "--header",
        "Authorization: Bearer <YOUR_APIFY_TOKEN>"
      ]
    }
  }
}
```

- **n8n (HTTP Request Node):**
  - **Method:** `POST`
  - **URL:** `https://juicy-attic--seoforge-mcp.apify.actor/api/tools/audit_geo_ai_readiness`
  - **Header:** `Authorization: Bearer {{$env.APIFY_TOKEN}}` and `Content-Type: application/json`
  - **Body (JSON):** `{ "url": "https://example.com" }`

---

## Example Output

Calling `audit_geo_ai_readiness` returns a scored GEO audit (`0–100`, Grade `A–F`), per-bot `robots.txt` breakdown, `/llms.txt` validation, Schema.org summary, prioritized remediation checklist, and a ready-to-deploy `starterLlmsTxt`:

```json
{
  "action": "audit_geo_ai_readiness",
  "target": "https://acme-analytics.example",
  "mode": "offline",
  "score": 84,
  "grade": "B",
  "scoreBreakdown": {
    "aiCrawlers": { "score": 25, "max": 25 },
    "llmsTxt": { "score": 17, "max": 20 },
    "structuredData": { "score": 15, "max": 15 },
    "metadata": { "score": 10, "max": 15 },
    "headings": { "score": 8, "max": 10 },
    "ssrContent": { "score": 9, "max": 15 }
  },
  "aiCrawlers": {
    "robotsTxtPresent": true,
    "blocksAiViaMeta": false,
    "bots": [
      { "bot": "GPTBot", "status": "allowed", "matchedAgent": "GPTBot", "matchedRule": "Allow: /", "targetPath": "/" },
      { "bot": "ClaudeBot", "status": "allowed", "matchedAgent": "ClaudeBot", "matchedRule": "Allow: /", "targetPath": "/" },
      { "bot": "PerplexityBot", "status": "allowed", "matchedAgent": "*", "matchedRule": "Allow: /", "targetPath": "/" }
    ]
  },
  "structuredData": {
    "totalBlocks": 1,
    "validBlocks": 1,
    "invalidBlocks": 0,
    "schemaTypes": ["SoftwareApplication"]
  },
  "checklist": [
    {
      "priority": "medium",
      "category": "llms-txt",
      "issue": "/llms.txt has formatting issues: No Markdown links ([Title](https://...)) listed",
      "recommendation": "Follow the llmstxt.org specification: H1 title, blockquote summary, H2 sections, and Markdown links with descriptions."
    }
  ],
  "starterLlmsTxt": "# Acme Analytics\n\n> Real-time retention intelligence for SaaS teams.\n\n## Key Pages\n\n- [Acme Analytics](https://acme-analytics.example/): Real-time retention intelligence for SaaS teams.\n"
}
```

---

## Why SEOForge MCP?

- **5 High-Demand Audits in 1 Fast Endpoint**: GEO/AI readiness (`robots.txt` AI bots + `/llms.txt` + Schema.org JSON-LD), Email DNS (`MX`, `SPF`, `DMARC`, `MTA-STS`, `TLS-RPT`, `BIMI`), HTTPS TLS + OWASP Security Headers (`A–F` grade), Bounded Concurrent Broken Link Checks (up to 50 URLs), and Spec-Compliant `/llms.txt` Generation.
- **Native MCP Streamable HTTP (`/mcp`)**: Stateless JSON-RPC 2.0 transport built for Claude Desktop, Cursor, Windsurf, VS Code, Codex, and Apify MCP.
- **Dual Standby + Batch Mode**: Sub-second API calls for interactive agents plus classic Apify Console / API / webhook batch runs with Dataset output and Key-Value Store artifacts.
- **Enterprise SSRF Defense**: Blocks non-HTTP(S) schemes (`file://`, `ftp://`), URL credentials, `localhost`, `.local`/`.internal`, RFC1918 private IPs, loopback, link-local/cloud metadata (`169.254.169.254`, `168.63.129.16`), IPv4-mapped IPv6, and re-validates every redirect hop using DNS-pinned sockets.

---

## Direct REST & Batch Examples

### Direct REST (n8n / Make / cURL)

**Audit GEO & AI Search Readiness:**

```bash
curl -X POST "https://juicy-attic--seoforge-mcp.apify.actor/api/tools/audit_geo_ai_readiness" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{ "url": "https://example.com" }'
```

**Audit Email Deliverability DNS:**

```bash
curl -X POST "https://juicy-attic--seoforge-mcp.apify.actor/api/tools/audit_email_deliverability" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{ "domain": "example.com" }'
```

**Audit TLS Certificate & OWASP Security Headers:**

```bash
curl -X POST "https://juicy-attic--seoforge-mcp.apify.actor/api/tools/audit_tls_headers" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{ "url": "https://example.com" }'
```

**Generate `/llms.txt`:**

```bash
curl -X POST "https://juicy-attic--seoforge-mcp.apify.actor/api/tools/generate_llms_txt" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "siteName": "Acme Analytics",
    "summary": "Real-time retention intelligence for SaaS teams.",
    "pages": [
      {
        "title": "Documentation",
        "url": "https://acme-analytics.example/docs",
        "description": "Quickstart and API reference",
        "section": "Docs"
      }
    ]
  }'
```

### Batch Mode (Apify Console / API)

Pass `action` and its matching payload object (all 5 actions include offline-safe prefills in `.actor/input_schema.json`):

```json
{
  "action": "generate_llms_txt",
  "generate_llms_txt": {
    "siteName": "Acme Cloud",
    "summary": "B2B workflow automation API.",
    "pages": [
      {
        "title": "Docs",
        "url": "https://example.com/docs",
        "description": "API quickstart"
      }
    ]
  }
}
```

---

## FAQ

**Why does opening the Standby URL directly in a browser return `HTTP 401`?**  
Apify Standby Actors require `Authorization: Bearer <YOUR_APIFY_TOKEN>` on direct `/mcp` and `/api/tools/*` calls. To connect without manually configuring a token header, use **Option 1** (`https://mcp.apify.com/?actors=juicy_attic/seoforge-mcp`) via OAuth.

**Where are audit results and generated `/llms.txt` files stored?**  
In MCP and REST Standby mode, full audit JSON is returned directly in the response. In Batch mode, results are pushed to the **Default Dataset**; `generate_llms_txt` also saves the generated file to the **Default Key-Value Store** with a direct `downloadUrl` (and optional `base64`).

**Am I billed if a URL fails SSRF checks, times out, or has invalid inputs?**  
No — invalid parameters, blocked private/loopback/metadata targets, and failed audits are **$0 (never billed)**. `Actor.charge()` runs only after an audit or file generation produces non-empty output.

**Can I self-host SEOForge MCP with Docker?**  
Yes! SEOForge MCP is MIT-licensed and ships with a standalone `Dockerfile.mcp`:

```bash
docker build -f Dockerfile.mcp -t seoforge-mcp .
docker run --rm -p 8080:8080 seoforge-mcp
```

---

## Local Development & Verification

```bash
npm install
npm run typecheck
npm run build
npm test
npm run start:mcp
```

- Health check: `GET http://localhost:8080/health`
- OpenAPI schema: `GET http://localhost:8080/openapi.json`
- MCP endpoint: `POST http://localhost:8080/mcp`
- Security & Billing: Strict DNS-pinned SSRF filtering prevents access to loopback, link-local metadata, or private networks, and `Actor.charge()` executes only on Apify after an audit or file generation succeeds.

---

## Custom Enterprise / Self-Hosted Support

Need agency bulk SEO/GEO monitoring pipelines, custom compliance rubrics, or dedicated commercial support for self-hosted deployments?

[![Commercial Support](https://img.shields.io/badge/PayPal-Commercial%20License-00457C?style=for-the-badge&logo=paypal)](https://paypal.me/maxmaudie0308)
