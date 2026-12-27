# SEOForge MCP — GEO/AI Readiness, Email DNS, TLS Security Headers & Broken Link Auditor

[![Run on Apify Store](https://img.shields.io/badge/Apify%20Store-Run%20SEOForge%20MCP-00A859?style=for-the-badge&logo=apify)](https://apify.com/juicy_attic/seoforge-mcp)
[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-5144DC?style=for-the-badge)](https://apify.com/juicy_attic/seoforge-mcp)
[![Commercial Support](https://img.shields.io/badge/PayPal-Commercial%20License-00457C?style=for-the-badge&logo=paypal)](https://paypal.me/maxmaudie0308)

[![SEOForge MCP connector](https://glama.ai/mcp/connectors/io.github.maudie0308/seoforge-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.maudie0308/seoforge-mcp)

> **Hosted Cloud Endpoint (Live on Apify Store)**: [`https://apify.com/juicy_attic/seoforge-mcp`](https://apify.com/juicy_attic/seoforge-mcp) · **Studio Catalog**: [`https://maudie0308.github.io/max-ai-studio/`](https://maudie0308.github.io/max-ai-studio/)

Give AI agents (**Claude, ChatGPT, Codex, Cursor, Windsurf**) and automation workflows (**n8n, Make, Zapier**) instant, deterministic **Technical SEO, Generative Engine Optimization (GEO), Email Deliverability DNS, TLS/OWASP Security Header, and Broken Link** auditing — powered by pure Node.js (`dns`, `tls`, `http`/`https`, WHATWG `parse5`) with **zero headless browser overhead** and **strict DNS-pinned SSRF protection**.

Built as an **Apify Standby MCP Server + Batch Actor** with transparent **Pay-Per-Event (PPE)** billing. Validation errors, SSRF blocks, and failed runs are **never billed**.

---

## Why SEOForge MCP?

- **5 High-Demand Audits in 1 Fast Endpoint**: GEO/AI readiness (`robots.txt` AI bots + `/llms.txt` + Schema.org JSON-LD), Email DNS (`MX`, `SPF`, `DMARC`, `MTA-STS`, `TLS-RPT`, `BIMI`), HTTPS TLS + OWASP Security Headers (`A–F` grade), Bounded Concurrent Broken Link Checks (up to 50 URLs), and Spec-Compliant `/llms.txt` Generation.
- **Native MCP Streamable HTTP (`/mcp`)**: Stateless JSON-RPC 2.0 transport built for Claude, Cursor, Codex, and Apify MCP.
- **Dual Standby + Batch Mode**: Sub-second API calls for interactive agents plus classic Apify Console / API / webhook batch runs with Dataset output and Key-Value Store artifacts.
- **Enterprise SSRF Defense**: Blocks non-HTTP(S) schemes (`file://`, `ftp://`), URL credentials, `localhost`, `.local`/`.internal`, RFC1918 private IPs, loopback, link-local/cloud metadata (`169.254.169.254`, `168.63.129.16`), IPv4-mapped IPv6, and re-validates every redirect hop using DNS-pinned sockets.

---

## Included Tools & Pay-Per-Event Pricing

| Tool / Action | Billing Event | What It Delivers |
| :--- | :--- | :--- |
| **`audit_geo_ai_readiness`** | `geo-audited` | Checks `robots.txt` rules for `GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, and `OAI-SearchBot`; checks `/llms.txt`; extracts JSON-LD Schema.org, OpenGraph, meta tags, heading hierarchy, and SSR text-to-HTML ratio; returns a `0–100` GEO score, actionable fix checklist, and ready-to-deploy starter `llms.txt`. |
| **`audit_email_deliverability`** | `email-dns-audited` | Inspects `MX`, `TXT` (`SPF` with recursive RFC 7208 10-lookup counting & syntax validation), `_dmarc.<domain>`, `_mta-sts.<domain>`, `_smtp._tls.<domain>`, and `default._bimi.<domain>`; returns a `0–100` deliverability score and exact copy-paste DNS fix records. |
| **`audit_tls_headers`** | `tls-headers-audited` | Inspects HTTPS TLS certificate (issuer, subject, `validTo`, `daysRemaining`, protocol, authorization) and OWASP security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`); returns Grade `A–F` and concrete remediation snippets. |
| **`check_broken_links`** | `links-checked` | Verifies up to 50 public URLs (or extracts links from inline `html` + `baseUrl`) with bounded concurrent `HEAD` (auto-fallback to `GET`) and 8s per-URL timeout; classifies `2xx`, `3xx`, `4xx`, `5xx`, `timeout`, and full redirect chains. |
| **`generate_llms_txt`** | `llms-txt-generated` | Generates a spec-compliant `/llms.txt` Markdown file from `siteName`, `summary`, and `pages`, saved to Apify Key-Value Store with a direct `downloadUrl` (plus inline `content` and optional `base64`). |

---

## Quick Connect: MCP Client Setup (Claude / Cursor / Codex)

Add SEOForge MCP as a remote Streamable HTTP MCP server using your Apify API token:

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

### Direct REST Examples (n8n / Make / cURL)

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

---

## Batch Mode Example (Apify Console / API)

Pass `action` and its matching payload object (all 5 actions include offline-safe prefills in `.actor/input_schema.json`):

```json
{
  "action": "audit_email_deliverability",
  "audit_email_deliverability": {
    "domain": "example.com"
  }
}
```

Results are written to the **Default Dataset** and generated `llms.txt` files are saved to the **Default Key-Value Store** with a direct `downloadUrl`.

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

## Commercial Support & Custom Audits

Need agency bulk SEO/GEO monitoring pipelines, custom compliance rubrics, or dedicated commercial licensing?
- Direct payment / sponsorship via PayPal: https://paypal.me/maxmaudie0308
