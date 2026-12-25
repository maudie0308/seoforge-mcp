import { Actor } from 'apify';
import { schemas, type Action, checkSize, InputError } from './schemas.js';
import { auditGeoAiReadiness } from './tools/geoAudit.js';
import { auditEmailDeliverability } from './tools/emailAudit.js';
import { auditTlsHeaders } from './tools/tlsHeadersAudit.js';
import { checkBrokenLinks } from './tools/brokenLinks.js';
import { generateLlmsTxt } from './tools/llmsTxt.js';
import { chargeSuccess } from './billing.js';
import { storeArtifact } from './storage.js';

export async function execute(action: Action, input: unknown, batch = false) {
  checkSize(input);
  let artifact: Awaited<ReturnType<typeof storeArtifact>> | undefined;
  let details: Record<string, unknown> = {};

  switch (action) {
    case 'audit_geo_ai_readiness': {
      const args = schemas.audit_geo_ai_readiness.parse(input);
      details = await auditGeoAiReadiness(args);
      break;
    }
    case 'audit_email_deliverability': {
      const args = schemas.audit_email_deliverability.parse(input);
      details = await auditEmailDeliverability(args);
      break;
    }
    case 'audit_tls_headers': {
      const args = schemas.audit_tls_headers.parse(input);
      details = await auditTlsHeaders(args);
      break;
    }
    case 'check_broken_links': {
      const args = schemas.check_broken_links.parse(input);
      details = await checkBrokenLinks(args);
      break;
    }
    case 'generate_llms_txt': {
      const args = schemas.generate_llms_txt.parse(input);
      const { buffer, ...data } = generateLlmsTxt(args);
      details = data;
      artifact = await storeArtifact(buffer, 'txt', args, batch);
      break;
    }
    default:
      throw new InputError('Unknown action');
  }

  const result = { action, ...details, ...artifact };
  if (batch) await Actor.pushData(result);
  await chargeSuccess(action, artifact?.sizeBytes ?? Buffer.byteLength(JSON.stringify(details)));
  return result;
}
