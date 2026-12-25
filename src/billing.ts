import { Actor } from 'apify';
import type { Action } from './schemas.js';

export const events = {
  audit_geo_ai_readiness: 'geo-audited',
  audit_email_deliverability: 'email-dns-audited',
  audit_tls_headers: 'tls-headers-audited',
  check_broken_links: 'links-checked',
  generate_llms_txt: 'llms-txt-generated',
} as const satisfies Record<Action, string>;

export async function chargeSuccess(action: Action, sizeBytes: number) {
  if (!(sizeBytes > 0) || !Actor.isAtHome()) return;
  const eventName = events[action];
  try {
    await Actor.charge({ eventName, count: 1 });
  } catch (error) {
    console.warn(
      'Apify billing unavailable for ' + eventName,
      error instanceof Error ? error.message : 'Charge failed',
    );
  }
}
