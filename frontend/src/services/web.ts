import { invoke } from '@tauri-apps/api/core';

import { KatiaCommandError } from './tauri';
import type { KatiaErrorPayload } from '../types/app';
import type { AuditSummary, AuthorizedDomain, WebAuditReport } from '../types/web';

/**
 * Typed map of the web-audit commands. Argument keys match the Rust parameter names.
 * Kept apart from `services/tauri.ts` (core file); the integrator may merge it there.
 */
export interface WebCommandMap {
  web_list_authorized_domains: { args: undefined; result: AuthorizedDomain[] };
  web_authorize_domain: { args: { domain: string; confirmed: boolean }; result: AuthorizedDomain };
  web_revoke_domain: { args: { domain: string }; result: boolean };
  web_run_audit: { args: { domain: string; confirmed: boolean }; result: WebAuditReport };
  web_list_audits: { args: { limit?: number } | undefined; result: AuditSummary[] };
  web_get_audit: { args: { id: string }; result: WebAuditReport };
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

/** Calls a web-audit command and maps backend errors to `KatiaCommandError`. */
export async function webCommand<K extends keyof WebCommandMap>(
  name: K,
  args?: WebCommandMap[K]['args'],
): Promise<WebCommandMap[K]['result']> {
  try {
    return await invoke<WebCommandMap[K]['result']>(
      name,
      args as Record<string, unknown> | undefined,
    );
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}

export const webApi = {
  listAuthorizedDomains: () => webCommand('web_list_authorized_domains'),
  authorizeDomain: (domain: string, confirmed: boolean) =>
    webCommand('web_authorize_domain', { domain, confirmed }),
  revokeDomain: (domain: string) => webCommand('web_revoke_domain', { domain }),
  runAudit: (domain: string, confirmed: boolean) =>
    webCommand('web_run_audit', { domain, confirmed }),
  listAudits: (limit?: number) =>
    webCommand('web_list_audits', limit === undefined ? undefined : { limit }),
  getAudit: (id: string) => webCommand('web_get_audit', { id }),
};
