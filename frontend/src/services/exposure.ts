import { invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type {
  CheckInput,
  CheckPreview,
  CheckSummary,
  ExposureAlert,
  ExposureReport,
  OwnershipChallenge,
  ProviderInput,
  ProviderView,
} from '../types/exposure';
import { KatiaCommandError } from './tauri';

/**
 * Typed map of the exposure commands (src-tauri/src/commands/exposure.rs). Kept here so the
 * shared CommandMap in services/tauri.ts does not need to change per module.
 */
export interface ExposureCommandMap {
  exposure_list_providers: { args: undefined; result: ProviderView[] };
  exposure_save_provider: { args: { provider: ProviderInput }; result: ProviderView };
  exposure_delete_provider: { args: { id: string }; result: void };
  exposure_domain_ownership_start: { args: { domain: string }; result: OwnershipChallenge };
  exposure_prepare_check: { args: { input: CheckInput }; result: CheckPreview };
  exposure_cancel_check: { args: { previewId: string }; result: void };
  exposure_run_check: { args: { previewId: string }; result: ExposureReport };
  exposure_list_checks: { args: { limit?: number }; result: CheckSummary[] };
  exposure_get_check: { args: { id: string }; result: ExposureReport };
  exposure_list_alerts: { args: { onlyOpen?: boolean; limit?: number }; result: ExposureAlert[] };
  exposure_acknowledge_alert: { args: { id: string }; result: void };
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function call<K extends keyof ExposureCommandMap>(
  name: K,
  args?: ExposureCommandMap[K]['args'],
): Promise<ExposureCommandMap[K]['result']> {
  try {
    return await invoke<ExposureCommandMap[K]['result']>(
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

export const exposureApi = {
  listProviders: () => call('exposure_list_providers'),
  saveProvider: (provider: ProviderInput) => call('exposure_save_provider', { provider }),
  deleteProvider: (id: string) => call('exposure_delete_provider', { id }),
  startOwnership: (domain: string) => call('exposure_domain_ownership_start', { domain }),
  prepareCheck: (input: CheckInput) => call('exposure_prepare_check', { input }),
  cancelCheck: (previewId: string) => call('exposure_cancel_check', { previewId }),
  runCheck: (previewId: string) => call('exposure_run_check', { previewId }),
  listChecks: (limit?: number) => call('exposure_list_checks', { limit }),
  getCheck: (id: string) => call('exposure_get_check', { id }),
  listAlerts: (onlyOpen: boolean) => call('exposure_list_alerts', { onlyOpen }),
  acknowledgeAlert: (id: string) => call('exposure_acknowledge_alert', { id }),
};
