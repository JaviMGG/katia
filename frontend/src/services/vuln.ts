import { invoke } from '@tauri-apps/api/core';

import { KatiaCommandError } from './tauri';
import type { KatiaErrorPayload } from '../types/app';
import type { ScanComparison, ScanSummary, VulnScanReport } from '../types/vuln';

/**
 * Typed calls to the vulnerability commands (src-tauri/src/commands/vuln.rs).
 * Kept beside the shared CommandMap so this area does not edit services/tauri.ts. Errors are
 * converted to KatiaCommandError exactly like `command()` does.
 */
export interface VulnCommandMap {
  vuln_scan_file: { args: { grant_token: string }; result: VulnScanReport };
  vuln_list_scans: { args: { limit?: number } | undefined; result: ScanSummary[] };
  vuln_get_scan: { args: { scan_id: string }; result: VulnScanReport };
  vuln_compare_scans: {
    args: { base_scan_id: string; other_scan_id: string };
    result: ScanComparison;
  };
  vuln_scan_markdown: { args: { scan_id: string }; result: string };
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function vulnCommand<K extends keyof VulnCommandMap>(
  name: K,
  args?: VulnCommandMap[K]['args'],
): Promise<VulnCommandMap[K]['result']> {
  try {
    return await invoke<VulnCommandMap[K]['result']>(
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

export const scanDependencyFile = (grantToken: string) =>
  vulnCommand('vuln_scan_file', { grant_token: grantToken });

export const listVulnScans = (limit?: number) =>
  vulnCommand('vuln_list_scans', limit === undefined ? undefined : { limit });

export const getVulnScan = (scanId: string) => vulnCommand('vuln_get_scan', { scan_id: scanId });

export const compareVulnScans = (baseScanId: string, otherScanId: string) =>
  vulnCommand('vuln_compare_scans', { base_scan_id: baseScanId, other_scan_id: otherScanId });

export const getVulnScanMarkdown = (scanId: string) =>
  vulnCommand('vuln_scan_markdown', { scan_id: scanId });
