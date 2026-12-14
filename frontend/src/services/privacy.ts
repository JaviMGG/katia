// Privacy inspector service (spec 5.4). These commands are not yet in the shared CommandMap
// (services/tauri.ts), so they are invoked here with the same error mapping as `command()`.
// Move them into CommandMap when it is updated. Files are passed as grant tokens only.

import { invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type {
  CleanExportReport,
  PrivacyAnalysis,
  PrivacyAnalysisSummary,
  PrivacyStoredAnalysis,
} from '../types/privacy';
import { KatiaCommandError } from './tauri';

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function callPrivacy<T>(name: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(name, args);
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}

/** Inspects a granted file. The file is only read. */
export function analyzePrivacy(token: string): Promise<PrivacyAnalysis> {
  return callPrivacy<PrivacyAnalysis>('privacy_analyze', { token });
}

/**
 * Writes a clean copy after the user picks a location in the native save dialog.
 * `expectedSha256` is the hash shown in the preview; the backend refuses if the file changed.
 */
export function exportCleanCopy(token: string, expectedSha256: string): Promise<CleanExportReport> {
  return callPrivacy<CleanExportReport>('privacy_export_clean', {
    token,
    expected_sha256: expectedSha256,
  });
}

/** Most recent analyses, newest first. */
export function listPrivacyAnalyses(limit?: number): Promise<PrivacyAnalysisSummary[]> {
  return callPrivacy<PrivacyAnalysisSummary[]>('privacy_list_analyses', { limit });
}

/** Loads one stored analysis (masked). */
export function getPrivacyAnalysis(id: string): Promise<PrivacyStoredAnalysis> {
  return callPrivacy<PrivacyStoredAnalysis>('privacy_get_analysis', { id });
}
