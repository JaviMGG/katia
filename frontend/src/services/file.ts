import { invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type { FileAnalysisSummary, FileInspection } from '../types/file';
import { KatiaCommandError } from './tauri';

/**
 * Typed calls to the File Safety Inspector commands (src-tauri/src/commands/file.rs).
 * The frontend passes grant tokens from `pick_file`, never paths. The backend never executes the file.
 * Errors are mapped to `KatiaCommandError`, the same error type used by `command()`.
 */

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function call<T>(name: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(name, args);
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}

/** Inspects the file behind a grant token. Stores the result in the file history. */
export function inspectFile(token: string): Promise<FileInspection> {
  return call<FileInspection>('file_inspect', { token });
}

/** Most recent inspections, newest first. */
export function listFileAnalyses(limit?: number): Promise<FileAnalysisSummary[]> {
  return call<FileAnalysisSummary[]>('file_list_analyses', { limit });
}

/** One stored inspection by identifier. */
export function getFileAnalysis(id: string): Promise<FileInspection> {
  return call<FileInspection>('file_get_analysis', { id });
}
