import { invoke } from '@tauri-apps/api/core';

import type {
  AppInfo,
  AppSettings,
  AuditEvent,
  GrantedFile,
  KatiaErrorPayload,
  ToolDescriptor,
} from '../types/app';
import type { DashboardSummary, RecentAnalysis } from '../types/dashboard';
import type { SourceStatus } from '../types/result';

/**
 * Typed map of every backend command registered in src-tauri/src/lib.rs.
 * Add an entry here when a command is registered. Argument keys match Rust parameter names.
 */
export interface CommandMap {
  get_app_info: { args: undefined; result: AppInfo };
  get_settings: { args: undefined; result: AppSettings };
  update_settings: { args: { settings: AppSettings }; result: AppSettings };
  list_tools: { args: undefined; result: ToolDescriptor[] };
  list_audit_events: { args: { limit?: number } | undefined; result: AuditEvent[] };
  get_source_status: { args: undefined; result: SourceStatus[] };
  pick_file: { args: undefined; result: GrantedFile | null };
  dashboard_summary: { args: undefined; result: DashboardSummary };
  history_list: { args: { limit?: number } | undefined; result: RecentAnalysis[] };
}

/** Error thrown by `command` when the backend rejects a call. */
export class KatiaCommandError extends Error {
  readonly code: string;

  constructor(payload: KatiaErrorPayload) {
    super(payload.message);
    this.name = 'KatiaCommandError';
    this.code = payload.code;
  }
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

/** Calls a backend command with typed arguments and results. */
export async function command<K extends keyof CommandMap>(
  name: K,
  args?: CommandMap[K]['args'],
): Promise<CommandMap[K]['result']> {
  try {
    return await invoke<CommandMap[K]['result']>(name, args as Record<string, unknown> | undefined);
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}
