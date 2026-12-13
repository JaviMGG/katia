import { Channel, invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type {
  AgentEvent,
  AgentRunInput,
  AgentsStatus,
  RoleInfo,
  RunReport,
  RunSummary,
} from '../types/agents';
import { KatiaCommandError } from './tauri';

/**
 * Typed map of the agents commands (src-tauri/src/commands/agents.rs). Kept here so the shared
 * CommandMap in services/tauri.ts does not change per module. Argument keys are the camelCase
 * forms of the Rust parameter names (Tauri default); `input` is passed as is.
 */
export interface AgentsCommandMap {
  agents_list_roles: { args: undefined; result: RoleInfo[] };
  agents_status: { args: undefined; result: AgentsStatus };
  agents_start_run: {
    args: { input: AgentRunInput; onEvent: Channel<AgentEvent> };
    result: RunReport;
  };
  agents_cancel_run: { args: { runId: string }; result: boolean };
  agents_list_runs: { args: { limit?: number } | undefined; result: RunSummary[] };
  agents_get_run: { args: { runId: string }; result: RunReport };
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function call<K extends keyof AgentsCommandMap>(
  name: K,
  args?: AgentsCommandMap[K]['args'],
): Promise<AgentsCommandMap[K]['result']> {
  try {
    return await invoke<AgentsCommandMap[K]['result']>(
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

/**
 * Starts a run. `onEvent` receives each step as it is recorded; the promise resolves with the
 * full report when the run ends (completed, cancelled, failed or limited).
 */
export function startRun(
  input: AgentRunInput,
  onEvent: (event: AgentEvent) => void,
): Promise<RunReport> {
  const channel = new Channel<AgentEvent>();
  channel.onmessage = onEvent;
  return call('agents_start_run', { input, onEvent: channel });
}

export const agentsApi = {
  listRoles: () => call('agents_list_roles'),
  status: () => call('agents_status'),
  startRun,
  cancelRun: (runId: string) => call('agents_cancel_run', { runId }),
  listRuns: (limit?: number) =>
    call('agents_list_runs', limit === undefined ? undefined : { limit }),
  getRun: (runId: string) => call('agents_get_run', { runId }),
};
