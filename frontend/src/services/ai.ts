import { Channel, invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type {
  AiAnswer,
  AiPolicy,
  AiRequestInput,
  AiStreamEvent,
  ConnectionStatus,
  ConversationMeta,
  ProviderInput,
  ProviderView,
  TransmissionPreview,
  UsageEntry,
} from '../types/ai';
import { KatiaCommandError } from './tauri';

/**
 * Typed map of the AI commands (src-tauri/src/commands/ai.rs). Kept here so the shared
 * CommandMap in services/tauri.ts does not change per module. Argument keys are the camelCase
 * forms of the Rust parameter names (Tauri default).
 */
export interface AiCommandMap {
  ai_list_providers: { args: undefined; result: ProviderView[] };
  ai_save_provider: { args: { provider: ProviderInput }; result: ProviderView };
  ai_delete_provider: { args: { id: string }; result: void };
  ai_set_default_provider: { args: { id: string | null }; result: void };
  ai_test_provider: { args: { id: string }; result: ConnectionStatus };
  ai_get_policy: { args: undefined; result: AiPolicy };
  ai_save_policy: { args: { policy: AiPolicy }; result: AiPolicy };
  ai_preview_request: { args: { input: AiRequestInput }; result: TransmissionPreview };
  ai_send_message: {
    args: { input: AiRequestInput; confirmed: boolean; onEvent: Channel<AiStreamEvent> };
    result: AiAnswer;
  };
  ai_cancel_request: { args: { requestId: string }; result: boolean };
  ai_list_usage: { args: { limit?: number } | undefined; result: UsageEntry[] };
  ai_list_conversations: { args: { limit?: number } | undefined; result: ConversationMeta[] };
}

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function call<K extends keyof AiCommandMap>(
  name: K,
  args?: AiCommandMap[K]['args'],
): Promise<AiCommandMap[K]['result']> {
  try {
    return await invoke<AiCommandMap[K]['result']>(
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

export const aiApi = {
  listProviders: () => call('ai_list_providers'),
  saveProvider: (provider: ProviderInput) => call('ai_save_provider', { provider }),
  deleteProvider: (id: string) => call('ai_delete_provider', { id }),
  setDefaultProvider: (id: string | null) => call('ai_set_default_provider', { id }),
  testProvider: (id: string) => call('ai_test_provider', { id }),
  getPolicy: () => call('ai_get_policy'),
  savePolicy: (policy: AiPolicy) => call('ai_save_policy', { policy }),
  previewRequest: (input: AiRequestInput) => call('ai_preview_request', { input }),
  /**
   * Sends a question. `onStarted` receives the request id (needed for cancellation) and
   * `onDelta` receives text as it streams. Resolves with the complete answer.
   */
  sendMessage: (
    input: AiRequestInput,
    confirmed: boolean,
    handlers: { onStarted?: (requestId: string) => void; onDelta?: (text: string) => void },
  ) => {
    const channel = new Channel<AiStreamEvent>();
    channel.onmessage = (event) => {
      if (event.type === 'started') {
        handlers.onStarted?.(event.request_id);
      } else {
        handlers.onDelta?.(event.text);
      }
    };
    return call('ai_send_message', { input, confirmed, onEvent: channel });
  },
  cancelRequest: (requestId: string) => call('ai_cancel_request', { requestId }),
  listUsage: (limit?: number) => call('ai_list_usage', { limit }),
  listConversations: (limit?: number) => call('ai_list_conversations', { limit }),
};
