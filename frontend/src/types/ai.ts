// Mirror of src-tauri/src/commands/ai.rs and crates/katia-ai (config, provider, request, store,
// limits, redaction). KEEP IN SYNC MANUALLY with those Rust files.

import type { AnalysisResult, Confidence } from './result';

export type ProviderKind = 'qwen' | 'openai' | 'ollama' | 'openai_compatible';

/** Declared per provider kind. Never assume a capability that is not declared here. */
export interface ProviderCapabilities {
  streaming: boolean;
  tool_calling: boolean;
  tool_calling_while_streaming: boolean;
  json_output: boolean;
  local: boolean;
}

export interface ProviderView {
  id: string;
  kind: ProviderKind;
  label: string;
  base_url: string;
  model: string;
  enabled: boolean;
  /** Only whether a key exists. The key itself is never returned. */
  has_api_key: boolean;
  is_default: boolean;
  capabilities: ProviderCapabilities;
  created_at: string;
}

/** Write-only form payload. `api_key` is sent once and goes to the OS keyring. */
export interface ProviderInput {
  id: string | null;
  kind: ProviderKind;
  label: string;
  base_url: string | null;
  model: string;
  enabled: boolean;
  api_key: string | null;
  clear_api_key: boolean;
}

export type ConnectionState =
  | 'disabled'
  | 'no_provider'
  | 'disconnected'
  | 'invalid_response'
  | 'timeout'
  | 'error'
  | 'connected';

export interface ConnectionStatus {
  provider_id: string | null;
  state: ConnectionState;
  message: string;
  checked_at: string;
  latency_ms: number | null;
  /** `null` means the provider exposes no usage limits through its API. */
  usage_limits: string | null;
}

export interface AiRequestInput {
  provider_id: string | null;
  conversation_id: string;
  question: string;
  attachments: AnalysisResult[];
}

export interface RedactionOptions {
  emails: boolean;
  ip_addresses: boolean;
  file_paths: boolean;
  hashes: boolean;
}

export interface RedactionReport {
  emails: number;
  ip_addresses: number;
  file_paths: number;
  hashes: number;
  api_keys: number;
}

/** Exactly what will be sent. `payload` is the text after redaction. */
export interface TransmissionPreview {
  provider_id: string;
  provider_label: string;
  provider_kind: ProviderKind;
  model: string;
  endpoint_host: string;
  remote: boolean;
  redaction_enabled: boolean;
  redaction: RedactionReport;
  attachment_count: number;
  includes_private_content: boolean;
  requires_confirmation: boolean;
  estimated_input_tokens: number;
  session_tokens_used: number;
  session_token_budget: number;
  notice: string;
  payload: string;
}

export interface AiPolicy {
  redaction: RedactionOptions;
  session_token_budget: number;
  timeout_secs: number;
}

export interface AiAnswer {
  request_id: string;
  provider_id: string;
  model: string;
  content: string;
  /** Always `ai_interpretation`. Never a verified detection. */
  confidence: Confidence;
  input_tokens: number | null;
  output_tokens: number | null;
  total_tokens: number | null;
}

export type AiStreamEvent =
  { type: 'started'; request_id: string } | { type: 'delta'; text: string };

export type UsageOperation = 'chat' | 'stream' | 'test';
export type UsageOutcome = 'success' | 'failed' | 'cancelled' | 'timeout';

/** Metadata only: no prompt or response content. */
export interface UsageEntry {
  id: string;
  occurred_at: string;
  conversation_id: string | null;
  provider_config_id: string | null;
  provider_kind: string;
  model: string;
  operation: UsageOperation;
  outcome: UsageOutcome;
  remote: boolean;
  input_tokens: number | null;
  output_tokens: number | null;
  total_tokens: number;
}

export interface ConversationMeta {
  id: string;
  provider_config_id: string | null;
  model: string;
  message_count: number;
  attachment_count: number;
  started_at: string;
  last_activity_at: string;
}
