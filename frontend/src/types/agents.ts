// Mirror of crates/katia-agents (model.rs, roles.rs) and src-tauri/src/commands/agents.rs.
// KEEP IN SYNC MANUALLY with those Rust files.

import type { AnalysisResult, RiskLevel, Verdict } from './result';

export type AgentRole =
  | 'phishing_analyst'
  | 'privacy_analyst'
  | 'file_security_analyst'
  | 'threat_intelligence_analyst'
  | 'malware_analyst'
  | 'web_security_analyst'
  | 'vulnerability_analyst'
  | 'incident_investigator';

/** Permissions that a run may hand to agents (`RUN_GRANTABLE_PERMISSIONS`). */
export type RunPermission = 'read_granted_file' | 'network_read' | 'modify_data' | 'write_copy';

/** Any permission a tool declares (used for display only). */
export type Permission =
  RunPermission | 'external_transmission' | 'run_external_engine' | 'use_ai' | 'manage_secrets';

export type ExecutionMode = 'tool_calling' | 'json_plan';

export type RunStatus =
  | 'running'
  | 'completed'
  | 'cancelled'
  | 'failed'
  | 'iteration_limit'
  | 'timeout'
  | 'budget_exceeded';

export type StepKind = 'decision' | 'tool_call' | 'delegation' | 'finish' | 'error';

export type StepStatus = 'ok' | 'refused' | 'failed' | 'cancelled' | 'timeout';

export interface ToolInfo {
  name: string;
  /** False when the role lists the tool but this build does not register it. */
  registered: boolean;
  permissions: Permission[];
  needs_internet: boolean;
  modifies_data: boolean;
  requires_confirmation: boolean;
}

export interface RoleInfo {
  id: AgentRole;
  label: string;
  description: string;
  tools: ToolInfo[];
  permission_ceiling: Permission[];
}

export interface AgentsStatus {
  ai_enabled: boolean;
  provider_id: string | null;
  provider_label: string | null;
  model: string | null;
  remote: boolean;
  mode: ExecutionMode | null;
  runnable: boolean;
  reason: string | null;
  run_permissions: RunPermission[];
  max_file_tokens: number;
  max_request_chars: number;
}

export interface AgentRunInput {
  request: string;
  roles: AgentRole[];
  file_tokens: string[];
  granted_permissions: RunPermission[];
  confirmed_tools: string[];
  allow_remote_provider: boolean;
  provider_id?: string | null;
  max_iterations?: number | null;
  timeout_secs?: number | null;
  token_budget?: number | null;
}

export interface AgentStep {
  seq: number;
  depth: number;
  role: AgentRole;
  kind: StepKind;
  tool: string | null;
  status: StepStatus;
  error_code: string | null;
  args_sha256: string | null;
  detail: string;
  tool_execution_id: string | null;
  started_at: string;
  finished_at: string;
}

export interface RunReport {
  run_id: string;
  status: RunStatus;
  mode: ExecutionMode;
  roles: AgentRole[];
  iterations: number;
  tokens_used: number;
  provider_config_id: string | null;
  model: string | null;
  remote_provider: boolean;
  error_code: string | null;
  started_at: string;
  finished_at: string | null;
  steps: AgentStep[];
  result: AnalysisResult | null;
}

export interface RunSummary {
  run_id: string;
  status: RunStatus;
  mode: ExecutionMode;
  roles: AgentRole[];
  request_label: string;
  iterations: number;
  tokens_used: number;
  verdict: Verdict | null;
  risk: RiskLevel | null;
  error_code: string | null;
  model: string | null;
  remote_provider: boolean;
  started_at: string;
  finished_at: string | null;
}

/** Events streamed while a run executes (`AgentEvent` in Rust, tagged by `type`). */
export type AgentEvent =
  | { type: 'run_started'; run_id: string; mode: ExecutionMode; roles: AgentRole[] }
  | { type: 'step'; step: AgentStep }
  | { type: 'run_finished'; run_id: string; status: RunStatus };
