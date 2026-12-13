// Mirror of backend DTOs (src-tauri commands, katia-core events and settings).
// KEEP IN SYNC MANUALLY with crates/katia-core/src/{config,tools,events}.rs,
// crates/katia-audit/src/lib.rs and src-tauri/src/{commands/mod.rs,grants.rs}.

export interface AppInfo {
  name: string;
  version: string;
  platform: string;
  arch: string;
}

export interface AppSettings {
  retention_days: number;
  offline_mode: boolean;
  ai_enabled: boolean;
  default_ai_provider: string | null;
  redaction_enabled: boolean;
  confirm_external_transmission: boolean;
  authorized_domains: string[];
  max_file_size_mb: number;
}

export type ToolCategory = 'personal_security' | 'security_research' | 'intelligence' | 'system';

export interface ToolDescriptor {
  name: string;
  description: string;
  category: ToolCategory;
  parameters: unknown;
  permissions: string[];
  needs_internet: boolean;
  modifies_data: boolean;
  requires_confirmation: boolean;
}

export type AuditActor = { kind: 'user' } | { kind: 'system' } | { kind: 'agent'; run_id: string };

export type AuditOutcome = 'success' | 'denied' | 'failed' | 'cancelled';

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor: AuditActor;
  action: string;
  tool: string | null;
  outcome: AuditOutcome;
  target_kind: string | null;
  target_ref: string | null;
  detail: string | null;
}

/** Returned by `pick_file`. The real path stays in the backend. */
export interface GrantedFile {
  token: string;
  file_name: string;
  size_bytes: number;
}

export type JobStatus = 'queued' | 'running' | 'done' | 'failed' | 'cancelled';

export type KatiaEvent =
  | {
      type: 'job_updated';
      job: {
        id: string;
        tool: string;
        status: JobStatus;
        created_at: string;
        finished_at: string | null;
        error_code: string | null;
      };
    }
  | { type: 'settings_changed'; settings: AppSettings }
  | { type: 'source_status_changed'; source: string; state: string }
  | { type: 'notification'; level: 'info' | 'success' | 'warning' | 'error'; message: string };

/** Error payload serialized by the backend (`KatiaError`). */
export interface KatiaErrorPayload {
  code: string;
  message: string;
}
