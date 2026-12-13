// Mirror of crates/katia-integrations (manager.rs, store.rs, local_feed.rs).
// KEEP IN SYNC MANUALLY with the Rust models.

import type { SourceState } from './result';

export type SourceKind = 'remote' | 'local';

export interface SourceInfo {
  id: string;
  label: string;
  kind: SourceKind;
  enabled: boolean;
  state: SourceState;
  last_sync: string | null;
  limits: string;
  terms: string;
  auth: string;
  availability: string;
  requires_key: boolean;
  /** Whether a key is stored. The key value is never sent to the frontend. */
  has_api_key: boolean;
  base_url: string | null;
  auth_header: string | null;
  listed_pointer: string | null;
  last_error_code: string | null;
  /** Local sources only: number of imported entries. */
  local_entries: number | null;
}

export interface SourceConfigInput {
  enabled: boolean;
  base_url: string | null;
  auth_header: string | null;
  listed_pointer: string | null;
}

export type FeedFormat = 'csv' | 'json';

export interface ImportReport {
  feed_name: string;
  stored: number;
  rejected: number;
  errors: string[];
}

export interface FeedSummary {
  feed_name: string;
  entries: number;
  imported_at: string;
}
