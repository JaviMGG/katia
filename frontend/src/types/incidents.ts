// Mirror of crates/katia-incidents/src/model.rs. KEEP IN SYNC MANUALLY.
// Any change to the Rust model must be reflected here in the same change.

import type { AnalysisResult, Confidence, RiskLevel, Verdict } from './result';

export type CaseStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed';
export type CasePriority = 'low' | 'medium' | 'high' | 'critical';
export type CaseCategory =
  | 'phishing'
  | 'malware'
  | 'account_compromise'
  | 'data_leak'
  | 'fraud'
  | 'intrusion'
  | 'vulnerability_exploitation'
  | 'other';

export type EvidenceKind =
  'file' | 'screenshot' | 'hash' | 'domain' | 'url' | 'ip' | 'analysis_result' | 'note';

/** Evidence kinds that can be created by hand in the case. */
export type ManualEvidenceKind = 'hash' | 'domain' | 'url' | 'ip' | 'note';
/** Evidence kinds that can be imported from a file granted by the user. */
export type ImportEvidenceKind = 'file' | 'screenshot';

export type HashAlgorithm = 'sha256' | 'sha1' | 'md5';

export type EntityKind = 'domain' | 'ip' | 'file' | 'hash' | 'url' | 'event' | 'case';

export type RelationKind =
  | 'related_to'
  | 'resolves_to'
  | 'communicates_with'
  | 'downloaded_from'
  | 'contains'
  | 'derived_from'
  | 'same_actor';

export type ExportFormat =
  'json' | 'indicators_csv' | 'timeline_csv' | 'inventory_csv' | 'html_report';

/** A soft removal. Removed items stay in the case with their reason. */
export interface Removal {
  at: string;
  reason: string;
}

export interface IncidentCase {
  id: string;
  identifier: string;
  name: string;
  description: string;
  /** `YYYY-MM-DD` */
  opened_on: string;
  status: CaseStatus;
  priority: CasePriority;
  category: CaseCategory;
  observations: string;
  created_at: string;
  updated_at: string;
}

export interface CaseSummary {
  id: string;
  identifier: string;
  name: string;
  status: CaseStatus;
  priority: CasePriority;
  category: CaseCategory;
  opened_on: string;
  updated_at: string;
  evidence_count: number;
  timeline_count: number;
}

export interface EvidenceItem {
  id: string;
  case_id: string;
  /** Human-readable unique reference, e.g. `EV-0123456789AB`. */
  reference: string;
  kind: EvidenceKind;
  label: string;
  /** Indicator value, or the original file name. Never a path. */
  value: string | null;
  hash_algorithm: HashAlgorithm | null;
  /** SHA-256 of the file content, computed at import. */
  sha256: string | null;
  file_size: number | null;
  media_type: string | null;
  /** Whether a hash-verified copy exists in the case vault. */
  stored_copy: boolean;
  origin: string;
  source_module: string | null;
  verdict: Verdict | null;
  risk: RiskLevel | null;
  result: AnalysisResult | null;
  notes: string;
  imported_at: string;
  removed: Removal | null;
}

export interface TimelineEntry {
  id: string;
  case_id: string;
  /** UTC. */
  occurred_at: string;
  event: string;
  evidence_id: string | null;
  author: string;
  source: string;
  description: string;
  created_at: string;
  updated_at: string;
  removed: Removal | null;
}

export interface EntityRef {
  kind: EntityKind;
  value: string;
}

export interface Relation {
  id: string;
  case_id: string;
  from: EntityRef;
  to: EntityRef;
  relation: RelationKind;
  note: string;
  created_at: string;
  removed: Removal | null;
}

/** An indicator associated with the case. Heuristic results keep their confidence; never upgraded. */
export interface IndicatorRecord {
  evidence_reference: string;
  indicator_type: string;
  value: string;
  description: string;
  source: string;
  severity: RiskLevel | null;
  confidence: Confidence | null;
  verdict: Verdict | null;
}

export interface ChangeRecord {
  id: string;
  /** `case`, `evidence`, `timeline` or `relation`. */
  entity_kind: string;
  entity_id: string;
  /** `created`, `updated` or `removed`. */
  action: string;
  field: string | null;
  old_value: string | null;
  new_value: string | null;
  actor: string;
  changed_at: string;
}

export interface CaseDetail {
  case: IncidentCase;
  evidence: EvidenceItem[];
  timeline: TimelineEntry[];
  relations: Relation[];
  indicators: IndicatorRecord[];
  history: ChangeRecord[];
}

export interface NewCase {
  name: string;
  description?: string | null;
  opened_on?: string | null;
  status?: CaseStatus | null;
  priority: CasePriority;
  category: CaseCategory;
  observations?: string | null;
}

export interface CasePatch {
  name?: string;
  description?: string;
  status?: CaseStatus;
  priority?: CasePriority;
  category?: CaseCategory;
  observations?: string;
}

export interface NewEvidence {
  kind: ManualEvidenceKind;
  label: string;
  value?: string | null;
  origin?: string | null;
  notes?: string | null;
}

export interface EvidencePatch {
  label?: string;
  origin?: string;
  notes?: string;
}

export interface NewTimelineEntry {
  /** RFC 3339 (with offset) or `YYYY-MM-DDTHH:MM` (UTC). */
  occurred_at: string;
  event: string;
  evidence_id?: string | null;
  author: string;
  source: string;
  description?: string | null;
}

export interface TimelinePatch {
  occurred_at?: string;
  event?: string;
  evidence_id?: string;
  clear_evidence?: boolean;
  author?: string;
  source?: string;
  description?: string;
}

export interface NewRelation {
  from: EntityRef;
  to: EntityRef;
  relation: RelationKind;
  note?: string | null;
}

export interface ImportEvidenceInput {
  kind: ImportEvidenceKind;
  label?: string | null;
  origin: string;
  store_copy: boolean;
}

/** Returned after an export is saved. Never contains the chosen path. */
export interface ExportReceipt {
  file_name: string;
  bytes: number;
  format: ExportFormat;
}
