// Mirror of crates/katia-threat-intel (lookup, store, export) and katia-integrations::ioc.
// KEEP IN SYNC MANUALLY with the Rust models.

import type { AnalysisResult } from './result';

export type IndicatorKind = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'sha256' | 'sha1' | 'md5';

export interface IndicatorInfo {
  kind: IndicatorKind;
  value: string;
}

/** Manual classification chosen by the user. It is not a detection result. */
export type Classification = 'unclassified' | 'benign' | 'suspicious' | 'malicious';

export type RelationKind = 'resolves_to' | 'contains' | 'communicates_with' | 'related_to';

export type ExportFormat = 'json' | 'csv';

export interface ThreatIndicator {
  id: string;
  kind: IndicatorKind;
  value: string;
  classification: Classification;
  last_lookup_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface InvestigationNote {
  id: string;
  body: string;
  created_at: string;
  updated_at: string;
}

export interface IndicatorRef {
  kind: IndicatorKind;
  value: string;
}

export interface IndicatorRelation {
  id: string;
  relation_kind: RelationKind;
  note: string | null;
  source: IndicatorRef;
  target: IndicatorRef;
  created_at: string;
}

export interface IndicatorDetail {
  indicator: ThreatIndicator | null;
  notes: InvestigationNote[];
  relations: IndicatorRelation[];
}

export interface RecentLookup {
  id: string;
  title: string;
  created_at: string;
  result: AnalysisResult;
}
