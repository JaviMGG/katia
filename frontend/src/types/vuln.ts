// Mirror of crates/katia-vulnerability (model.rs, scan.rs, store.rs). KEEP IN SYNC MANUALLY.
// Scores are never computed by KATIA: `severity_label` and `severity_vectors` are shown as the source provides them.

import type { AnalysisResult, RiskLevel } from './result';

/** Ecosystems as named by KATIA (serialized). `crates` is crates.io, `pypi` is PyPI. */
export type VulnEcosystem = 'crates' | 'npm' | 'pypi' | 'go';

/** Supported manifest and lockfile formats (snake_case, serialized). */
export type ManifestFormat =
  | 'cargo_lock'
  | 'cargo_toml'
  | 'package_lock_json'
  | 'pnpm_lock'
  | 'yarn_lock'
  | 'requirements_txt'
  | 'pyproject_toml'
  | 'poetry_lock'
  | 'uv_lock'
  | 'go_mod'
  | 'go_sum';

/** `direct` is `true` (direct), `false` (transitive) or `null` (the format does not say). */
export type DirectStatus = boolean | null;

export type VulnProvenance = 'live' | 'cached' | 'stale' | 'unavailable';

export type VulnVerification = 'source_record' | 'withdrawn' | 'detail_unavailable';

export interface VulnReference {
  kind: string;
  url: string;
}

export interface VulnFinding {
  vuln_id: string;
  aliases: string[];
  ecosystem: VulnEcosystem;
  package: string;
  version: string;
  direct: DirectStatus;
  source_file: string;
  affected_range: string | null;
  fixed_versions: string[];
  /** Severity label as provided by the source (e.g. HIGH). Null when the source gives none. */
  severity_label: string | null;
  /** CVSS and similar vectors as provided by the source. */
  severity_vectors: string[];
  risk: RiskLevel;
  summary: string | null;
  details: string | null;
  published: string | null;
  modified: string | null;
  references: VulnReference[];
  verification: VulnVerification;
  provenance: VulnProvenance;
  data_fetched_at: string | null;
}

export interface Unanalyzed {
  ecosystem: VulnEcosystem;
  name: string;
  reason: string;
}

export interface DataSummary {
  live: number;
  cached: number;
  stale: number;
  unavailable: number;
  truncated: number;
  oldest_data_at: string | null;
}

export interface VulnScanReport {
  scan_id: string;
  created_at: string;
  file_name: string;
  format: ManifestFormat;
  file_sha256: string;
  offline: boolean;
  dependency_count: number;
  direct_count: number | null;
  queried_count: number;
  unanalyzed: Unanalyzed[];
  parse_warnings: string[];
  findings: VulnFinding[];
  data: DataSummary;
  result: AnalysisResult;
}

export interface ScanSummary {
  scan_id: string;
  created_at: string;
  file_name: string;
  verdict: AnalysisResult['verdict'];
  risk: RiskLevel;
  finding_count: number;
  offline: boolean;
  oldest_data_at: string | null;
}

export interface ScanComparison {
  base_scan_id: string;
  other_scan_id: string;
  new_findings: VulnFinding[];
  resolved_findings: VulnFinding[];
  unchanged_count: number;
}
