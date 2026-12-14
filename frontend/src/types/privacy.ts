// Mirror of crates/katia-privacy/src/{model,analysis,clean,store}.rs. KEEP IN SYNC MANUALLY.
import type { AnalysisResult, Confidence, RiskLevel, Verdict } from './result';

/** Format detected by magic bytes. `unsupported` means no inspection was possible. */
export type PrivacyFormat = 'jpeg' | 'png' | 'tiff' | 'heif' | 'pdf' | 'ooxml' | 'unsupported';

export type FindingGroup =
  | 'gps'
  | 'exif'
  | 'xmp'
  | 'text_chunk'
  | 'iptc'
  | 'comment'
  | 'document'
  | 'path'
  | 'email'
  | 'phone'
  | 'personal_id';

export interface PrivacyFinding {
  id: string;
  group: FindingGroup;
  /** Field name: EXIF tag, XMP property, PDF key, PNG keyword or pattern source field. */
  field: string;
  /** Raw value. Shown only after the user reveals it. Never persisted. */
  value: string;
  /** Value shown by default. */
  masked_value: string;
  location: string;
  /** `confirmed` = standard tag present; `heuristic` = pattern or non-standard field. */
  confidence: Confidence;
  severity: RiskLevel;
  /** Pattern that matched (`email`, `phone`, `local_path`, `es_dni`, `es_nie`, `us_ssn`), or null. */
  pattern: string | null;
}

export interface RemovalItem {
  kind: string;
  label: string;
  location: string;
  bytes: number;
}

export interface CleanPlan {
  supported: boolean;
  reason: string | null;
  removals: RemovalItem[];
  removed_bytes: number;
}

/** Returned by `privacy_analyze`. */
export interface PrivacyAnalysis {
  analysis_id: string;
  file_name: string;
  file_sha256: string;
  size_bytes: number;
  format: PrivacyFormat;
  format_label: string;
  cleanable: boolean;
  /** Shared result. Its values are masked. */
  result: AnalysisResult;
  findings: PrivacyFinding[];
  plan: CleanPlan;
  created_at: string;
}

/** Returned by `privacy_export_clean`: comparison between the original and the copy. */
export interface CleanExportReport {
  copy_file_name: string;
  original_sha256: string;
  copy_sha256: string;
  original_size: number;
  copy_size: number;
  /** Copy size minus original size, in bytes (usually negative). */
  size_delta: number;
  removed_items: number;
  removed_bytes: number;
  original_findings: number;
  /** Findings re-read from the written copy. Zero means no recognised metadata remains. */
  copy_findings: number;
  removals: RemovalItem[];
  created_at: string;
}

/** One row of the analysis history (masked summary). */
export interface PrivacyAnalysisSummary {
  id: string;
  file_name: string;
  format: PrivacyFormat;
  verdict: Verdict;
  risk: RiskLevel;
  findings_count: number;
  gps_present: boolean;
  created_at: string;
}

/** Stored analysis loaded from history (masked only). */
export interface PrivacyStoredAnalysis {
  id: string;
  file_name: string;
  format: string;
  verdict: Verdict;
  risk: RiskLevel;
  findings_count: number;
  gps_present: boolean;
  created_at: string;
  result: AnalysisResult;
}
