// Mirror of crates/katia-core/src/result.rs. KEEP IN SYNC MANUALLY.
// Any change to the Rust model must be reflected here in the same change.

/** Five distinct verdict states. `no_known_detections` never means "safe". */
export type Verdict =
  | 'malicious_confirmed'
  | 'suspicious_heuristic'
  | 'no_known_detections'
  | 'not_analyzed'
  | 'unknown';

export type RiskLevel = 'unknown' | 'low' | 'medium' | 'high' | 'critical';

/** How a finding was established. `ai_interpretation` is never a verified detection. */
export type Confidence = 'confirmed' | 'heuristic' | 'ai_interpretation';

export interface Evidence {
  label: string;
  value: string;
  source: string;
}

export interface Indicator {
  id: string;
  kind: string;
  title: string;
  detail: string;
  severity: RiskLevel;
  confidence: Confidence;
  evidence: Evidence[];
}

export type SourceState = 'connected' | 'disconnected' | 'error' | 'not_configured' | 'offline';

export interface SourceStatus {
  source: string;
  state: SourceState;
  last_sync: string | null;
  limits: string | null;
  terms: string | null;
}

export interface AnalysisResult {
  tool: string;
  summary: string;
  risk: RiskLevel;
  verdict: Verdict;
  indicators: Indicator[];
  evidence: Evidence[];
  sources: SourceStatus[];
  analyzed_at: string;
  limitations: string[];
  recommendations: string[];
}
