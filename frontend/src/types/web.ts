// Mirror of crates/katia-web-audit/src/model.rs. KEEP IN SYNC MANUALLY.
import type { AnalysisResult, Confidence, Evidence, RiskLevel, Verdict } from './result';

/** `error` means the check could not be evaluated. It is never a pass. */
export type CheckStatus = 'pass' | 'warning' | 'fail' | 'info' | 'error';

export interface CheckResult {
  id: string;
  category: string;
  title: string;
  status: CheckStatus;
  /** Severity of the finding; null when the check passed or produced no finding. */
  severity: RiskLevel | null;
  confidence: Confidence;
  detail: string;
  evidence: Evidence[];
  recommendation: string | null;
  /** Plain-text references. The UI must never open them automatically. */
  references: string[];
}

export interface WebAuditReport {
  audit_id: string;
  domain: string;
  checked_at: string;
  checks: CheckResult[];
  result: AnalysisResult;
}

export interface AuthorizedDomain {
  domain: string;
  confirmed_at: string;
  confirmation_version: string;
}

export interface AuditSummary {
  audit_id: string;
  domain: string;
  checked_at: string;
  verdict: Verdict;
  risk: RiskLevel;
}
