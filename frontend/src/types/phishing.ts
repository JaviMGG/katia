// Mirror of crates/katia-phishing/src/model.rs. KEEP IN SYNC MANUALLY.
// Any change to the Rust model must be reflected here in the same change.

import type { AnalysisResult, RiskLevel, Verdict } from './result';

/** What the user submitted. `eml` comes from a granted file only. */
export type PhishingInputKind = 'text' | 'sms' | 'conversation' | 'url' | 'headers' | 'eml';

/** Kinds accepted for pasted content (`analyze_phishing_text`). */
export type PhishingTextKind = Exclude<PhishingInputKind, 'eml'>;

export type LinkOrigin = 'text' | 'bare_domain' | 'html_anchor' | 'html_resource';

export interface ExtractedLink {
  /** URL as found (HTML hrefs verbatim). Displayed as text only; never opened. */
  url: string;
  origin: LinkOrigin;
  host: string | null;
  /** Registrable domain (eTLD+1), when known. */
  domain: string | null;
  /** Text shown to the reader, for HTML anchors only. */
  visible_text: string | null;
}

export interface DomainCount {
  domain: string;
  occurrences: number;
}

export type AuthState = 'pass' | 'fail' | 'other' | 'no_information';

export interface AuthCheck {
  /** `spf`, `dkim` or `dmarc`. */
  mechanism: string;
  state: AuthState;
  /** Raw result word reported by the receiving server. */
  result: string | null;
  /** Header where the result was read. */
  source: string | null;
}

export interface SenderSummary {
  display_name: string | null;
  from_address: string | null;
  from_domain: string | null;
  reply_to: string | null;
  return_path: string | null;
  dkim_domain: string | null;
  received_hops: number;
}

export interface AttachmentInfo {
  name: string;
  content_type: string | null;
  size_bytes: number;
  sha256: string;
}

export interface PhishingReport {
  result: AnalysisResult;
  input_kind: PhishingInputKind;
  input_sha256: string;
  input_bytes: number;
  links: ExtractedLink[];
  domains: DomainCount[];
  sender: SenderSummary | null;
  auth: AuthCheck[];
  attachments: AttachmentInfo[];
}

export interface PhishingHistoryItem {
  id: string;
  input_kind: PhishingInputKind;
  verdict: Verdict;
  risk: RiskLevel;
  indicator_count: number;
  summary: string;
  created_at: string;
}
