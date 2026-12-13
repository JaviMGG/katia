// Mirror of crates/katia-link-inspector (analysis.rs, normalize.rs, remote.rs, qr.rs, store.rs).
// KEEP IN SYNC MANUALLY with the Rust serialization (snake_case, internally tagged enums).

import type { AnalysisResult, RiskLevel, Verdict } from './result';

/** Normalized view of a URL. `registrable_domain` comes from the public suffix list. */
export interface UrlView {
  url: string;
  scheme: string;
  scheme_assumed: boolean;
  host_ascii: string | null;
  host_unicode: string | null;
  registrable_domain: string | null;
  subdomains: string[];
  port: number | null;
  path: string;
  query: string | null;
}

/** One exchange in the redirect chain. Query strings and credentials are never included. */
export interface RedirectHop {
  url: string;
  status: number;
  location: string | null;
}

export type ProbeOutcome =
  | { state: 'completed' }
  | { state: 'too_many_redirects' }
  | { state: 'blocked'; url: string; reason: string }
  | { state: 'tls_failed'; url: string; reason: string }
  | { state: 'failed'; url: string; reason: string }
  | { state: 'timed_out' };

export interface RedirectChain {
  hops: RedirectHop[];
  final_url: string | null;
  outcome: ProbeOutcome;
}

export interface LinkAnalysis {
  result: AnalysisResult;
  view: UrlView;
  redirect: RedirectChain | null;
}

/** A QR payload. `is_url` payloads are analyzed as text; they are never opened. */
export interface QrPayloadAnalysis {
  index: number;
  text: string;
  is_url: boolean;
  analysis: LinkAnalysis | null;
}

export type LinkSourceKind = 'url' | 'qr';

export type RecordDetails =
  | { kind: 'url'; view: UrlView; redirect: RedirectChain | null }
  | { kind: 'qr'; file_name: string; payloads: QrPayloadAnalysis[] };

/** A stored analysis (`link_analysis`). */
export interface LinkRecord {
  id: string;
  source_kind: LinkSourceKind;
  input_text: string;
  host: string | null;
  verdict: Verdict;
  risk: RiskLevel;
  remote_checked: boolean;
  result: AnalysisResult;
  details: RecordDetails;
  created_at: string;
}
