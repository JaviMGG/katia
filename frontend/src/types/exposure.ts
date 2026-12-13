// Mirror of crates/katia-exposure/src/{model,generic,service}.rs. KEEP IN SYNC MANUALLY.
import type { AnalysisResult, RiskLevel, Verdict } from './result';

export type CheckKind = 'email' | 'domain_dns' | 'domain_ownership' | 'domain_breach';

export type ProviderKind = 'hibp' | 'generic_http';

export interface GenericHttpConfig {
  base_url: string;
  email_path: string;
  domain_path: string | null;
  auth_header: string | null;
  results_pointer: string;
  name_field: string;
}

export interface ProviderView {
  id: string;
  kind: ProviderKind;
  label: string;
  base_url: string | null;
  enabled: boolean;
  has_api_key: boolean;
  authorization_confirmed: boolean;
  created_at: string;
}

/** Write-only fields: `api_key` is sent once and never returned. */
export interface ProviderInput {
  id: string | null;
  kind: ProviderKind;
  label: string;
  base_url: string | null;
  enabled: boolean;
  authorization_confirmed: boolean;
  api_key: string | null;
  clear_api_key: boolean;
  generic: GenericHttpConfig | null;
}

export interface CheckInput {
  kind: CheckKind;
  value: string;
  provider_id: string | null;
}

export interface PreviewField {
  name: string;
  value: string;
  purpose: string;
}

export interface CheckPreview {
  preview_id: string;
  kind: CheckKind;
  target_display: string;
  provider_label: string | null;
  destination: string;
  fields: PreviewField[];
  offline: boolean;
  notes: string[];
  expires_at: string;
}

export interface CheckSummary {
  id: string;
  kind: CheckKind;
  target_display: string;
  provider_label: string | null;
  verdict: Verdict;
  risk: RiskLevel;
  from_cache: boolean;
  data_fetched_at: string | null;
  created_at: string;
}

export interface AlertItem {
  id: string;
  title: string;
}

export interface ExposureAlert {
  id: string;
  check_id: string;
  previous_check_id: string;
  target_display: string;
  new_items: AlertItem[];
  created_at: string;
  acknowledged: boolean;
}

export interface ExposureReport {
  check: CheckSummary;
  result: AnalysisResult;
  new_alerts: ExposureAlert[];
}

export interface OwnershipChallenge {
  domain: string;
  record_name: string;
  record_value: string;
  expires_at: string;
  instructions: string[];
}
