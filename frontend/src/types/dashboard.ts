// Mirror of the backend DTOs returned by `dashboard_summary` and `history_list`.
// The backend serializes these with camelCase keys. KEEP IN SYNC MANUALLY with the Rust side.

import type { AuditEvent } from './app';
import type { RiskLevel, SourceStatus, Verdict } from './result';

/** One stored analysis, as returned by `history_list` and `dashboard_summary.recentAnalyses`. */
export interface RecentAnalysis {
  id: string;
  /** Tool identifier as stored by the backend (for example the tool name of the analysis). */
  tool: string;
  title: string;
  verdict: Verdict;
  risk: RiskLevel;
  analyzedAt: string;
}

/** One audit entry shown in the dashboard's recent activity. Same shape as the backend AuditEvent. */
export type RecentActivity = AuditEvent;

export interface AiStatusSummary {
  configured: boolean;
  providerName: string | null;
  /** Connection state code from the backend (for example `connected`, `no_provider`). */
  status: string;
}

export interface DashboardSummary {
  recentAnalyses: RecentAnalysis[];
  openCases: number;
  vulnerabilityFindingsCount: number;
  integrations: SourceStatus[];
  ai: AiStatusSummary;
  recentActivity: RecentActivity[];
}
