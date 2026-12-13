import { command } from './tauri';

/** Query keys for the dashboard and history views. Shared so refetch and invalidation match. */
export const dashboardQueryKeys = {
  summary: ['dashboard', 'summary'] as const,
  history: (limit: number) => ['history', 'list', limit] as const,
  audit: (limit: number) => ['audit', 'events', limit] as const,
};

export const dashboardApi = {
  /** Aggregated dashboard data from the backend. No security score is computed here. */
  summary: () => command('dashboard_summary'),
  /** Stored analyses, newest first. */
  listHistory: (limit: number) => command('history_list', { limit }),
};
