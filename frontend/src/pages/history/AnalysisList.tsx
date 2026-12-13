import { Link } from 'react-router-dom';

import { VerdictBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { APP_ROUTES } from '../../routes';
import type { RecentAnalysis } from '../../types/dashboard';
import { RISK_LABELS } from '../../utils/labels';
import { formatDateTime } from '../../utils/format';

/** Finds the tool page for a stored tool identifier, or null when no route matches. */
export function routeForTool(tool: string) {
  const normalized = tool.trim().toLowerCase().replace(/_/g, '-');
  return APP_ROUTES.find((route) => route.path !== '/' && route.slug === normalized) ?? null;
}

/** List of stored analyses. Rows link to their tool page when one exists; otherwise they are text. */
export function AnalysisList({ items }: { items: RecentAnalysis[] }) {
  return (
    <ul className="flex flex-col divide-y divide-line">
      {items.map((item) => {
        const route = routeForTool(item.tool);
        const content = (
          <>
            <div className="flex min-w-0 flex-col gap-1">
              <span className="truncate text-sm font-medium text-ink">{item.title}</span>
              <span className="text-xs text-muted">
                {route?.label ?? item.tool} · {formatDateTime(item.analyzedAt)}
              </span>
            </div>
            <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">
              <VerdictBadge verdict={item.verdict} />
              <Badge tone="neutral">Riesgo: {RISK_LABELS[item.risk]}</Badge>
            </div>
          </>
        );
        return (
          <li key={item.id}>
            {route ? (
              <Link
                to={route.path}
                className="flex items-center justify-between gap-4 rounded-lg px-2 py-3 transition-colors hover:bg-panel-raised focus-visible:outline-2 focus-visible:outline-electric-soft"
              >
                {content}
              </Link>
            ) : (
              <div className="flex items-center justify-between gap-4 px-2 py-3">{content}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}
