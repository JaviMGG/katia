import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CircleSlash } from 'lucide-react';
import { useState } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { EmptyState } from '../../components/ui/EmptyState';
import { Section } from '../../components/ui/Section';
import { VerdictBadge, RiskBadge } from '../../components/result/VerdictBadge';
import { exposureApi } from '../../services/exposure';
import type { ExposureReport } from '../../types/exposure';
import { formatDateTime } from '../../utils/format';
import { KIND_SHORT } from './labels';
import { messageOf } from './PreviewPanel';

/** Previous checks and open alerts (new results compared with the previous comparable check). */
const PREVIEW_COUNT = 5;

export function HistorySection({ onOpen }: { onOpen: (report: ExposureReport) => void }) {
  return (
    <Section title="Historial y alertas" headingId="exposure-history-section" defaultOpen={false}>
      <div className="grid gap-5 lg:grid-cols-2">
        <HistoryList onOpen={onOpen} />
        <AlertList />
      </div>
    </Section>
  );
}

function HistoryList({ onOpen }: { onOpen: (report: ExposureReport) => void }) {
  const [error, setError] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const history = useQuery({
    queryKey: ['exposure', 'checks'],
    queryFn: () => exposureApi.listChecks(50),
  });
  const open = useMutation({
    mutationFn: (id: string) => exposureApi.getCheck(id),
    onSuccess: (report) => {
      setError(null);
      onOpen(report);
    },
    onError: (err) => setError(messageOf(err)),
  });

  return (
    <Card title="Historial de comprobaciones" headingId="exposure-history">
      {history.data && history.data.length === 0 && (
        <EmptyState
          icon={CircleSlash}
          title="Sin comprobaciones"
          description="Las comprobaciones que realices aparecerán aquí."
        />
      )}
      <ul className="flex flex-col gap-2">
        {(showAll ? (history.data ?? []) : (history.data ?? []).slice(0, PREVIEW_COUNT)).map(
          (check) => (
            <li key={check.id}>
              <button
                type="button"
                onClick={() => open.mutate(check.id)}
                className="flex w-full flex-col gap-1 rounded-lg border border-line bg-surface/60 p-3 text-left hover:border-electric-soft"
              >
                <span className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium text-ink">{check.target_display}</span>
                  <span className="text-xs text-muted">· {KIND_SHORT[check.kind]}</span>
                </span>
                <span className="flex flex-wrap items-center gap-2">
                  <VerdictBadge verdict={check.verdict} />
                  <RiskBadge risk={check.risk} />
                  {check.from_cache && (
                    <Badge tone="warning">Caché {formatDateTime(check.data_fetched_at)}</Badge>
                  )}
                </span>
                <span className="text-xs text-muted">{formatDateTime(check.created_at)}</span>
              </button>
            </li>
          ),
        )}
      </ul>
      {(history.data?.length ?? 0) > PREVIEW_COUNT && (
        <button
          type="button"
          onClick={() => setShowAll((value) => !value)}
          className="mt-3 text-xs font-medium text-electric-soft hover:text-ink"
        >
          {showAll ? 'Ver menos' : `Ver más (${(history.data?.length ?? 0) - PREVIEW_COUNT})`}
        </button>
      )}
      {error && (
        <p role="alert" className="mt-3 text-xs text-danger">
          {error}
        </p>
      )}
    </Card>
  );
}

function AlertList() {
  const queryClient = useQueryClient();
  const alerts = useQuery({
    queryKey: ['exposure', 'alerts'],
    queryFn: () => exposureApi.listAlerts(true),
  });
  const acknowledge = useMutation({
    mutationFn: (id: string) => exposureApi.acknowledgeAlert(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['exposure', 'alerts'] }),
  });

  return (
    <Card
      title="Alertas de resultados nuevos"
      headingId="exposure-alerts"
      description="Se generan cuando una comprobación muestra algo que la anterior no mostraba."
    >
      {alerts.data && alerts.data.length === 0 && (
        <EmptyState
          title="Sin alertas abiertas"
          description="No hay resultados nuevos pendientes de revisar."
        />
      )}
      <ul className="flex flex-col gap-3">
        {(alerts.data ?? []).map((alert) => (
          <li
            key={alert.id}
            className="flex flex-col gap-2 rounded-lg border border-danger/40 bg-danger/5 p-3"
          >
            <p className="text-sm font-medium text-ink">
              Nuevos resultados para {alert.target_display}
            </p>
            <ul className="list-disc pl-5 text-xs text-ink-soft">
              {alert.new_items.map((item) => (
                <li key={item.id}>{item.title}</li>
              ))}
            </ul>
            <p className="text-xs text-muted">{formatDateTime(alert.created_at)}</p>
            <div>
              <Button
                size="sm"
                onClick={() => acknowledge.mutate(alert.id)}
                disabled={acknowledge.isPending}
              >
                Marcar como revisada
              </Button>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}
