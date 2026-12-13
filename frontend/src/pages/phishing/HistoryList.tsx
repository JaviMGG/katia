import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';

import { Card } from '../../components/ui/Card';
import { EmptyState } from '../../components/ui/EmptyState';
import { Button } from '../../components/ui/Button';
import { RiskBadge, VerdictBadge } from '../../components/result/VerdictBadge';
import { listPhishingHistory } from '../../services/phishing';
import { formatDateTime } from '../../utils/format';
import { History } from 'lucide-react';
import { INPUT_KIND_LABELS } from './labels';

export const PHISHING_HISTORY_KEY = ['phishing', 'history'] as const;

const PREVIEW_COUNT = 5;

/** Analyses stored by this module. Opening one loads its full report. */
export function HistoryList({
  onOpen,
  openingId,
}: {
  onOpen: (id: string) => void;
  openingId: string | null;
}) {
  const [showAll, setShowAll] = useState(false);
  const query = useQuery({
    queryKey: PHISHING_HISTORY_KEY,
    queryFn: () => listPhishingHistory(50),
  });

  const items = query.data ?? [];
  const visible = showAll ? items : items.slice(0, PREVIEW_COUNT);

  return (
    <Card title="Análisis guardados" headingId="phishing-history">
      {query.isPending && <p className="text-sm text-muted">Cargando historial…</p>}
      {query.isError && <p className="text-sm text-danger">No se pudo cargar el historial.</p>}
      {query.data && query.data.length === 0 && (
        <EmptyState
          icon={History}
          title="Sin análisis guardados"
          description="Los análisis que realices aparecerán aquí."
        />
      )}
      {items.length > 0 && (
        <>
          <ul className="flex flex-col gap-2">
            {visible.map((item) => (
              <li
                key={item.id}
                className="flex flex-col gap-2 rounded-lg border border-line bg-surface/60 p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex min-w-0 flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <VerdictBadge verdict={item.verdict} />
                    <RiskBadge risk={item.risk} />
                    <span className="text-xs text-muted">
                      {INPUT_KIND_LABELS[item.input_kind]} · {formatDateTime(item.created_at)}
                    </span>
                  </div>
                  <p className="truncate text-sm text-ink-soft" title={item.summary}>
                    {item.summary}
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => onOpen(item.id)}
                  disabled={openingId !== null}
                >
                  {openingId === item.id ? 'Abriendo…' : 'Ver informe'}
                </Button>
              </li>
            ))}
          </ul>
          {items.length > PREVIEW_COUNT && (
            <div className="mt-3">
              <Button size="sm" variant="ghost" onClick={() => setShowAll((value) => !value)}>
                {showAll ? 'Ver menos' : `Ver más (${items.length - PREVIEW_COUNT})`}
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
