import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';

import { VerdictBadge } from '../../components/result/VerdictBadge';
import { Button } from '../../components/ui/Button';
import { DataList, type DataListItem } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { Section } from '../../components/ui/Section';
import { command } from '../../services/tauri';
import type { AnalysisResult } from '../../types/result';
import { formatDateTime } from '../../utils/format';
import { errorMessage } from './format';

const PREVIEW_COUNT = 5;

/** Recent lookups from history. Opening one shows its stored result, with its original date. */
export function HistoryList({
  onOpen,
}: {
  onOpen: (value: string, result: AnalysisResult) => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const history = useQuery({
    queryKey: ['threat', 'history'],
    queryFn: () => command('threat_recent_lookups', { limit: 20 }),
  });

  const entries = history.data ?? [];
  const visible = showAll ? entries : entries.slice(0, PREVIEW_COUNT);
  const items: DataListItem[] = visible.map((item) => ({
    id: item.id,
    title: item.title,
    meta: formatDateTime(item.created_at),
    trailing: (
      <>
        <VerdictBadge verdict={item.result.verdict} />
        <Button size="sm" onClick={() => onOpen(item.title, item.result)}>
          Abrir
        </Button>
      </>
    ),
  }));

  return (
    <Section
      title="Historial de consultas"
      headingId="ti-history"
      defaultOpen={false}
      description="Últimas consultas guardadas en este equipo."
      meta={history.data ? String(entries.length) : undefined}
    >
      {history.isPending && <p className="text-sm text-muted">Cargando historial…</p>}
      {history.isError && <p className="text-sm text-danger">{errorMessage(history.error)}</p>}
      {history.data && entries.length === 0 && (
        <EmptyState
          title="Sin consultas"
          description="Las consultas que realices aparecerán aquí."
        />
      )}
      {items.length > 0 && <DataList items={items} label="Historial de consultas" />}
      {entries.length > PREVIEW_COUNT && (
        <button
          type="button"
          onClick={() => setShowAll((value) => !value)}
          className="mt-3 text-xs font-medium text-electric-soft hover:text-ink"
        >
          {showAll ? 'Ver menos' : `Ver más (${entries.length - PREVIEW_COUNT})`}
        </button>
      )}
    </Section>
  );
}
