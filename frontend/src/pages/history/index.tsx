import { useQuery } from '@tanstack/react-query';
import { History, RefreshCw } from 'lucide-react';
import { useState } from 'react';

import { AsyncError } from '../../components/ui/AsyncError';
import { Button } from '../../components/ui/Button';
import { EmptyState } from '../../components/ui/EmptyState';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { dashboardApi, dashboardQueryKeys } from '../../services/dashboard';
import { AnalysisList } from './AnalysisList';
import { LIST_PREVIEW_SIZE, ShowMoreButton } from './ShowMoreButton';

const HISTORY_LIMIT = 200;

export default function HistoryPage() {
  const history = useQuery({
    queryKey: dashboardQueryKeys.history(HISTORY_LIMIT),
    queryFn: () => dashboardApi.listHistory(HISTORY_LIMIT),
  });
  const [expanded, setExpanded] = useState(false);
  const items = history.data ?? [];
  const visible = expanded ? items : items.slice(0, LIST_PREVIEW_SIZE);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Historial"
        description={`Análisis guardados en este equipo, del más reciente al más antiguo (hasta ${HISTORY_LIMIT}). Se borran según la retención configurada en Ajustes.`}
        action={
          <Button size="sm" onClick={() => void history.refetch()} disabled={history.isFetching}>
            <RefreshCw
              size={14}
              aria-hidden="true"
              className={history.isFetching ? 'animate-spin' : ''}
            />
            {history.isFetching ? 'Actualizando…' : 'Actualizar'}
          </Button>
        }
      />

      <Section title="Análisis guardados" collapsible={false} headingId="history-list-heading">
        {history.isPending && <p className="text-sm text-muted">Cargando historial…</p>}

        {history.isError && (
          <AsyncError
            title="No se pudo cargar el historial"
            error={history.error}
            onRetry={() => void history.refetch()}
            retrying={history.isFetching}
          />
        )}

        {history.data && items.length === 0 && (
          <EmptyState
            icon={History}
            title="No hay investigaciones guardadas"
            description="Cuando una herramienta guarde un análisis, aparecerá aquí."
          />
        )}

        {items.length > 0 && (
          <>
            <AnalysisList items={visible} />
            <ShowMoreButton
              total={items.length}
              expanded={expanded}
              onToggle={() => setExpanded((value) => !value)}
            />
          </>
        )}
      </Section>
    </div>
  );
}
