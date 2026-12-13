import { useQuery } from '@tanstack/react-query';
import { Activity, RefreshCw } from 'lucide-react';
import { useState } from 'react';

import { AsyncError } from '../../components/ui/AsyncError';
import { Button } from '../../components/ui/Button';
import { DataList } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { dashboardQueryKeys } from '../../services/dashboard';
import { command } from '../../services/tauri';
import type { AuditActor, AuditOutcome } from '../../types/app';
import { formatDateTime } from '../../utils/format';
import { LIST_PREVIEW_SIZE, ShowMoreButton } from '../history/ShowMoreButton';

const ACTIVITY_LIMIT = 200;

const OUTCOME_LABELS: Record<AuditOutcome, string> = {
  success: 'Correcto',
  denied: 'Denegado',
  failed: 'Fallido',
  cancelled: 'Cancelado',
};

function actorLabel(actor: AuditActor): string {
  switch (actor.kind) {
    case 'user':
      return 'Usuario';
    case 'system':
      return 'Sistema';
    case 'agent':
      return 'Agente';
  }
}

export default function ActivityPage() {
  const events = useQuery({
    queryKey: dashboardQueryKeys.audit(ACTIVITY_LIMIT),
    queryFn: () => command('list_audit_events', { limit: ACTIVITY_LIMIT }),
  });
  const [expanded, setExpanded] = useState(false);
  const items = events.data ?? [];
  const visible = expanded ? items : items.slice(0, LIST_PREVIEW_SIZE);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Actividad"
        description={`Acciones registradas por la aplicación, de la más reciente a la más antigua (hasta ${ACTIVITY_LIMIT}). Es solo de lectura.`}
        action={
          <Button size="sm" onClick={() => void events.refetch()} disabled={events.isFetching}>
            <RefreshCw
              size={14}
              aria-hidden="true"
              className={events.isFetching ? 'animate-spin' : ''}
            />
            {events.isFetching ? 'Actualizando…' : 'Actualizar'}
          </Button>
        }
      />

      <Section title="Registro" collapsible={false} headingId="activity-list-heading">
        {events.isPending && <p className="text-sm text-muted">Cargando actividad…</p>}

        {events.isError && (
          <AsyncError
            title="No se pudo cargar la actividad"
            error={events.error}
            onRetry={() => void events.refetch()}
            retrying={events.isFetching}
          />
        )}

        {events.data && items.length === 0 && (
          <EmptyState
            icon={Activity}
            title="Sin eventos registrados"
            description="Las acciones de la aplicación aparecerán aquí."
          />
        )}

        {items.length > 0 && (
          <>
            <DataList
              label="Eventos de actividad"
              items={visible.map((event) => ({
                id: event.id,
                title: event.action,
                subtitle: `${event.tool ?? 'Sin herramienta'} · ${OUTCOME_LABELS[event.outcome]} · ${actorLabel(event.actor)}`,
                meta: formatDateTime(event.occurred_at),
              }))}
            />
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
