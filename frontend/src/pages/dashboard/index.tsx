import { useQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { Link } from 'react-router-dom';

import { AsyncError } from '../../components/ui/AsyncError';
import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DataList } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { StatCard } from '../../components/ui/StatCard';
import { dashboardApi, dashboardQueryKeys } from '../../services/dashboard';
import { APP_ROUTES } from '../../routes';
import type { AuditActor } from '../../types/app';
import type { DashboardSummary } from '../../types/dashboard';
import type { SourceState } from '../../types/result';
import { formatDateTime } from '../../utils/format';
import { SOURCE_STATE_LABELS } from '../../utils/labels';
import { AnalysisList } from '../history/AnalysisList';

/** Spanish labels for the AI connection state codes. Unknown codes are shown as unknown. */
const AI_STATUS_LABELS: Record<string, string> = {
  connected: 'Conectado',
  disabled: 'Desactivada',
  no_provider: 'Sin proveedor',
  disconnected: 'Desconectado',
  invalid_response: 'Respuesta no válida',
  timeout: 'Tiempo agotado',
  error: 'Error del proveedor',
};

const SOURCE_TONE: Record<SourceState, BadgeTone> = {
  connected: 'safe',
  disconnected: 'warning',
  error: 'danger',
  not_configured: 'neutral',
  offline: 'neutral',
};

/** How many rows each list shows on the dashboard. Full lists live in their own pages. */
const PREVIEW_SIZE = 5;

/** The backend sends the audit actor as an object ({ kind: 'user' } ...), never as text. */
function actorText(actor: AuditActor): string {
  switch (actor.kind) {
    case 'user':
      return 'Usuario';
    case 'system':
      return 'Sistema';
    case 'agent':
      return 'Agente';
  }
}

/**
 * Ten tools in the personal security and security research sections. Computed at render time:
 * routes.ts imports this page, so reading APP_ROUTES at module load would hit a circular import.
 */
function toolRoutes() {
  return APP_ROUTES.filter((route) => route.section === 'personal' || route.section === 'research');
}

export default function DashboardPage() {
  const summary = useQuery({
    queryKey: dashboardQueryKeys.summary,
    queryFn: dashboardApi.summary,
  });

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Panel"
        description="Resumen de lo guardado en este equipo."
        action={
          <Button
            size="sm"
            onClick={() => void summary.refetch()}
            disabled={summary.isFetching}
            aria-label="Actualizar panel"
          >
            <RefreshCw
              size={14}
              aria-hidden="true"
              className={summary.isFetching ? 'animate-spin' : ''}
            />
            {summary.isFetching ? 'Actualizando…' : 'Actualizar'}
          </Button>
        }
      />

      {summary.isPending && <p className="text-sm text-muted">Cargando panel…</p>}

      {summary.isError && (
        <Card headingId="dashboard-error">
          <AsyncError
            title="No se pudo cargar el panel"
            error={summary.error}
            onRetry={() => void summary.refetch()}
            retrying={summary.isFetching}
          />
        </Card>
      )}

      {summary.data && <DashboardContent data={summary.data} />}
    </div>
  );
}

function DashboardContent({ data }: { data: DashboardSummary }) {
  const total = data.integrations.length;
  const connected = data.integrations.filter((source) => source.state === 'connected').length;
  const recentAnalyses = data.recentAnalyses.slice(0, PREVIEW_SIZE);

  return (
    <>
      <section aria-label="Resumen" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Casos abiertos" value={data.openCases} hint="Investigaciones sin cerrar" />
        <StatCard
          label="Hallazgos de vulnerabilidad"
          value={data.vulnerabilityFindingsCount}
          hint="Del análisis de dependencias"
        />
        <StatCard
          label="Integraciones conectadas"
          value={`${connected} de ${total}`}
          hint={total === 0 ? 'Ninguna configurada' : 'Son opcionales'}
        />
        <StatCard
          label="Estado de IA"
          value={
            data.ai.configured
              ? (AI_STATUS_LABELS[data.ai.status] ?? 'Desconocido')
              : 'No configurada'
          }
          hint={
            data.ai.configured && data.ai.providerName
              ? data.ai.providerName
              : 'KATIA funciona sin IA'
          }
        />
      </section>

      <Section title="Últimos análisis" collapsible={false} headingId="dashboard-recent-analyses">
        {data.recentAnalyses.length === 0 ? (
          <EmptyState
            title="Todavía no hay análisis guardados"
            description="Los resultados de las herramientas aparecerán aquí."
          />
        ) : (
          <>
            <AnalysisList items={recentAnalyses} />
            {data.recentAnalyses.length > PREVIEW_SIZE && (
              <div className="mt-3 flex justify-center">
                <Link
                  to="/history"
                  className="text-xs font-medium text-electric-soft hover:text-ink"
                >
                  Ver todo el historial
                </Link>
              </div>
            )}
          </>
        )}
      </Section>

      <Section title="Accesos rápidos" collapsible={false} headingId="dashboard-quick-access">
        <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
          {toolRoutes().map((route) => {
            const Icon = route.icon;
            return (
              <li key={route.slug}>
                <Link
                  to={route.path}
                  className="flex h-full flex-col items-center justify-center gap-2 rounded-lg border border-line bg-panel-raised/60 px-2 py-3 text-center text-xs leading-snug text-ink-soft transition-colors hover:border-electric-soft hover:text-ink focus-visible:outline-2 focus-visible:outline-electric-soft"
                >
                  <Icon size={18} aria-hidden="true" className="text-electric-soft" />
                  <span>{route.label}</span>
                </Link>
              </li>
            );
          })}
        </ul>
      </Section>

      <Section title="Actividad reciente" defaultOpen={false} headingId="dashboard-activity">
        {data.recentActivity.length === 0 ? (
          <EmptyState
            title="Sin actividad registrada"
            description="Las acciones se registran en la sección Actividad."
          />
        ) : (
          <DataList
            label="Actividad reciente"
            items={data.recentActivity.slice(0, PREVIEW_SIZE).map((item) => ({
              id: item.id,
              title: item.action,
              subtitle: actorText(item.actor),
              meta: formatDateTime(item.occurred_at),
            }))}
          />
        )}
      </Section>

      <Section
        title="Integraciones"
        defaultOpen={false}
        headingId="dashboard-integrations"
        meta={`${connected} de ${total} conectadas`}
      >
        {total === 0 ? (
          <EmptyState
            title="Sin fuentes configuradas"
            description="Las integraciones son opcionales. KATIA funciona sin ellas."
            action={
              <Link
                to="/integrations"
                className="text-xs font-medium text-electric-soft hover:text-ink"
              >
                Gestionar integraciones
              </Link>
            }
          />
        ) : (
          <DataList
            label="Integraciones"
            items={data.integrations.map((source) => ({
              id: source.source,
              title: source.source,
              trailing: (
                <Badge tone={SOURCE_TONE[source.state]}>{SOURCE_STATE_LABELS[source.state]}</Badge>
              ),
            }))}
          />
        )}
      </Section>
    </>
  );
}
