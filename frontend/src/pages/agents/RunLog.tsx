import { useQuery } from '@tanstack/react-query';

import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { Section } from '../../components/ui/Section';
import { EmptyState } from '../../components/ui/EmptyState';
import { ResultLayout } from '../../components/result/ResultLayout';
import { VerdictBadge } from '../../components/result/VerdictBadge';
import { agentsApi } from '../../services/agents';
import type { RoleInfo, RunStatus, RunSummary } from '../../types/agents';
import { formatDateTime } from '../../utils/format';
import { History } from 'lucide-react';
import { errorLabel, RUN_STATUS_LABELS } from './labels';
import { StepList } from './StepList';

const STATUS_TONE: Record<RunStatus, BadgeTone> = {
  running: 'blue',
  completed: 'safe',
  cancelled: 'neutral',
  failed: 'danger',
  iteration_limit: 'warning',
  timeout: 'warning',
  budget_exceeded: 'warning',
};

export function RunLog({
  runs,
  roles,
  selectedId,
  onSelect,
}: {
  runs: RunSummary[];
  roles: RoleInfo[];
  selectedId: string | null;
  onSelect: (runId: string) => void;
}) {
  return (
    <Section
      title="Ejecuciones anteriores"
      headingId="agents-log"
      defaultOpen={false}
      description="Solo se guardan metadatos: la solicitud, los argumentos y el contenido analizado no se almacenan."
      meta={String(runs.length)}
    >
      {runs.length === 0 ? (
        <EmptyState
          icon={History}
          title="Sin ejecuciones"
          description="Las ejecuciones que inicies aparecerán aquí."
        />
      ) : (
        <ul className="flex flex-col gap-2">
          {runs.map((run) => (
            <li key={run.run_id}>
              <button
                type="button"
                onClick={() => onSelect(run.run_id)}
                aria-pressed={selectedId === run.run_id}
                className="flex w-full flex-wrap items-center gap-2 rounded-lg border border-line px-3 py-2 text-left text-sm hover:border-electric-soft aria-pressed:border-electric-soft"
              >
                <Badge tone={STATUS_TONE[run.status]}>{RUN_STATUS_LABELS[run.status]}</Badge>
                {run.verdict && <VerdictBadge verdict={run.verdict} />}
                <span className="text-ink">{run.request_label}</span>
                <span className="text-xs text-muted">{formatDateTime(run.started_at)}</span>
                {run.error_code && (
                  <span className="text-xs text-warning">{errorLabel(run.error_code)}</span>
                )}
              </button>
            </li>
          ))}
        </ul>
      )}
      {selectedId && <RunDetail runId={selectedId} roles={roles} />}
    </Section>
  );
}

function RunDetail({ runId, roles }: { runId: string; roles: RoleInfo[] }) {
  const detail = useQuery({
    queryKey: ['agents', 'run', runId],
    queryFn: () => agentsApi.getRun(runId),
  });
  if (detail.isPending) {
    return <p className="mt-4 text-sm text-muted">Cargando ejecución…</p>;
  }
  if (detail.isError) {
    return <p className="mt-4 text-sm text-danger">No se pudo cargar la ejecución.</p>;
  }
  return (
    <div className="mt-4 flex flex-col gap-4 border-t border-line pt-4">
      {detail.data.result && <ResultLayout result={detail.data.result} />}
      <Section
        title="Pasos de la ejecución"
        headingId="agents-run-steps"
        defaultOpen={false}
        meta={String(detail.data.steps.length)}
      >
        <StepList steps={detail.data.steps} roles={roles} />
      </Section>
    </div>
  );
}
