import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Section } from '../../components/ui/Section';
import { ResultLayout } from '../../components/result/ResultLayout';
import type { AgentStep, ExecutionMode, RoleInfo, RunReport, RunStatus } from '../../types/agents';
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

const MODE_LABELS: Record<ExecutionMode, string> = {
  tool_calling: 'Llamadas nativas a herramientas',
  json_plan: 'Plan JSON validado por KATIA (alternativa)',
};

/** State of the run shown on screen. Steps arrive while `status` is `running`. */
export interface LiveRun {
  runId: string | null;
  mode: ExecutionMode | null;
  steps: AgentStep[];
  status: RunStatus | 'starting';
  report: RunReport | null;
  error: string | null;
}

export function RunView({
  live,
  roles,
  onCancel,
}: {
  live: LiveRun | null;
  roles: RoleInfo[];
  onCancel: () => void;
}) {
  if (!live) {
    return null;
  }
  const running = live.status === 'running' || live.status === 'starting';
  return (
    <Section collapsible={false} title="Ejecución actual" headingId="agents-live">
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={live.status === 'starting' ? 'blue' : STATUS_TONE[live.status]}>
            {live.status === 'starting' ? 'Iniciando' : RUN_STATUS_LABELS[live.status]}
          </Badge>
          {live.mode && <Badge tone="violet">{MODE_LABELS[live.mode]}</Badge>}
          {live.report && (
            <span className="text-xs text-muted">Iteraciones: {live.report.iterations}</span>
          )}
          {running && live.runId && (
            <div className="ml-auto">
              <Button variant="danger" size="sm" onClick={onCancel}>
                Cancelar
              </Button>
            </div>
          )}
        </div>
        {live.error && (
          <p role="alert" className="text-sm text-danger">
            {live.error}
          </p>
        )}
        {live.report?.error_code && (
          <p className="text-sm text-warning">Motivo: {errorLabel(live.report.error_code)}</p>
        )}
        {live.report?.result ? (
          <ResultLayout result={live.report.result} />
        ) : (
          running && (
            <p className="text-sm text-muted">
              La ejecución está en curso. El resultado aparecerá aquí al terminar.
            </p>
          )
        )}
        <Section
          title="Pasos de la ejecución"
          headingId="agents-live-steps"
          defaultOpen={false}
          meta={String(live.steps.length)}
        >
          <StepList steps={live.steps} roles={roles} />
        </Section>
      </div>
    </Section>
  );
}
