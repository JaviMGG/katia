import { Badge, type BadgeTone } from '../../components/ui/Badge';
import type { AgentRole, AgentStep, RoleInfo, StepStatus } from '../../types/agents';
import { errorLabel, STEP_KIND_LABELS, STEP_STATUS_LABELS } from './labels';
import { formatDateTime } from '../../utils/format';

const STATUS_TONE: Record<StepStatus, BadgeTone> = {
  ok: 'safe',
  refused: 'warning',
  failed: 'danger',
  cancelled: 'neutral',
  timeout: 'warning',
};

export function roleLabel(id: AgentRole, roles: RoleInfo[]): string {
  return roles.find((role) => role.id === id)?.label ?? id;
}

/** Ordered log of steps. Refusals show their code; detail text never contains tool arguments. */
export function StepList({ steps, roles }: { steps: AgentStep[]; roles: RoleInfo[] }) {
  if (steps.length === 0) {
    return <p className="text-sm text-muted">Todavía no hay pasos registrados.</p>;
  }
  return (
    <ol className="flex flex-col gap-2" aria-label="Pasos de la ejecución">
      {steps.map((step) => (
        <li
          key={step.seq}
          className="rounded-lg border border-line bg-panel-raised/60 px-3 py-2 text-sm"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-muted">#{step.seq}</span>
            <span className="font-medium text-ink">{roleLabel(step.role, roles)}</span>
            {step.depth > 0 && <Badge tone="violet">delegado</Badge>}
            <Badge tone="blue">{STEP_KIND_LABELS[step.kind]}</Badge>
            {step.tool && <span className="font-mono text-xs text-ink-soft">{step.tool}</span>}
            <Badge tone={STATUS_TONE[step.status]}>{STEP_STATUS_LABELS[step.status]}</Badge>
            <span className="ml-auto text-xs text-muted">{formatDateTime(step.finished_at)}</span>
          </div>
          {(step.error_code || step.detail) && (
            <p className="mt-1 text-xs text-ink-soft">
              {errorLabel(step.error_code)}
              {step.error_code && step.detail ? ' · ' : ''}
              {step.detail}
            </p>
          )}
        </li>
      ))}
    </ol>
  );
}
