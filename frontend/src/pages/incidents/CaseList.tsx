import type { CaseSummary } from '../../types/incidents';
import { Badge } from '../../components/ui/Badge';
import { EmptyState } from '../../components/ui/EmptyState';
import { Siren } from 'lucide-react';
import { CATEGORY_LABELS, PRIORITY_LABELS, STATUS_LABELS } from './labels';
import { PRIORITY_TONE, STATUS_TONE } from './shared';
import { formatDateTime } from '../../utils/format';

export function CaseList({
  cases,
  selectedId,
  onSelect,
}: {
  cases: CaseSummary[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  if (cases.length === 0) {
    return (
      <EmptyState icon={Siren} title="Sin casos" description="Todavía no hay casos de incidente." />
    );
  }
  return (
    <ul className="flex flex-col gap-2" aria-label="Lista de casos">
      {cases.map((summary) => {
        const selected = summary.id === selectedId;
        return (
          <li key={summary.id}>
            <button
              type="button"
              aria-current={selected ? 'true' : undefined}
              onClick={() => onSelect(summary.id)}
              className={`flex w-full flex-col gap-2 rounded-lg border p-3 text-left transition-colors ${
                selected
                  ? 'border-electric-soft bg-panel-raised'
                  : 'border-line hover:border-electric-soft/60 hover:bg-panel-raised/60'
              }`}
            >
              <span className="font-mono text-xs text-muted">{summary.identifier}</span>
              <span className="text-sm font-medium text-ink">{summary.name}</span>
              <span className="flex flex-wrap gap-1.5">
                <Badge tone={STATUS_TONE[summary.status]}>{STATUS_LABELS[summary.status]}</Badge>
                <Badge tone={PRIORITY_TONE[summary.priority]}>
                  Prioridad {PRIORITY_LABELS[summary.priority].toLowerCase()}
                </Badge>
              </span>
              <span className="text-xs text-muted">
                {CATEGORY_LABELS[summary.category]} · {summary.evidence_count} evidencias ·{' '}
                {summary.timeline_count} eventos · actualizado {formatDateTime(summary.updated_at)}
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
