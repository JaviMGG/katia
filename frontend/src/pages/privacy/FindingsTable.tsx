import { CircleSlash, Eye, EyeOff } from 'lucide-react';
import { useState } from 'react';

import { ConfidenceBadge, RiskBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { EmptyState } from '../../components/ui/EmptyState';
import type { PrivacyFinding } from '../../types/privacy';
import { GROUP_LABELS } from './labels';

/**
 * Findings with values masked by default. Each value can be revealed on its own, or all at once.
 * Revealed values exist only in component state; they are not stored anywhere.
 */
export function FindingsTable({ findings }: { findings: PrivacyFinding[] }) {
  const [revealAll, setRevealAll] = useState(false);
  const [revealed, setRevealed] = useState<ReadonlySet<string>>(() => new Set());

  const isRevealed = (finding: PrivacyFinding) => revealAll || revealed.has(finding.id);

  const toggleOne = (id: string) => {
    setRevealed((current) => {
      const next = new Set(current);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  return (
    <Card
      title="Datos encontrados"
      headingId="privacy-findings"
      description="Los valores están ocultos. Las coincidencias heurísticas no identifican a una persona."
      actions={
        findings.length > 0 ? (
          <Button
            size="sm"
            variant="secondary"
            aria-pressed={revealAll}
            onClick={() => setRevealAll((value) => !value)}
          >
            {revealAll ? (
              <EyeOff size={14} aria-hidden="true" />
            ) : (
              <Eye size={14} aria-hidden="true" />
            )}
            {revealAll ? 'Ocultar valores' : 'Mostrar valores'}
          </Button>
        ) : undefined
      }
    >
      {findings.length === 0 ? (
        <EmptyState
          icon={CircleSlash}
          title="Sin datos encontrados"
          description="No se han encontrado metadatos reconocibles. Esto no garantiza que el archivo no contenga información personal en su contenido visible."
        />
      ) : (
        <ul className="divide-y divide-line overflow-hidden rounded-lg border border-line">
          {findings.map((finding) => {
            const shown = isRevealed(finding);
            return (
              <li key={finding.id} className="flex flex-col gap-2 px-3 py-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-medium text-ink">{finding.field}</p>
                  <Badge tone="neutral">{GROUP_LABELS[finding.group]}</Badge>
                  {finding.group === 'gps' && <Badge tone="danger">Sensible</Badge>}
                  {finding.pattern && <Badge tone="violet">Patrón: {finding.pattern}</Badge>}
                </div>
                <div className="flex items-start gap-2">
                  <span className="min-w-0 break-all font-mono text-xs text-ink-soft">
                    {shown ? finding.value : finding.masked_value}
                  </span>
                  <button
                    type="button"
                    onClick={() => toggleOne(finding.id)}
                    aria-pressed={revealed.has(finding.id)}
                    aria-label={`${revealed.has(finding.id) ? 'Ocultar' : 'Mostrar'} valor de ${finding.field}`}
                    disabled={revealAll}
                    className="shrink-0 rounded p-1 text-muted hover:text-ink disabled:opacity-40"
                  >
                    {revealed.has(finding.id) ? (
                      <EyeOff size={13} aria-hidden="true" />
                    ) : (
                      <Eye size={13} aria-hidden="true" />
                    )}
                  </button>
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
                  <span>{finding.location}</span>
                  <ConfidenceBadge confidence={finding.confidence} />
                  <RiskBadge risk={finding.severity} />
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}
