import { Gauge } from 'lucide-react';

import { ConfidenceBadge, VerdictBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { EmptyState } from '../../components/ui/EmptyState';
import type { IndicatorRecord } from '../../types/incidents';
import { RISK_LABELS } from '../../utils/labels';
import { INDICATOR_NOTE } from './labels';
import { Table, cellClass, monoClass } from './shared';

/** Indicators associated with the active evidence, with their origin and confidence. */
export function IndicatorsTab({ indicators }: { indicators: IndicatorRecord[] }) {
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <p className="text-xs text-muted">{INDICATOR_NOTE}</p>
      {indicators.length === 0 ? (
        <EmptyState
          icon={Gauge}
          title="Sin indicadores"
          description="Los hashes, dominios, URLs, IPs y archivos activos del caso aparecen aquí, junto con los indicadores de los resultados importados."
        />
      ) : (
        <Table
          headers={[
            'Evidencia',
            'Tipo',
            'Valor',
            'Descripción',
            'Severidad',
            'Confianza',
            'Veredicto',
            'Fuente',
          ]}
        >
          {indicators.map((indicator, index) => (
            <tr key={`${indicator.evidence_reference}-${index}`}>
              <td className={`${cellClass} font-mono text-xs`}>{indicator.evidence_reference}</td>
              <td className={cellClass}>
                <Badge tone="neutral">{indicator.indicator_type}</Badge>
              </td>
              <td className={`${cellClass} ${monoClass}`}>{indicator.value}</td>
              <td className={cellClass}>{indicator.description}</td>
              <td className={cellClass}>
                {indicator.severity ? RISK_LABELS[indicator.severity] : '—'}
              </td>
              <td className={cellClass}>
                {indicator.confidence ? (
                  <ConfidenceBadge confidence={indicator.confidence} />
                ) : (
                  <Badge tone="neutral">Manual</Badge>
                )}
              </td>
              <td className={cellClass}>
                {indicator.verdict ? <VerdictBadge verdict={indicator.verdict} /> : '—'}
              </td>
              <td className={cellClass}>{indicator.source}</td>
            </tr>
          ))}
        </Table>
      )}
    </div>
  );
}
