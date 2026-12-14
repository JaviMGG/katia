import { useMutation, useQuery } from '@tanstack/react-query';
import { History } from 'lucide-react';
import { useState } from 'react';

import { VerdictBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DataList, type DataListItem } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { ResultLayout } from '../../components/result/ResultLayout';
import { getPrivacyAnalysis, listPrivacyAnalyses } from '../../services/privacy';
import { formatDateTime } from '../../utils/format';
import { FORMAT_LABELS } from './labels';
import type { PrivacyStoredAnalysis } from '../../types/privacy';

export const privacyHistoryKey = ['privacy', 'history'] as const;

const PREVIEW_COUNT = 5;

/** Masked summaries of recent analyses. Findings and raw values are not stored, so not shown. */
export function HistoryPanel() {
  const [showAll, setShowAll] = useState(false);
  const [opened, setOpened] = useState<PrivacyStoredAnalysis | null>(null);
  const history = useQuery({
    queryKey: privacyHistoryKey,
    queryFn: () => listPrivacyAnalyses(20),
  });

  const open = useMutation({
    mutationFn: (id: string) => getPrivacyAnalysis(id),
    onSuccess: (analysis) => setOpened(analysis),
  });

  const items = history.data ?? [];
  const visible = showAll ? items : items.slice(0, PREVIEW_COUNT);

  const rows: DataListItem[] = visible.map((item) => ({
    id: item.id,
    title: item.file_name,
    subtitle: `${FORMAT_LABELS[item.format]} · ${item.findings_count} hallazgo(s)`,
    meta: formatDateTime(item.created_at),
    trailing: (
      <>
        {item.gps_present && <Badge tone="danger">GPS</Badge>}
        <VerdictBadge verdict={item.verdict} />
        <Button
          size="sm"
          variant={opened?.id === item.id ? 'primary' : 'secondary'}
          onClick={() => open.mutate(item.id)}
          disabled={open.isPending && open.variables === item.id}
        >
          {open.isPending && open.variables === item.id ? 'Abriendo…' : 'Abrir'}
        </Button>
      </>
    ),
  }));

  return (
    <Card
      title="Análisis recientes"
      headingId="privacy-history"
      description="Puedes abrir un análisis guardado. Solo se conserva el resumen enmascarado, no los valores originales."
    >
      {history.isError ? (
        <p role="alert" className="text-sm text-danger">
          No se pudo cargar el historial.
        </p>
      ) : items.length > 0 ? (
        <>
          <DataList items={rows} label="Análisis recientes" />
          {items.length > PREVIEW_COUNT && (
            <div className="mt-3">
              <Button size="sm" variant="ghost" onClick={() => setShowAll((value) => !value)}>
                {showAll ? 'Ver menos' : `Ver más (${items.length - PREVIEW_COUNT})`}
              </Button>
            </div>
          )}
          {open.isError && (
            <p role="alert" className="mt-3 text-sm text-danger">
              No se pudo abrir el análisis guardado.
            </p>
          )}
          {opened && (
            <div className="mt-4 flex flex-col gap-3 border-t border-line pt-4">
              <p className="text-sm font-medium text-ink">
                Análisis guardado: {opened.file_name}
              </p>
              <p className="text-xs text-muted">
                Este resultado se muestra desde el historial guardado. Los valores sensibles no se guardan en bruto.
              </p>
              <ResultLayout result={opened.result} />
            </div>
          )}
        </>
      ) : (
        <EmptyState
          icon={History}
          title="Sin análisis previos"
          description="Los análisis que realices aparecerán aquí."
        />
      )}
    </Card>
  );
}
