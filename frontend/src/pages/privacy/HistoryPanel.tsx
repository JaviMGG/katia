import { useQuery } from '@tanstack/react-query';
import { History } from 'lucide-react';
import { useState } from 'react';

import { VerdictBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DataList, type DataListItem } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { listPrivacyAnalyses } from '../../services/privacy';
import { formatDateTime } from '../../utils/format';
import { FORMAT_LABELS } from './labels';

export const privacyHistoryKey = ['privacy', 'history'] as const;

const PREVIEW_COUNT = 5;

/** Masked summaries of recent analyses. Findings and raw values are not stored, so not shown. */
export function HistoryPanel() {
  const [showAll, setShowAll] = useState(false);
  const history = useQuery({
    queryKey: privacyHistoryKey,
    queryFn: () => listPrivacyAnalyses(20),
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
      </>
    ),
  }));

  return (
    <Card
      title="Análisis recientes"
      headingId="privacy-history"
      description="Resúmenes guardados, con valores ocultos."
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
