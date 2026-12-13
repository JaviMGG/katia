import { Clock } from 'lucide-react';
import { useState } from 'react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DataList, type DataListItem } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { VerdictBadge } from '../../components/result/VerdictBadge';
import { formatDateTime } from '../../utils/format';
import type { FileAnalysisSummary } from '../../types/file';
import { FORMAT_LABELS, formatBytes } from './labels';

const PREVIEW_COUNT = 5;

/** History of file inspections. Opening an entry loads the stored result. */
export function FileHistory({
  items,
  isLoading,
  errorMessage,
  selectedId,
  onOpen,
}: {
  items: FileAnalysisSummary[] | undefined;
  isLoading: boolean;
  errorMessage: string | null;
  selectedId: string | null;
  onOpen: (id: string) => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const all = items ?? [];
  const visible = showAll ? all : all.slice(0, PREVIEW_COUNT);

  const rows: DataListItem[] = visible.map((item) => {
    const format =
      FORMAT_LABELS[item.detected_format as keyof typeof FORMAT_LABELS] ?? item.detected_format;
    return {
      id: item.id,
      title: item.file_name,
      subtitle: `${format} · ${formatBytes(item.size_bytes)}${item.format_mismatch ? ' · extensión no coincide' : ''}`,
      meta: formatDateTime(item.created_at),
      trailing: (
        <>
          <VerdictBadge verdict={item.verdict} />
          <Button
            size="sm"
            variant={selectedId === item.id ? 'primary' : 'secondary'}
            aria-pressed={selectedId === item.id}
            onClick={() => onOpen(item.id)}
          >
            Ver
          </Button>
        </>
      ),
    };
  });

  return (
    <Card
      title="Historial de inspecciones"
      headingId="file-history"
      description="Resultados guardados localmente."
    >
      {errorMessage && <p className="mb-3 text-sm text-danger">{errorMessage}</p>}
      {isLoading ? (
        <p className="text-sm text-muted">Cargando historial…</p>
      ) : all.length === 0 ? (
        <EmptyState
          icon={Clock}
          title="Sin inspecciones"
          description="Las inspecciones aparecerán aquí."
        />
      ) : (
        <>
          <DataList items={rows} label="Historial de inspecciones" />
          {all.length > PREVIEW_COUNT && (
            <div className="mt-3">
              <Button size="sm" variant="ghost" onClick={() => setShowAll((value) => !value)}>
                {showAll ? 'Ver menos' : `Ver más (${all.length - PREVIEW_COUNT})`}
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
