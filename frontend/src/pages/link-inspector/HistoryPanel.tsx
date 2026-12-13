import { useQuery } from '@tanstack/react-query';
import { History, QrCode } from 'lucide-react';
import { useState } from 'react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { EmptyState } from '../../components/ui/EmptyState';
import { VerdictBadge } from '../../components/result/VerdictBadge';
import { cn } from '../../utils/cn';
import { formatDateTime } from '../../utils/format';
import { listLinkHistory } from '../../services/link';
import type { LinkRecord } from '../../types/link';
import { ErrorNotice } from './ErrorNotice';
import { linkHistoryQueryKey } from './queries';

const PREVIEW_COUNT = 5;

export function HistoryPanel({
  selectedId,
  onSelect,
}: {
  selectedId: string | null;
  onSelect: (record: LinkRecord) => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const history = useQuery({
    queryKey: linkHistoryQueryKey,
    queryFn: () => listLinkHistory(20),
  });

  const records = history.data ?? [];
  const visible = showAll ? records : records.slice(0, PREVIEW_COUNT);

  return (
    <Card
      title="Análisis guardados"
      headingId="link-history-title"
      description="Historial local de enlaces y códigos QR analizados."
    >
      {history.error && <ErrorNotice error={history.error} />}
      {history.data && history.data.length === 0 && (
        <EmptyState
          icon={History}
          title="Sin análisis guardados"
          description="Los análisis aparecerán aquí."
        />
      )}
      {records.length > 0 && (
        <>
          <ul className="flex flex-col gap-2">
            {visible.map((record) => (
              <li key={record.id}>
                <button
                  type="button"
                  aria-pressed={record.id === selectedId}
                  onClick={() => onSelect(record)}
                  className={cn(
                    'flex w-full flex-wrap items-center gap-3 rounded-lg border border-line bg-surface/60 px-4 py-3 text-left transition-colors hover:border-electric-soft',
                    record.id === selectedId && 'border-electric-soft',
                  )}
                >
                  {record.source_kind === 'qr' ? (
                    <QrCode size={16} aria-hidden="true" className="text-electric-soft" />
                  ) : null}
                  <VerdictBadge verdict={record.verdict} />
                  <span className="min-w-0 flex-1 truncate font-mono text-xs text-ink-soft">
                    {record.input_text}
                  </span>
                  <span className="text-xs text-muted">{formatDateTime(record.created_at)}</span>
                </button>
              </li>
            ))}
          </ul>
          {records.length > PREVIEW_COUNT && (
            <div className="mt-3">
              <Button size="sm" variant="ghost" onClick={() => setShowAll((value) => !value)}>
                {showAll ? 'Ver menos' : `Ver más (${records.length - PREVIEW_COUNT})`}
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
