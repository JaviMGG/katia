import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Trash2, Upload } from 'lucide-react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DataList, type DataListItem } from '../../components/ui/DataList';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { EmptyState } from '../../components/ui/EmptyState';
import { command } from '../../services/tauri';
import type { FeedFormat, ImportReport } from '../../types/integrations';
import { formatDateTime } from '../../utils/format';
import { errorMessage } from '../threat-intel/format';
import { feedsQueryKey, sourcesQueryKey } from './queryKeys';

const PREVIEW_COUNT = 5;

const fieldClass =
  'rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none';

/**
 * Local feeds: CSV or JSON files chosen with the native dialog (through a grant token).
 * Invalid rows are rejected and counted; the report lists line numbers, never row contents.
 */
export function LocalFeedPanel() {
  const queryClient = useQueryClient();
  const [format, setFormat] = useState<FeedFormat>('csv');
  const [report, setReport] = useState<ImportReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);

  const feeds = useQuery({
    queryKey: feedsQueryKey,
    queryFn: () => command('integrations_list_local_feeds'),
  });

  const visibleFeeds = showAll ? (feeds.data ?? []) : (feeds.data ?? []).slice(0, PREVIEW_COUNT);

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: feedsQueryKey });
    void queryClient.invalidateQueries({ queryKey: sourcesQueryKey });
  };

  const importFeed = useMutation({
    mutationFn: async () => {
      const granted = await command('pick_file');
      if (!granted) {
        return null;
      }
      return command('integrations_import_local_feed', { token: granted.token, format });
    },
    onSuccess: (result) => {
      if (result === null) {
        setNotice('Importación cancelada.');
        return;
      }
      setReport(result);
      setError(null);
      setNotice(null);
      refreshAll();
    },
    onError: (err) => {
      setError(errorMessage(err));
      setReport(null);
    },
  });

  const deleteFeed = useMutation({
    mutationFn: (feedName: string) => command('integrations_delete_local_feed', { feedName }),
    onSuccess: () => {
      setError(null);
      refreshAll();
    },
    onError: (err) => setError(errorMessage(err)),
  });

  return (
    <Card
      title="Listas locales importadas"
      headingId="local-feeds"
      description="Listas propias en CSV o JSON. Funcionan sin conexión. Son datos que aporta usted, no confirmaciones de una fuente verificable."
    >
      <div className="flex flex-col gap-5">
        <DetailsDisclosure label="Formato del archivo" hideLabel="Ocultar formato">
          <p>CSV con columnas value, y opcionalmente kind y label. También se acepta JSON.</p>
          <p className="mt-2">
            Las filas no válidas se rechazan. El informe indica sus números de línea.
          </p>
        </DetailsDisclosure>

        <div className="flex flex-wrap items-end gap-3">
          <div className="flex flex-col gap-1.5">
            <label htmlFor="feed-format" className="text-xs font-medium text-ink-soft">
              Formato
            </label>
            <select
              id="feed-format"
              className={fieldClass}
              value={format}
              onChange={(event) => setFormat(event.target.value as FeedFormat)}
            >
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
            </select>
          </div>
          <Button
            variant="primary"
            onClick={() => importFeed.mutate()}
            disabled={importFeed.isPending}
          >
            <Upload size={14} aria-hidden="true" />
            {importFeed.isPending ? 'Importando…' : 'Elegir archivo e importar'}
          </Button>
        </div>

        {notice && (
          <p role="status" className="text-sm text-ink-soft">
            {notice}
          </p>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
        {report && (
          <div
            role="status"
            className="rounded-lg border border-line bg-surface/60 p-4 text-sm text-ink-soft"
          >
            <p>
              Importadas: <span className="font-medium text-ink">{report.stored}</span> ·
              Rechazadas: <span className="font-medium text-ink">{report.rejected}</span>
            </p>
            {report.errors.length > 0 && (
              <ul className="mt-2 list-disc pl-5 text-xs text-muted">
                {report.errors.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {feeds.isPending && <p className="text-sm text-muted">Cargando listas…</p>}
        {feeds.isError && <p className="text-sm text-danger">{errorMessage(feeds.error)}</p>}
        {feeds.data && feeds.data.length === 0 && (
          <EmptyState
            title="Sin listas importadas"
            description="Importe un archivo para empezar."
          />
        )}
        {feeds.data && feeds.data.length > 0 && (
          <>
            <DataList
              label="Listas locales importadas"
              items={visibleFeeds.map((feed): DataListItem => ({
                id: feed.feed_name,
                title: feed.feed_name,
                subtitle: `${feed.entries} entradas · importada ${formatDateTime(feed.imported_at)}`,
                trailing: (
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Eliminar lista ${feed.feed_name}`}
                    onClick={() => deleteFeed.mutate(feed.feed_name)}
                    disabled={deleteFeed.isPending}
                  >
                    <Trash2 size={14} aria-hidden="true" />
                  </Button>
                ),
              }))}
            />
            {feeds.data.length > PREVIEW_COUNT && (
              <button
                type="button"
                onClick={() => setShowAll((value) => !value)}
                className="self-start text-xs font-medium text-electric-soft hover:text-ink"
              >
                {showAll ? 'Ver menos' : `Ver más (${feeds.data.length - PREVIEW_COUNT})`}
              </button>
            )}
          </>
        )}
      </div>
    </Card>
  );
}
