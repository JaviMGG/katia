import { useQuery } from '@tanstack/react-query';
import { Cable } from 'lucide-react';

import { Card } from '../../components/ui/Card';
import { EmptyState } from '../../components/ui/EmptyState';
import { PageHeader } from '../../components/ui/PageHeader';
import { useAppSettings } from '../../hooks/useAppSettings';
import { command } from '../../services/tauri';
import { errorMessage } from '../threat-intel/format';
import { LocalFeedPanel } from './LocalFeedPanel';
import { sourcesQueryKey } from './queryKeys';
import { SourceCard } from './SourceCard';

export default function IntegrationsPage() {
  const settings = useAppSettings();
  const sources = useQuery({
    queryKey: sourcesQueryKey,
    queryFn: () => command('integrations_list_sources'),
  });
  const offline = settings.data?.offline_mode ?? false;

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Integraciones"
        description="Fuentes de inteligencia opcionales. KATIA funciona sin ellas."
      />

      {offline && (
        <p
          role="status"
          className="rounded-lg border border-warning/40 bg-warning/5 p-3 text-sm text-warning"
        >
          Modo sin conexión: las fuentes remotas no se consultan. Sus datos se muestran como caché.
        </p>
      )}

      {sources.isPending && <p className="text-sm text-muted">Cargando fuentes…</p>}
      {sources.isError && <p className="text-sm text-danger">{errorMessage(sources.error)}</p>}
      {sources.data && sources.data.length === 0 && (
        <Card>
          <EmptyState
            icon={Cable}
            title="Sin fuentes"
            description="No hay fuentes disponibles en esta versión."
          />
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {sources.data?.map((info) => (
          <SourceCard key={info.id} info={info} offline={offline} />
        ))}
      </div>

      <LocalFeedPanel />
    </div>
  );
}
