import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';

import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { Card } from '../../components/ui/Card';
import { command } from '../../services/tauri';
import type { SourceState } from '../../types/result';
import { SOURCE_STATE_LABELS } from '../../utils/labels';

const STATE_TONE: Record<SourceState, BadgeTone> = {
  connected: 'safe',
  disconnected: 'warning',
  error: 'danger',
  not_configured: 'neutral',
  offline: 'neutral',
};

/** Summary of the optional intelligence sources. Configuration lives in the Integrations page. */
export function IntegrationsSection() {
  const sources = useQuery({
    queryKey: ['integrations', 'sources'],
    queryFn: () => command('integrations_list_sources'),
  });

  return (
    <Card
      title="Fuentes de inteligencia"
      headingId="integrations-heading"
      description="Opcionales. Un fallo de una fuente no afecta al resto de KATIA."
      actions={
        <Link to="/integrations" className="text-xs font-medium text-electric-soft hover:text-ink">
          Gestionar integraciones
        </Link>
      }
    >
      {sources.isPending && <p className="text-sm text-muted">Cargando fuentes…</p>}
      {sources.isError && (
        <p className="text-sm text-danger">No se pudo cargar el estado de las fuentes.</p>
      )}
      {sources.data && (
        <ul className="flex flex-col gap-2">
          {sources.data.map((source) => (
            <li key={source.id} className="flex items-center justify-between gap-3 text-sm">
              <span className="text-ink">{source.label}</span>
              <Badge tone={STATE_TONE[source.state]}>{SOURCE_STATE_LABELS[source.state]}</Badge>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
