import { useLocation } from 'react-router-dom';

import { APP_ROUTES } from '../../routes';
import { PaletteSwitcher } from '../theme/PalettePicker';
import { Badge } from '../ui/Badge';

/**
 * Top bar. Offline and AI status are placeholders until the connectivity and AI services exist.
 * They must never show "connected" or "available" for things that are not verified.
 */
export function Topbar() {
  const location = useLocation();
  const current = APP_ROUTES.find((route) => route.path === location.pathname);
  return (
    <header className="flex h-12 shrink-0 items-center justify-between border-b border-line bg-surface/80 px-5 backdrop-blur">
      <div className="flex min-w-0 items-center">
        <p className="truncate text-sm font-semibold text-ink">{current?.label ?? 'KATIA'}</p>
      </div>
      <div className="flex items-center gap-2">
        <PaletteSwitcher />
        <Badge tone="neutral" title="Estado de conexión: pendiente de implementación">
          Conexión: pendiente
        </Badge>
        <Badge tone="violet" title="Asistente IA: pendiente de implementación">
          IA: pendiente
        </Badge>
      </div>
    </header>
  );
}
