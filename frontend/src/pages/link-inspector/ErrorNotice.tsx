import { AlertTriangle } from 'lucide-react';

import { KatiaCommandError } from '../../services/tauri';

/** Shows a backend error without exposing anything beyond its user-facing message. */
export function ErrorNotice({ error }: { error: unknown }) {
  const message =
    error instanceof KatiaCommandError
      ? error.message
      : 'No se pudo completar la operación. Inténtalo de nuevo.';
  return (
    <p
      role="alert"
      className="flex items-start gap-2 rounded-lg border border-danger/40 bg-danger/10 p-3 text-sm text-danger"
    >
      <AlertTriangle size={16} aria-hidden="true" className="mt-0.5 shrink-0" />
      <span>{message}</span>
    </p>
  );
}
