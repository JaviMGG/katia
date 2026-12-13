import { AlertTriangle } from 'lucide-react';

import { KatiaCommandError } from '../../services/tauri';
import { Button } from './Button';

export interface AsyncErrorProps {
  /** Short Spanish title describing what could not be loaded. */
  title: string;
  error: unknown;
  onRetry?: () => void;
  retrying?: boolean;
}

/** Explicit error state for a failed query. Shows the backend message when it is a KatiaCommandError. */
export function AsyncError({ title, error, onRetry, retrying = false }: AsyncErrorProps) {
  const detail =
    error instanceof KatiaCommandError
      ? error.message
      : 'Error inesperado al comunicarse con el backend.';
  return (
    <div role="alert" className="flex flex-col items-start gap-2">
      <div className="flex items-center gap-2 text-sm font-medium text-danger-soft">
        <AlertTriangle size={16} aria-hidden="true" />
        <span>{title}</span>
      </div>
      <p className="text-sm text-muted">{detail}</p>
      {onRetry && (
        <Button size="sm" onClick={onRetry} disabled={retrying}>
          {retrying ? 'Reintentando…' : 'Reintentar'}
        </Button>
      )}
    </div>
  );
}
