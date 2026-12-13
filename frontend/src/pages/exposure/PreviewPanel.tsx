import { useMutation } from '@tanstack/react-query';
import { useState } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { exposureApi } from '../../services/exposure';
import { KatiaCommandError } from '../../services/tauri';
import type { CheckPreview, ExposureReport } from '../../types/exposure';
import { formatDateTime } from '../../utils/format';
import { KIND_LABELS } from './labels';

/**
 * Shows exactly what would be transmitted and to whom. Nothing leaves the machine until the
 * user confirms here. Cancelling discards the preview and records the refusal in the backend.
 */
export function PreviewPanel({
  preview,
  onDone,
  onReport,
}: {
  preview: CheckPreview;
  onDone: () => void;
  onReport: (report: ExposureReport) => void;
}) {
  const [error, setError] = useState<string | null>(null);

  const run = useMutation({
    mutationFn: () => exposureApi.runCheck(preview.preview_id),
    onSuccess: (report) => {
      setError(null);
      onReport(report);
      onDone();
    },
    onError: (err) => setError(messageOf(err)),
  });

  const cancel = useMutation({
    mutationFn: () => exposureApi.cancelCheck(preview.preview_id),
    onSettled: () => onDone(),
  });

  const busy = run.isPending || cancel.isPending;

  return (
    <Card
      title="Vista previa antes de comprobar"
      headingId="exposure-preview"
      description={KIND_LABELS[preview.kind]}
    >
      <div className="flex flex-col gap-4 text-sm">
        <Badge tone={preview.offline ? 'neutral' : 'warning'} className="self-start">
          {preview.offline ? 'Modo sin conexión: no se enviará nada' : 'Se enviarán estos datos'}
        </Badge>

        <p className="text-ink-soft">
          Destino:{' '}
          <span className="font-medium text-ink">
            {preview.provider_label ?? preview.destination}
          </span>
        </p>

        <ul className="flex flex-col gap-2">
          {preview.fields.map((field) => (
            <li key={field.name} className="rounded-lg border border-line bg-surface/60 p-3">
              <p className="break-all font-mono text-xs text-ink">
                {field.name}: {field.value}
              </p>
              <p className="mt-1 text-xs text-muted">{field.purpose}</p>
            </li>
          ))}
        </ul>

        <DetailsDisclosure label="Ver detalles del envío" hideLabel="Ocultar detalles">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
            <dt className="text-muted">Destino completo</dt>
            <dd className="text-ink-soft">{preview.destination}</dd>
            <dt className="text-muted">Objetivo</dt>
            <dd className="text-ink-soft">{preview.target_display}</dd>
            <dt className="text-muted">Caduca</dt>
            <dd className="text-ink-soft">{formatDateTime(preview.expires_at)}</dd>
          </dl>
          {preview.notes.length > 0 && (
            <ul className="mt-3 list-disc pl-5 text-muted">
              {preview.notes.map((note, index) => (
                <li key={index}>{note}</li>
              ))}
            </ul>
          )}
        </DetailsDisclosure>

        {error && (
          <p role="alert" className="text-xs text-danger">
            {error}
          </p>
        )}

        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={() => run.mutate()} disabled={busy}>
            {preview.offline ? 'Consultar caché' : 'Confirmar y comprobar'}
          </Button>
          <Button variant="ghost" onClick={() => cancel.mutate()} disabled={busy}>
            Cancelar
          </Button>
        </div>
      </div>
    </Card>
  );
}

export function messageOf(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'No se pudo completar la operación.';
}
