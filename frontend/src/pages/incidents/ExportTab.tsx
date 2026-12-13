import { useMutation } from '@tanstack/react-query';
import { Download } from 'lucide-react';
import { useState } from 'react';

import { Button } from '../../components/ui/Button';
import { incidentsApi } from '../../services/incidents';
import type { ExportFormat } from '../../types/incidents';
import { EXPORT_LABELS } from './labels';
import { FormError, messageOf } from './shared';

const FORMATS = Object.keys(EXPORT_LABELS) as ExportFormat[];

const FORMAT_HELP: Record<ExportFormat, string> = {
  json: 'Caso completo con evidencias, resultados importados, cronología, relaciones e historial.',
  indicators_csv:
    'Indicadores asociados, con su confianza y veredicto tal como los registró el módulo.',
  timeline_csv: 'Cronología en UTC, con evidencia vinculada y estado de retirada.',
  inventory_csv:
    'Inventario de evidencias con SHA-256, origen, fecha de importación y motivo de retirada.',
  html_report:
    'Informe para imprimir. No carga recursos remotos; todo el contenido del caso está escapado.',
};

/** Exports are written to a location the user picks in the system dialog. */
export function ExportTab({ caseId }: { caseId: string }) {
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const exportCase = useMutation({
    mutationFn: (format: ExportFormat) => incidentsApi.exportCase(caseId, format),
    onSuccess: (receipt) => {
      setError(null);
      setMessage(
        receipt
          ? `Exportado ${receipt.file_name} (${receipt.bytes} bytes).`
          : 'Exportación cancelada.',
      );
    },
    onError: (err) => {
      setMessage(null);
      setError(messageOf(err));
    },
  });

  return (
    <div>
      <p className="mb-4 text-xs text-muted">
        Elige el formato y la ubicación en el diálogo del sistema. Las exportaciones incluyen
        también las retiradas, marcadas como tales.
      </p>
      <div className="grid gap-3 md:grid-cols-2">
        {FORMATS.map((format) => (
          <div key={format} className="flex flex-col gap-2 rounded-lg border border-line p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-medium text-ink">{EXPORT_LABELS[format]}</span>
              <Button
                size="sm"
                variant="secondary"
                disabled={exportCase.isPending}
                onClick={() => exportCase.mutate(format)}
              >
                <Download size={14} aria-hidden="true" />
                Exportar
              </Button>
            </div>
            <p className="text-xs text-muted">{FORMAT_HELP[format]}</p>
          </div>
        ))}
      </div>
      <div className="mt-4 flex flex-col gap-2">
        <FormError message={error} />
        {message && (
          <p role="status" className="text-sm text-ink-soft">
            {message}
          </p>
        )}
      </div>
    </div>
  );
}
