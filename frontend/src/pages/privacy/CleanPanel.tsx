import { useMutation } from '@tanstack/react-query';
import { Download, Eraser, Info } from 'lucide-react';
import { useState } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Section } from '../../components/ui/Section';
import { KatiaCommandError } from '../../services/tauri';
import { exportCleanCopy } from '../../services/privacy';
import type { CleanExportReport, PrivacyAnalysis } from '../../types/privacy';
import { formatBytes, formatDelta } from './labels';
import { formatDateTime } from '../../utils/format';

/**
 * Preview of what a clean copy removes, followed by the export action. The preview is shown
 * before any write. Export opens the native save dialog in the backend and never touches the
 * original.
 */
export function CleanPanel({ token, analysis }: { token: string; analysis: PrivacyAnalysis }) {
  const [report, setReport] = useState<CleanExportReport | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const exportMutation = useMutation({
    mutationFn: () => exportCleanCopy(token, analysis.file_sha256),
    onMutate: () => {
      setNotice(null);
      setReport(null);
    },
    onSuccess: (result) => setReport(result),
    onError: (error: unknown) => {
      if (error instanceof KatiaCommandError && error.code === 'cancelled') {
        setNotice('Exportación cancelada. No se ha escrito ningún archivo.');
      } else {
        setNotice(error instanceof Error ? error.message : 'No se pudo crear la copia limpia.');
      }
    },
  });

  return (
    <Card
      title="Copia limpia"
      headingId="privacy-clean"
      description="Revisa lo que se eliminará antes de exportar. Eliges dónde guardar la copia; el original no se modifica."
    >
      {!analysis.plan.supported ? (
        <div className="flex gap-2 text-sm text-ink-soft">
          <Info size={16} aria-hidden="true" className="mt-0.5 shrink-0 text-electric-soft" />
          <p>{analysis.plan.reason ?? 'La limpieza no está disponible para este archivo.'}</p>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {analysis.plan.removals.length === 0 ? (
            <p className="text-sm text-muted">
              No hay segmentos ni fragmentos que eliminar. La copia sería idéntica en metadatos.
            </p>
          ) : (
            <>
              <p className="text-sm text-ink-soft">
                Se eliminarán {analysis.plan.removals.length} elemento(s),{' '}
                {formatBytes(analysis.plan.removed_bytes)} en total:
              </p>
              <ul className="flex flex-col gap-2 text-xs text-ink-soft">
                {analysis.plan.removals.map((item, index) => (
                  <li key={`${item.kind}-${index}`} className="flex flex-wrap items-center gap-2">
                    <Badge tone="warning">{item.label}</Badge>
                    <span>{item.location}</span>
                    <span className="text-muted">· {formatBytes(item.bytes)}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          <div>
            <Button
              variant="primary"
              onClick={() => exportMutation.mutate()}
              disabled={exportMutation.isPending}
            >
              <Download size={16} aria-hidden="true" />
              {exportMutation.isPending ? 'Exportando…' : 'Elegir ubicación y crear copia'}
            </Button>
          </div>
        </div>
      )}

      {notice && (
        <p role="status" className="mt-4 text-sm text-ink-soft">
          {notice}
        </p>
      )}

      {report && <ComparisonView report={report} />}
    </Card>
  );
}

function ComparisonView({ report }: { report: CleanExportReport }) {
  const rows: Array<[string, string]> = [
    ['Archivo de la copia', report.copy_file_name],
    ['SHA-256 del original', report.original_sha256],
    ['SHA-256 de la copia', report.copy_sha256],
    ['Tamaño del original', formatBytes(report.original_size)],
    ['Tamaño de la copia', formatBytes(report.copy_size)],
    ['Diferencia de tamaño', formatDelta(report.size_delta)],
    ['Elementos eliminados', `${report.removed_items} (${formatBytes(report.removed_bytes)})`],
    ['Hallazgos en el original', String(report.original_findings)],
    ['Hallazgos en la copia', String(report.copy_findings)],
    ['Creada', formatDateTime(report.created_at)],
  ];
  return (
    <div className="mt-4 flex flex-col gap-3">
      <p className="flex items-center gap-2 text-sm text-ink-soft">
        <Eraser size={16} aria-hidden="true" className="shrink-0 text-electric-soft" />
        {report.copy_findings === 0
          ? 'La copia no contiene metadatos reconocibles por KATIA. El contenido visible no se ha analizado.'
          : `La copia conserva ${report.copy_findings} hallazgo(s) reconocidos por KATIA.`}
      </p>
      <Section
        title="Comparación original y copia"
        headingId="privacy-comparison"
        defaultOpen={false}
      >
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
          {rows.map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-muted">{label}</dt>
              <dd className="min-w-0 break-all font-mono text-ink-soft">{value}</dd>
            </div>
          ))}
        </dl>
      </Section>
    </div>
  );
}
