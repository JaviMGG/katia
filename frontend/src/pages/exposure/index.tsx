import { useState } from 'react';

import { ResultLayout } from '../../components/result/ResultLayout';
import { Card } from '../../components/ui/Card';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { useAppSettings } from '../../hooks/useAppSettings';
import type { CheckPreview, ExposureReport } from '../../types/exposure';
import { formatDateTime } from '../../utils/format';
import { CheckForm } from './CheckForm';
import { HistorySection } from './HistorySection';
import { KIND_SHORT } from './labels';
import { OwnershipSection } from './OwnershipSection';
import { PreviewPanel } from './PreviewPanel';
import { ProvidersSection } from './ProvidersSection';

export default function ExposurePage() {
  const settings = useAppSettings();
  const offline = settings.data?.offline_mode ?? false;
  const [preview, setPreview] = useState<CheckPreview | null>(null);
  const [report, setReport] = useState<ExposureReport | null>(null);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Exposición digital"
        description="Comprueba si tus datos aparecen en filtraciones publicadas. Un resultado negativo no significa que estés a salvo."
      />

      {offline && (
        <p
          role="status"
          className="rounded-lg border border-warning/40 bg-warning/5 p-3 text-sm text-warning"
        >
          Modo sin conexión: no se hace ninguna consulta externa. Solo se muestra la caché, con su
          antigüedad.
        </p>
      )}

      <div className="grid gap-6 xl:grid-cols-2">
        <CheckForm onPreview={setPreview} />

        <div className="flex flex-col gap-6">
          {preview && (
            <PreviewPanel
              preview={preview}
              onDone={() => setPreview(null)}
              onReport={(next) => setReport(next)}
            />
          )}
          {report && <ReportView report={report} />}
          {!report && !preview && (
            <Card>
              <p className="text-sm text-muted">
                Prepara una comprobación para ver la vista previa y el resultado aquí.
              </p>
            </Card>
          )}
        </div>
      </div>

      <div className="flex flex-col gap-3">
        <OwnershipSection onPreview={setPreview} />
        <ProvidersSection />
        <HistorySection onOpen={setReport} />
        <Section title="Reglas de uso" headingId="exposure-rules" defaultOpen={false}>
          <ul className="list-disc pl-5 text-sm text-ink-soft">
            <li>KATIA nunca te pedirá contraseñas y no almacena credenciales.</li>
            <li>
              No se consultan bases de datos de credenciales robadas ni fuentes de origen ilícito.
            </li>
            <li>Antes de enviar cualquier dato verás una vista previa y podrás cancelar.</li>
          </ul>
        </Section>
      </div>
    </div>
  );
}

function ReportView({ report }: { report: ExposureReport }) {
  const { check, result, new_alerts: alerts } = report;
  return (
    <Card
      title={KIND_SHORT[check.kind]}
      headingId="exposure-report-title"
      description={`Objetivo: ${check.target_display}`}
    >
      {check.from_cache && (
        <p
          role="status"
          className="mb-3 rounded-lg border border-warning/40 bg-warning/10 p-3 text-xs text-ink-soft"
        >
          Datos en caché obtenidos el {formatDateTime(check.data_fetched_at)}. No son actuales.
        </p>
      )}
      {alerts.length > 0 && (
        <p
          role="alert"
          className="mb-3 rounded-lg border border-danger/40 bg-danger/10 p-3 text-xs text-ink-soft"
        >
          Esta comprobación muestra {alerts.reduce((n, a) => n + a.new_items.length, 0)}{' '}
          resultado(s) nuevo(s) respecto a la anterior.
        </p>
      )}
      <ResultLayout result={result} />
    </Card>
  );
}
