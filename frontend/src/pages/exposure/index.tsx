import { useState } from 'react';

import { ResultLayout } from '../../components/result/ResultLayout';
import { Card } from '../../components/ui/Card';
import { PageHeader } from '../../components/ui/PageHeader';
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

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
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
            <Card title="Cómo usar esta sección" headingId="exposure-howto">
              <ul className="list-disc space-y-2 pl-5 text-sm text-ink-soft">
                <li>Para revisar exposición por correo o filtraciones de dominio, añade y autoriza un proveedor abajo.</li>
                <li>Si solo quieres una comprobación rápida, usa la opción DNS del dominio: funciona sin proveedor.</li>
                <li>Antes de enviar cualquier dato verás una vista previa y tendrás que confirmar.</li>
              </ul>
            </Card>
          )}
        </div>
      </div>

      <div className="flex flex-col gap-3">
        <OwnershipSection onPreview={setPreview} />
        <ProvidersSection />
        <HistorySection onOpen={setReport} />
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
