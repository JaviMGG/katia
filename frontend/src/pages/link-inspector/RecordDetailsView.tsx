import { Copy, Eye, Link2 } from 'lucide-react';
import { useState } from 'react';

import { VerdictBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Section } from '../../components/ui/Section';
import { VERDICT_LABELS } from '../../utils/labels';
import type {
  LinkAnalysis,
  LinkRecord,
  ProbeOutcome,
  QrPayloadAnalysis,
  RedirectChain,
  UrlView,
} from '../../types/link';

const OUTCOME_LABELS: Record<ProbeOutcome['state'], string> = {
  completed: 'Cadena completada: se recibió una respuesta final sin redirección.',
  too_many_redirects:
    'Se superó el límite de redirecciones. El destino final no se ha determinado.',
  blocked: 'Un salto apuntaba a una dirección interna o reservada. No se ha contactado con ella.',
  tls_failed: 'No se pudo verificar la conexión TLS del servidor.',
  failed: 'La consulta falló. El destino final no se ha determinado.',
  timed_out: 'La consulta agotó el tiempo. El destino final no se ha determinado.',
};

/** Details behind the result: normalized URL, redirect chain, or QR payloads. */
export function RecordDetailsView({ record }: { record: LinkRecord }) {
  if (record.details.kind === 'qr') {
    return <QrDetails payloads={record.details.payloads} fileName={record.details.file_name} />;
  }
  return <UrlDetails view={record.details.view} redirect={record.details.redirect} />;
}

function UrlDetails({ view, redirect }: { view: UrlView; redirect: RedirectChain | null }) {
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Section title="Estructura de la URL" headingId="link-structure-title" collapsible={false}>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
          <Row label="Normalizada" value={view.url} mono />
          <Row
            label="Esquema"
            value={view.scheme_assumed ? `${view.scheme} (asumido)` : view.scheme}
          />
          <Row label="Host" value={view.host_ascii} mono />
          {view.host_unicode && view.host_unicode !== view.host_ascii && (
            <Row label="Host visible" value={view.host_unicode} mono />
          )}
          <Row label="Dominio registrable" value={view.registrable_domain} mono />
          <Row
            label="Subdominios"
            value={view.subdomains.length > 0 ? view.subdomains.join('.') : null}
            mono
          />
          <Row label="Puerto" value={view.port !== null ? String(view.port) : null} />
          <Row label="Ruta" value={view.path} mono />
          <Row label="Consulta" value={view.query} mono />
        </dl>
      </Section>

      <Section title="Redirecciones" headingId="link-redirects-title" collapsible={false}>
        {redirect === null ? (
          <p className="text-sm text-muted">
            No se han seguido redirecciones: la consulta de red no estaba activada.
          </p>
        ) : (
          <div className="flex flex-col gap-3 text-sm">
            {redirect.hops.length === 0 ? (
              <p className="text-muted">No se ha recibido ninguna respuesta de red.</p>
            ) : (
              <ol className="flex flex-col gap-2">
                {redirect.hops.map((hop, index) => (
                  <li
                    key={`${hop.url}-${index}`}
                    className="rounded-lg border border-line bg-surface/60 p-3"
                  >
                    <p className="font-mono text-xs text-ink-soft break-all">
                      {index + 1}. {hop.url}
                    </p>
                    <p className="mt-1 text-xs text-muted">
                      Estado {hop.status}
                      {hop.location ? ` → ${hop.location}` : ' (sin redirección)'}
                    </p>
                  </li>
                ))}
              </ol>
            )}
            <p className="text-ink-soft">{OUTCOME_LABELS[redirect.outcome.state]}</p>
            {'reason' in redirect.outcome && (
              <p className="text-xs text-muted">Motivo: {redirect.outcome.reason}</p>
            )}
          </div>
        )}
      </Section>
    </div>
  );
}

function QrDetails({ payloads, fileName }: { payloads: QrPayloadAnalysis[]; fileName: string }) {
  return (
    <Card
      title={`Contenido de ${fileName}`}
      headingId="link-qr-payloads-title"
      description="Los textos se muestran tal cual se leyeron. Ninguna URL se ha abierto."
    >
      {payloads.length === 0 ? (
        <p className="text-sm text-muted">No se ha leído ningún código QR en la imagen.</p>
      ) : (
        <ul className="flex flex-col gap-4">
          {payloads.map((payload) => (
            <PayloadItem key={payload.index} payload={payload} />
          ))}
        </ul>
      )}
    </Card>
  );
}

function PayloadItem({ payload }: { payload: QrPayloadAnalysis }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(payload.text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <li className="flex flex-col gap-3 rounded-lg border border-line bg-surface/60 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={payload.is_url ? 'blue' : 'neutral'}>
          <Link2 size={12} aria-hidden="true" />
          {payload.is_url ? 'URL' : 'Texto'} {payload.index}
        </Badge>
        {payload.analysis && <VerdictBadge verdict={payload.analysis.result.verdict} />}
      </div>
      <code className="break-all rounded bg-panel-raised p-2 text-xs text-ink-soft">
        {payload.text}
      </code>
      {payload.is_url && (
        <div className="flex flex-wrap items-center gap-3">
          <p className="flex items-center gap-2 text-xs text-muted">
            <Eye size={14} aria-hidden="true" />
            Vista previa: no se ha abierto. Comprueba el dominio antes de visitarla.
          </p>
          <Button size="sm" variant="ghost" onClick={() => void copy()}>
            <Copy size={14} aria-hidden="true" />
            {copied ? 'Copiada' : 'Copiar URL'}
          </Button>
        </div>
      )}
      {payload.analysis && <AnalysisSummary analysis={payload.analysis} />}
    </li>
  );
}

function AnalysisSummary({ analysis }: { analysis: LinkAnalysis }) {
  return (
    <p className="text-xs text-muted">
      {VERDICT_LABELS[analysis.result.verdict]}: {analysis.result.summary}
    </p>
  );
}

function Row({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
}) {
  return (
    <div className="contents">
      <dt className="text-muted">{label}</dt>
      <dd
        className={
          mono ? 'min-w-0 break-all font-mono text-ink-soft' : 'min-w-0 break-all text-ink-soft'
        }
      >
        {value ?? '—'}
      </dd>
    </div>
  );
}
