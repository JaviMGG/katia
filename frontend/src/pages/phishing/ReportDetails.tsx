import { CircleSlash } from 'lucide-react';

import { Badge } from '../../components/ui/Badge';
import { DataList, type DataListItem } from '../../components/ui/DataList';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { EmptyState } from '../../components/ui/EmptyState';
import { Section } from '../../components/ui/Section';
import { ResultLayout } from '../../components/result/ResultLayout';
import { formatDateTime } from '../../utils/format';
import type {
  AttachmentInfo,
  AuthCheck,
  DomainCount,
  ExtractedLink,
  PhishingReport,
  SenderSummary,
} from '../../types/phishing';
import {
  AUTH_STATE_LABELS,
  INPUT_KIND_LABELS,
  LINK_ORIGIN_LABELS,
  MECHANISM_LABELS,
  formatBytes,
} from './labels';

/**
 * Phishing report: common result layout first, then the extracted data. Links are displayed as
 * text only. They are never opened. Technical data sits in closed sections.
 */
export function ReportDetails({ report }: { report: PhishingReport }) {
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-3 text-xs text-muted">
        <Badge tone="violet">{INPUT_KIND_LABELS[report.input_kind]}</Badge>
        <span>Analizado el {formatDateTime(report.result.analyzed_at)}</span>
      </div>

      <ResultLayout result={report.result} />

      <Section
        title="Enlaces extraídos"
        headingId="phishing-links"
        description="Se muestran como texto. No se abren ni se cargan."
        meta={String(report.links.length)}
      >
        <LinkList links={report.links} />
      </Section>

      <Section
        title="Dominios encontrados"
        headingId="phishing-domains"
        defaultOpen={false}
        meta={String(report.domains.length)}
      >
        <DomainList domains={report.domains} />
      </Section>

      <Section title="Remitente" headingId="phishing-sender" defaultOpen={false}>
        <SenderBlock sender={report.sender} />
      </Section>

      <Section
        title="Autenticación del correo"
        headingId="phishing-auth"
        defaultOpen={false}
        description="Solo se muestra lo que el mensaje declara. Sin información no equivale a correcto."
      >
        <AuthList checks={report.auth} />
      </Section>

      {report.attachments.length > 0 && (
        <Section
          title="Adjuntos (no abiertos)"
          headingId="phishing-attachments"
          defaultOpen={false}
          description="Solo se ha calculado su huella SHA-256. Nunca se abren ni se ejecutan."
          meta={String(report.attachments.length)}
        >
          <AttachmentList attachments={report.attachments} />
        </Section>
      )}

      <Section title="Detalles técnicos" headingId="phishing-technical" defaultOpen={false}>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
          <dt className="text-muted">Tamaño analizado</dt>
          <dd className="text-ink-soft">{formatBytes(report.input_bytes)}</dd>
          <dt className="text-muted">SHA-256 del contenido</dt>
          <dd className="min-w-0 break-all font-mono text-ink-soft">{report.input_sha256}</dd>
        </dl>
      </Section>
    </div>
  );
}

function LinkList({ links }: { links: ExtractedLink[] }) {
  if (links.length === 0) {
    return <p className="text-sm text-muted">No se han encontrado enlaces ni dominios.</p>;
  }
  const items: DataListItem[] = links.map((link, index) => ({
    id: `${link.url}-${index}`,
    title: link.url,
    subtitle: [
      LINK_ORIGIN_LABELS[link.origin],
      link.domain ? `dominio ${link.domain}` : null,
      link.visible_text ? `Texto visible: ${link.visible_text}` : null,
    ]
      .filter(Boolean)
      .join(' · '),
  }));
  return <DataList items={items} label="Enlaces extraídos" />;
}

function DomainList({ domains }: { domains: DomainCount[] }) {
  if (domains.length === 0) {
    return <p className="text-sm text-muted">No se han encontrado dominios.</p>;
  }
  const items: DataListItem[] = domains.map((item) => ({
    id: item.domain,
    title: item.domain,
    meta: `${item.occurrences} ${item.occurrences === 1 ? 'aparición' : 'apariciones'}`,
  }));
  return <DataList items={items} label="Dominios encontrados" />;
}

function SenderBlock({ sender }: { sender: SenderSummary | null }) {
  if (!sender) {
    return <p className="text-sm text-muted">Este tipo de entrada no incluye remitente.</p>;
  }
  const rows: Array<[string, string | null]> = [
    ['Nombre visible', sender.display_name],
    ['Dirección', sender.from_address],
    ['Dominio', sender.from_domain],
    ['Responder a', sender.reply_to],
    ['Return-Path', sender.return_path],
    ['Dominio de firma DKIM', sender.dkim_domain],
    ['Saltos Received', sender.received_hops > 0 ? String(sender.received_hops) : null],
  ];
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-muted">{label}</dt>
          <dd className="min-w-0 break-all font-mono text-ink-soft">{value ?? 'sin dato'}</dd>
        </div>
      ))}
    </dl>
  );
}

function AuthList({ checks }: { checks: AuthCheck[] }) {
  if (checks.length === 0) {
    return (
      <EmptyState
        icon={CircleSlash}
        title="No aplica"
        description="La autenticación del correo solo se evalúa en cabeceras y correos EML."
      />
    );
  }
  return (
    <ul className="flex flex-col gap-3 text-sm">
      {checks.map((check) => (
        <li key={check.mechanism} className="flex flex-col gap-1">
          <p className="flex flex-wrap items-center gap-2 text-ink">
            <span className="font-medium">
              {MECHANISM_LABELS[check.mechanism] ?? check.mechanism}
            </span>
            <span className="text-xs text-muted">· {AUTH_STATE_LABELS[check.state]}</span>
          </p>
          {check.source && <p className="text-xs text-muted">Origen: {check.source}</p>}
        </li>
      ))}
    </ul>
  );
}

function AttachmentList({ attachments }: { attachments: AttachmentInfo[] }) {
  return (
    <ul className="flex flex-col gap-2 text-xs">
      {attachments.map((attachment, index) => (
        <li
          key={`${attachment.sha256}-${index}`}
          className="flex flex-col gap-1 rounded-lg border border-line bg-surface/60 p-3"
        >
          <span className="break-all text-sm text-ink">{attachment.name}</span>
          <span className="text-muted">
            {attachment.content_type ?? 'tipo desconocido'} · {formatBytes(attachment.size_bytes)}
          </span>
          <DetailsDisclosure label="Ver huella">
            <span className="font-mono break-all">SHA-256 {attachment.sha256}</span>
          </DetailsDisclosure>
        </li>
      ))}
    </ul>
  );
}
