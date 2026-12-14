import { CircleSlash, Info } from 'lucide-react';
import type { ReactNode } from 'react';

import { Card } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { Section } from '../ui/Section';
import { formatDateTime } from '../../utils/format';
import { SOURCE_STATE_LABELS, VERDICT_EXPLANATIONS, VERDICT_LABELS } from '../../utils/labels';
import type { AnalysisResult, Evidence, Indicator, SourceStatus } from '../../types/result';
import { ConfidenceBadge, RiskBadge, VerdictBadge } from './VerdictBadge';

/**
 * Common result structure used by every tool, in reading order:
 * 1. Verdict, risk and analysis date, then Resumen and Nivel de riesgo.
 * 2. (optional) extra content from the tool.
 * 3. Indicadores.
 * 4. Evidencias, Fuentes and Limitaciones.
 */
export function ResultLayout({
  result,
  headerActions,
  afterSummary,
  children,
  showRecommendations = false,
  footerCollapsible = true,
  showFooter = true,
}: {
  result: AnalysisResult;
  headerActions?: ReactNode;
  afterSummary?: ReactNode;
  children?: ReactNode;
  showRecommendations?: boolean;
  footerCollapsible?: boolean;
  showFooter?: boolean;
}) {
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <VerdictBadge verdict={result.verdict} />
          <RiskBadge risk={result.risk} />
          <p className="text-xs text-muted">
            <span>Fecha del análisis: </span>
            <time dateTime={result.analyzed_at}>{formatDateTime(result.analyzed_at)}</time>
          </p>
        </div>
        {headerActions}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Resumen" headingId="result-summary">
          <p className="text-sm leading-relaxed text-ink-soft">{result.summary}</p>
        </Card>
        <Card title="Nivel de riesgo" headingId="result-risk">
          <p className="text-sm text-ink-soft">
            <span className="font-medium text-ink">{VERDICT_LABELS[result.verdict]}.</span>{' '}
            {VERDICT_EXPLANATIONS[result.verdict]}
          </p>
        </Card>
      </div>

      {afterSummary}

      <Card
        title="Indicadores"
        headingId="result-indicators"
        description="Distingue confirmaciones, heurísticas e interpretaciones de IA."
      >
        {result.indicators.length === 0 ? (
          <EmptyState
            icon={CircleSlash}
            title="Sin indicadores"
            description="No se han registrado indicadores. Esto no implica que el elemento sea seguro."
          />
        ) : (
          <ul className="flex flex-col gap-2">
            {result.indicators.map((indicator) => (
              <IndicatorItem key={indicator.id} indicator={indicator} />
            ))}
          </ul>
        )}
      </Card>

      {showRecommendations && (
        <Card title="Recomendaciones" headingId="result-recommendations">
          <BulletList items={result.recommendations} emptyText="Sin recomendaciones." />
        </Card>
      )}

      {children}

      {showFooter && (
        <div className="flex flex-col gap-2">
          <Section
            title="Evidencias"
            headingId="result-evidence"
            defaultOpen={!footerCollapsible}
            collapsible={footerCollapsible}
            meta={String(result.evidence.length)}
          >
            <EvidenceList items={result.evidence} emptyText="No hay evidencias registradas." />
          </Section>
          <Section
            title="Fuentes"
            headingId="result-sources"
            defaultOpen={!footerCollapsible}
            collapsible={footerCollapsible}
            meta={String(result.sources.length)}
          >
            <SourceList sources={result.sources} />
          </Section>
          <Section
            title="Limitaciones"
            headingId="result-limitations"
            defaultOpen={!footerCollapsible}
            collapsible={footerCollapsible}
            meta={String(result.limitations.length)}
          >
            <BulletList items={result.limitations} emptyText="Sin limitaciones declaradas." />
          </Section>
        </div>
      )}
    </div>
  );
}

function IndicatorItem({ indicator }: { indicator: Indicator }) {
  return (
    <li className="rounded-md border border-line bg-surface/60 px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <ConfidenceBadge confidence={indicator.confidence} />
        <RiskBadge risk={indicator.severity} />
        <p className="text-sm font-medium text-ink">{indicator.title}</p>
      </div>
      <p className="mt-1 text-sm text-ink-soft">{indicator.detail}</p>
      {indicator.evidence.length > 0 && (
        <div className="mt-2">
          <EvidenceList items={indicator.evidence} emptyText="" />
        </div>
      )}
    </li>
  );
}

function EvidenceList({ items, emptyText }: { items: Evidence[]; emptyText: string }) {
  if (items.length === 0) {
    return <p className="text-sm text-muted">{emptyText}</p>;
  }
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
      {items.map((item, index) => (
        <div key={`${item.label}-${index}`} className="contents">
          <dt className="text-muted">{item.label}</dt>
          <dd className="min-w-0 break-all font-mono text-ink-soft">
            {item.value}
            <span className="ml-2 font-sans text-xs text-muted">({item.source})</span>
          </dd>
        </div>
      ))}
    </dl>
  );
}

function SourceList({ sources }: { sources: SourceStatus[] }) {
  if (sources.length === 0) {
    return <p className="text-sm text-muted">No se ha consultado ninguna fuente externa.</p>;
  }
  return (
    <ul className="flex flex-col gap-2 text-sm">
      {sources.map((source) => (
        <li key={source.source} className="flex flex-col gap-0.5">
          <p className="flex items-center gap-2 text-ink">
            <span className="font-medium">{source.source}</span>
            <span className="text-xs text-muted">· {SOURCE_STATE_LABELS[source.state]}</span>
          </p>
          <p className="text-xs text-muted">
            Última sincronización: {formatDateTime(source.last_sync)}
          </p>
          {source.limits && <p className="text-xs text-muted">Límites: {source.limits}</p>}
          {source.terms && <p className="text-xs text-muted">Términos: {source.terms}</p>}
        </li>
      ))}
    </ul>
  );
}

function BulletList({ items, emptyText }: { items: string[]; emptyText: string }) {
  if (items.length === 0) {
    return <p className="text-sm text-muted">{emptyText}</p>;
  }
  return (
    <ul className="flex flex-col gap-1.5 text-sm text-ink-soft">
      {items.map((item, index) => (
        <li key={index} className="flex gap-2">
          <Info size={14} aria-hidden="true" className="mt-0.5 shrink-0 text-electric-soft" />
          <span>{item}</span>
        </li>
      ))}
    </ul>
  );
}
