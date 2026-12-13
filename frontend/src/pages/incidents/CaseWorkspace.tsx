import { useQuery } from '@tanstack/react-query';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Section } from '../../components/ui/Section';
import { incidentKeys, incidentsApi } from '../../services/incidents';
import { CATEGORY_LABELS, PRIORITY_LABELS, STATUS_LABELS } from './labels';
import { EvidenceTab } from './EvidenceTab';
import { ExportTab } from './ExportTab';
import { HistoryTab } from './HistoryTab';
import { IndicatorsTab } from './IndicatorsTab';
import { OverviewTab } from './OverviewTab';
import { RelationsTab } from './RelationsTab';
import { TimelineTab } from './TimelineTab';
import { PRIORITY_TONE, STATUS_TONE, messageOf } from './shared';

export function CaseWorkspace({ caseId, onClosed }: { caseId: string; onClosed: () => void }) {
  const detail = useQuery({
    queryKey: incidentKeys.detail(caseId),
    queryFn: () => incidentsApi.getCase(caseId),
  });

  if (detail.isPending) {
    return <p className="text-sm text-muted">Cargando caso…</p>;
  }
  if (detail.isError) {
    return (
      <Card>
        <p role="alert" className="text-sm text-danger">
          {messageOf(detail.error)}
        </p>
        <Button className="mt-4" variant="ghost" onClick={onClosed}>
          Volver a la lista
        </Button>
      </Card>
    );
  }

  const data = detail.data;
  const { case: incident } = data;
  const activeEvidence = data.evidence.filter((item) => item.removed === null);
  const activeEntries = data.timeline.filter((entry) => entry.removed === null);

  const activeRelations = data.relations.filter((relation) => relation.removed === null);

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <header className="flex flex-col gap-3 rounded-lg border border-line bg-panel/80 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="font-mono text-xs text-muted">{incident.identifier}</p>
            <h2 className="text-title font-semibold tracking-tight text-ink">{incident.name}</h2>
          </div>
          <Button size="sm" variant="ghost" onClick={onClosed}>
            Cerrar caso
          </Button>
        </div>
        <div className="flex flex-wrap gap-2">
          <Badge tone={STATUS_TONE[incident.status]}>{STATUS_LABELS[incident.status]}</Badge>
          <Badge tone={PRIORITY_TONE[incident.priority]}>
            Prioridad {PRIORITY_LABELS[incident.priority].toLowerCase()}
          </Badge>
          <Badge tone="neutral">{CATEGORY_LABELS[incident.category]}</Badge>
          <Badge tone="blue">
            {activeEvidence.length} {activeEvidence.length === 1 ? 'evidencia' : 'evidencias'}
          </Badge>
        </div>
      </header>

      <OverviewTab detail={data} />

      <Section
        title="Evidencias"
        headingId="case-section-evidence"
        defaultOpen={false}
        meta={`${activeEvidence.length} activas`}
      >
        <EvidenceTab caseId={caseId} evidence={data.evidence} />
      </Section>

      <Section
        title="Indicadores"
        headingId="case-section-indicators"
        defaultOpen={false}
        meta={String(data.indicators.length)}
      >
        <IndicatorsTab indicators={data.indicators} />
      </Section>

      <Section
        title="Cronología"
        headingId="case-section-timeline"
        defaultOpen={false}
        meta={`${activeEntries.length} eventos`}
      >
        <TimelineTab caseId={caseId} entries={data.timeline} evidence={activeEvidence} />
      </Section>

      <Section
        title="Relaciones"
        headingId="case-section-relations"
        defaultOpen={false}
        meta={`${activeRelations.length} activas`}
      >
        <RelationsTab
          caseId={caseId}
          relations={data.relations}
          evidence={activeEvidence}
          entries={activeEntries}
        />
      </Section>

      <Section
        title="Exportar"
        headingId="case-section-export"
        defaultOpen={false}
        description="Informes y listados del caso en varios formatos."
      >
        <ExportTab caseId={caseId} />
      </Section>

      <Section
        title="Historial de cambios"
        headingId="case-section-history"
        defaultOpen={false}
        meta={String(data.history.length)}
      >
        <HistoryTab history={data.history} />
      </Section>
    </div>
  );
}
