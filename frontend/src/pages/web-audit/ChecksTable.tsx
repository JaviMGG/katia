import { Badge } from '../../components/ui/Badge';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Section } from '../../components/ui/Section';
import { CONFIDENCE_LABELS, RISK_LABELS } from '../../utils/labels';
import { CHECK_STATUS_LABELS, CHECK_STATUS_TONES } from './labels';
import type { CheckResult, CheckStatus } from '../../types/web';

const GROUPS: { status: CheckStatus; title: string; description: string; defaultOpen: boolean }[] =
  [
    {
      status: 'fail',
      title: 'Fallos',
      description: 'Conviene revisar estos puntos primero.',
      defaultOpen: true,
    },
    {
      status: 'warning',
      title: 'Avisos',
      description: 'Mejoras recomendadas.',
      defaultOpen: true,
    },
    {
      status: 'pass',
      title: 'Correctos',
      description: 'Sin problemas detectados.',
      defaultOpen: true,
    },
    {
      status: 'info',
      title: 'Informativos',
      description: 'Datos sin valoración.',
      defaultOpen: true,
    },
    {
      status: 'error',
      title: 'No evaluables',
      description: '«No evaluable» significa que no se pudo comprobar, no que sea correcta.',
      defaultOpen: true,
    },
  ];

/** Checks grouped by status in a dashboard-like layout. */
export function ChecksTable({ checks }: { checks: CheckResult[] }) {
  return (
    <div className="grid gap-3 xl:grid-cols-2">
      {GROUPS.map((group) => {
        const items = checks.filter((check) => check.status === group.status);
        if (items.length === 0) {
          return null;
        }
        const scrollable = ['warning', 'pass', 'info'].includes(group.status) && items.length > 4;
        return (
          <Section
            key={group.status}
            title={group.title}
            description={group.description}
            collapsible={false}
            meta={String(items.length)}
          >
            <ul className={`flex flex-col gap-3 ${scrollable ? 'max-h-[26rem] overflow-y-auto pr-1' : ''}`}>
              {items.map((check) => (
                <CheckItem key={check.id} check={check} />
              ))}
            </ul>
          </Section>
        );
      })}
    </div>
  );
}

function CheckItem({ check }: { check: CheckResult }) {
  const hasDetails = check.evidence.length > 0 || check.references.length > 0;
  return (
    <li className="rounded-lg border border-line bg-surface/60 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={CHECK_STATUS_TONES[check.status]}>{CHECK_STATUS_LABELS[check.status]}</Badge>
        {check.severity && (
          <Badge tone="neutral">Riesgo orientativo: {RISK_LABELS[check.severity]}</Badge>
        )}
        <p className="text-sm font-medium text-ink">{check.title}</p>
      </div>
      <p className="mt-2 text-sm text-ink-soft">{check.detail}</p>
      {check.recommendation && (
        <p className="mt-2 text-xs text-ink-soft">
          <span className="font-medium text-ink">Recomendación:</span> {check.recommendation}
        </p>
      )}
      {hasDetails && (
        <div className="mt-3">
          <DetailsDisclosure label="Ver datos técnicos">
            <p className="mb-2">Confianza: {CONFIDENCE_LABELS[check.confidence]}</p>
            {check.evidence.length > 0 && (
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
                {check.evidence.map((item, index) => (
                  <div key={`${item.label}-${index}`} className="contents">
                    <dt className="text-muted">{item.label}</dt>
                    <dd className="min-w-0 break-all font-mono text-ink-soft">{item.value}</dd>
                  </div>
                ))}
              </dl>
            )}
            {check.references.length > 0 && (
              <div className="mt-3 text-muted">
                <p>Referencias técnicas (texto, no se abren automáticamente):</p>
                <ul className="mt-1 flex flex-col gap-0.5 break-all font-mono">
                  {check.references.map((reference) => (
                    <li key={reference}>{reference}</li>
                  ))}
                </ul>
              </div>
            )}
          </DetailsDisclosure>
        </div>
      )}
    </li>
  );
}
