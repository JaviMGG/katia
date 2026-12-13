import { Button } from '../../components/ui/Button';
import { DataList } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { Section } from '../../components/ui/Section';
import { History } from 'lucide-react';
import { RiskBadge, VerdictBadge } from '../../components/result/VerdictBadge';
import { formatDateTime } from '../../utils/format';
import type { AuditSummary } from '../../types/web';

/** Stored audits, newest first. Opening one loads its full report from the database. */
export function HistoryPanel({
  audits,
  onOpen,
  busy,
}: {
  audits: AuditSummary[];
  onOpen: (id: string) => void;
  busy: boolean;
}) {
  return (
    <Section
      title="Auditorías anteriores"
      headingId="web-history"
      defaultOpen={false}
      meta={String(audits.length)}
    >
      {audits.length === 0 ? (
        <EmptyState
          icon={History}
          title="Sin auditorías guardadas"
          description="Las auditorías ejecutadas aparecerán aquí."
        />
      ) : (
        <DataList
          label="Auditorías anteriores"
          items={audits.map((audit) => ({
            id: audit.audit_id,
            title: audit.domain,
            subtitle: formatDateTime(audit.checked_at),
            trailing: (
              <>
                <VerdictBadge verdict={audit.verdict} />
                <RiskBadge risk={audit.risk} />
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => onOpen(audit.audit_id)}
                >
                  Ver informe de {audit.domain}, {formatDateTime(audit.checked_at)}
                </Button>
              </>
            ),
          }))}
        />
      )}
    </Section>
  );
}
