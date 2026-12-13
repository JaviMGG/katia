import { useCallback, useEffect, useState } from 'react';

import { ResultLayout } from '../../components/result/ResultLayout';
import { PageHeader } from '../../components/ui/PageHeader';
import { webApi } from '../../services/web';
import type { AuditSummary, AuthorizedDomain, WebAuditReport } from '../../types/web';
import { AuditPanel } from './AuditPanel';
import { AuthorizationPanel } from './AuthorizationPanel';
import { ChecksTable } from './ChecksTable';
import { errorMessage } from './errors';
import { HistoryPanel } from './HistoryPanel';

export default function WebAuditPage() {
  const [domains, setDomains] = useState<AuthorizedDomain[]>([]);
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [report, setReport] = useState<WebAuditReport | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [opening, setOpening] = useState(false);

  const reloadDomains = useCallback(async () => {
    setDomains(await webApi.listAuthorizedDomains());
  }, []);

  const reloadAudits = useCallback(async () => {
    setAudits(await webApi.listAudits(50));
  }, []);

  const reloadAll = useCallback(async () => {
    try {
      await Promise.all([reloadDomains(), reloadAudits()]);
      setLoadError(null);
    } catch (cause) {
      setLoadError(errorMessage(cause));
    }
  }, [reloadDomains, reloadAudits]);

  useEffect(() => {
    // Initial load. State is set only after the awaited calls, and never after unmount.
    let active = true;
    void (async () => {
      try {
        const [loadedDomains, loadedAudits] = await Promise.all([
          webApi.listAuthorizedDomains(),
          webApi.listAudits(50),
        ]);
        if (active) {
          setDomains(loadedDomains);
          setAudits(loadedAudits);
          setLoadError(null);
        }
      } catch (cause) {
        if (active) {
          setLoadError(errorMessage(cause));
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  async function openAudit(id: string) {
    setOpening(true);
    setLoadError(null);
    try {
      setReport(await webApi.getAudit(id));
    } catch (cause) {
      setLoadError(errorMessage(cause));
    } finally {
      setOpening(false);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Auditoría de seguridad web"
        description="Revisa la configuración pública de un sitio que controlas o para el que tienes autorización."
      />

      {loadError && (
        <p role="alert" className="text-sm text-danger">
          {loadError}
        </p>
      )}

      <AuthorizationPanel domains={domains} onChanged={reloadAll} />
      <AuditPanel domains={domains} onReport={setReport} onFinished={reloadAudits} />

      {report && (
        <section aria-label="Resultado de la auditoría" className="flex flex-col gap-4">
          <p className="text-sm text-muted">
            Dominio auditado: <span className="font-mono text-ink">{report.domain}</span>
          </p>
          <ResultLayout result={report.result} />
          <ChecksTable key={report.audit_id} checks={report.checks} />
        </section>
      )}

      <HistoryPanel audits={audits} onOpen={(id) => void openAudit(id)} busy={opening} />
    </div>
  );
}
