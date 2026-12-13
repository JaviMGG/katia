import { useState } from 'react';
import { Globe } from 'lucide-react';

import { Button } from '../../components/ui/Button';
import { Section } from '../../components/ui/Section';
import { webApi } from '../../services/web';
import { errorMessage } from './errors';
import type { AuthorizedDomain, WebAuditReport } from '../../types/web';

/** Runs a passive audit of one authorized domain. Each run requires its own confirmation. */
export function AuditPanel({
  domains,
  onReport,
  onFinished,
}: {
  domains: AuthorizedDomain[];
  onReport: (report: WebAuditReport) => void;
  onFinished: () => Promise<void>;
}) {
  const [selected, setSelected] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const target = domains.some((item) => item.domain === selected)
    ? selected
    : (domains[0]?.domain ?? '');

  async function run() {
    setRunning(true);
    setError(null);
    try {
      const report = await webApi.runAudit(target, true);
      setConfirmed(false);
      onReport(report);
      await onFinished();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Section
      title="2. Ejecuta una auditoría"
      headingId="web-run"
      collapsible={false}
      description="Una petición por recurso. No se rastrea el sitio."
    >
      {domains.length === 0 ? (
        <p className="text-sm text-muted">Autoriza primero un dominio para poder auditarlo.</p>
      ) : (
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (confirmed && target) {
              void run();
            }
          }}
        >
          <div className="flex flex-col gap-1.5">
            <label htmlFor="web-audit-target" className="text-xs font-medium text-ink-soft">
              Dominio autorizado
            </label>
            <select
              id="web-audit-target"
              value={target}
              onChange={(event) => setSelected(event.target.value)}
              className="w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none"
            >
              {domains.map((item) => (
                <option key={item.domain} value={item.domain}>
                  {item.domain}
                </option>
              ))}
            </select>
          </div>
          <label className="flex items-start gap-2 text-xs text-ink-soft">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={confirmed}
              onChange={(event) => setConfirmed(event.target.checked)}
            />
            <span>
              Confirmo que sigo teniendo autorización para auditar {target} en este momento.
            </span>
          </label>
          <div>
            <Button type="submit" variant="primary" disabled={running || !confirmed || !target}>
              <Globe size={16} aria-hidden="true" />
              {running ? 'Auditando…' : 'Ejecutar auditoría pasiva'}
            </Button>
          </div>
          {error && (
            <p role="alert" className="text-sm text-danger">
              {error}
            </p>
          )}
        </form>
      )}
    </Section>
  );
}
