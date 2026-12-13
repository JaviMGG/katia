import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';

import { Button } from '../../components/ui/Button';
import { DataList } from '../../components/ui/DataList';
import { EmptyState } from '../../components/ui/EmptyState';
import { Input } from '../../components/ui/Input';
import { Section } from '../../components/ui/Section';
import { formatDateTime } from '../../utils/format';
import { webApi } from '../../services/web';
import { errorMessage } from './errors';
import { AUTHORIZATION_STATEMENT, isPlausibleDomain, normalizeDomainInput } from './labels';
import type { AuthorizedDomain } from '../../types/web';

/** Lists authorized domains and lets the user add (with explicit confirmation) or revoke them. */
export function AuthorizationPanel({
  domains,
  onChanged,
}: {
  domains: AuthorizedDomain[];
  onChanged: () => Promise<void>;
}) {
  const [domain, setDomain] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const normalized = normalizeDomainInput(domain);
  const invalid = domain.length > 0 && !isPlausibleDomain(normalized);

  async function authorize() {
    setBusy(true);
    setError(null);
    try {
      await webApi.authorizeDomain(normalized, confirmed);
      setDomain('');
      setConfirmed(false);
      await onChanged();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(name: string) {
    setBusy(true);
    setError(null);
    try {
      await webApi.revokeDomain(name);
      await onChanged();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section
      title="1. Autoriza un dominio"
      headingId="web-authorization"
      collapsible={false}
      description="Solo se auditan dominios que confirmes como propios o con autorización expresa."
    >
      <div className="flex flex-col gap-4">
        <div className="rounded-md bg-surface/60 p-3 text-sm text-ink-soft">
          <p>
            <span className="font-medium text-ink">Qué se comprueba:</span> TLS, cabeceras, cookies,
            DNS y security.txt, con peticiones públicas.{' '}
            <span className="font-medium text-ink">Qué no se hace:</span> no hay rastreo del sitio
            ni pruebas intrusivas. La auditoría es solo pasiva.
          </p>
        </div>

        <form
          className="flex flex-col gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (!invalid && normalized && confirmed) {
              void authorize();
            }
          }}
        >
          <Input
            label="Dominio"
            placeholder="ejemplo.com"
            value={domain}
            onChange={(event) => setDomain(event.target.value)}
            hint="Solo el nombre de dominio, sin https:// ni rutas."
            error={invalid ? 'Formato de dominio no válido.' : undefined}
            autoComplete="off"
            spellCheck={false}
          />
          <label className="flex items-start gap-2 text-xs text-ink-soft">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={confirmed}
              onChange={(event) => setConfirmed(event.target.checked)}
            />
            <span>{AUTHORIZATION_STATEMENT}</span>
          </label>
          <div>
            <Button
              type="submit"
              variant="primary"
              disabled={busy || invalid || !normalized || !confirmed}
            >
              <ShieldCheck size={16} aria-hidden="true" />
              Autorizar dominio
            </Button>
          </div>
        </form>

        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}

        {domains.length === 0 ? (
          <EmptyState
            title="Sin dominios autorizados"
            description="Añade un dominio y confirma la autorización para poder auditarlo."
          />
        ) : (
          <DataList
            label="Dominios autorizados"
            items={domains.map((item) => ({
              id: item.domain,
              title: item.domain,
              subtitle: `Confirmado el ${formatDateTime(item.confirmed_at)} · versión ${item.confirmation_version}`,
              trailing: (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => void revoke(item.domain)}
                >
                  Revocar autorización de {item.domain}
                </Button>
              ),
            }))}
          />
        )}
      </div>
    </Section>
  );
}
