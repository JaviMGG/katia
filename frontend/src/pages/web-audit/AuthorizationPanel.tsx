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
import { isPlausibleDomain, normalizeDomainInput } from './labels';
import type { AuthorizedDomain } from '../../types/web';

/** Lists authorized domains and lets the user add or revoke them. */
export function AuthorizationPanel({
  domains,
  onChanged,
}: {
  domains: AuthorizedDomain[];
  onChanged: () => Promise<void>;
}) {
  const [domain, setDomain] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const normalized = normalizeDomainInput(domain);
  const invalid = domain.length > 0 && !isPlausibleDomain(normalized);

  async function authorize() {
    setBusy(true);
    setError(null);
    try {
      await webApi.authorizeDomain(normalized);
      setDomain('');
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
      description="Añade dominios que quieras auditar."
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
            if (!invalid && normalized) {
              void authorize();
            }
          }}
        >
          <div className="flex gap-2">
            <div className="flex-1">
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
            </div>
            <div className="self-end">
              <Button type="submit" variant="primary" disabled={busy || invalid || !normalized}>
                <ShieldCheck size={16} aria-hidden="true" />
                Añadir
              </Button>
            </div>
          </div>
        </form>

        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}

        {domains.length === 0 ? (
          <EmptyState
            title="Sin dominios"
            description="Añade un dominio para poder auditarlo."
          />
        ) : (
          <DataList
            label="Dominios"
            items={domains.map((item) => ({
              id: item.domain,
              title: item.domain,
              subtitle: `Añadido el ${formatDateTime(item.confirmed_at)}`,
              trailing: (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => void revoke(item.domain)}
                >
                  Quitar
                </Button>
              ),
            }))}
          />
        )}
      </div>
    </Section>
  );
}
