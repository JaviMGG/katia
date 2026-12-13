import { useMutation } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Input } from '../../components/ui/Input';
import { Section } from '../../components/ui/Section';
import { exposureApi } from '../../services/exposure';
import type { CheckPreview, OwnershipChallenge } from '../../types/exposure';
import { formatDateTime } from '../../utils/format';
import { messageOf } from './PreviewPanel';

/**
 * Domain ownership procedure: KATIA generates a token; the user publishes it as a DNS TXT record;
 * KATIA then checks the record (after a preview) before ownership-restricted checks are allowed.
 */
export function OwnershipSection({ onPreview }: { onPreview: (preview: CheckPreview) => void }) {
  const [domain, setDomain] = useState('');
  const [challenge, setChallenge] = useState<OwnershipChallenge | null>(null);
  const [error, setError] = useState<string | null>(null);

  const start = useMutation({
    mutationFn: () => exposureApi.startOwnership(domain.trim()),
    onSuccess: (value) => {
      setError(null);
      setChallenge(value);
    },
    onError: (err) => setError(messageOf(err)),
  });

  const verify = useMutation({
    mutationFn: (issued: OwnershipChallenge) =>
      exposureApi.prepareCheck({
        kind: 'domain_ownership',
        value: issued.domain,
        provider_id: null,
      }),
    onSuccess: (preview) => {
      setError(null);
      onPreview(preview);
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    start.mutate();
  }

  return (
    <Section
      title="Propiedad del dominio"
      headingId="exposure-ownership"
      defaultOpen={false}
      description="Solo para filtraciones de un dominio propio: basta con publicar un registro TXT."
    >
      <div className="flex flex-col gap-4">
        <form className="flex flex-col gap-3" onSubmit={submit} noValidate>
          <Input
            label="Dominio propio"
            name="ownership-domain"
            autoComplete="off"
            spellCheck={false}
            placeholder="dominio.com"
            value={domain}
            onChange={(event) => setDomain(event.target.value)}
          />
          <div>
            <Button
              type="submit"
              variant="secondary"
              disabled={start.isPending || domain.trim() === ''}
            >
              Generar registro de verificación
            </Button>
          </div>
        </form>

        {challenge && (
          <div className="flex flex-col gap-3 rounded-lg border border-line bg-surface/60 p-4 text-sm">
            <p className="text-sm text-ink-soft">
              Publica un registro <span className="font-medium text-ink">TXT</span> con este valor
              en tu DNS. Caduca el {formatDateTime(challenge.expires_at)}.
            </p>
            <DetailsDisclosure label="Ver el registro y las instrucciones" hideLabel="Ocultar">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2">
                <dt className="text-muted">Nombre</dt>
                <dd className="break-all font-mono text-ink">{challenge.record_name}</dd>
                <dt className="text-muted">Valor</dt>
                <dd className="break-all font-mono text-ink">{challenge.record_value}</dd>
              </dl>
              <ul className="mt-3 list-disc pl-5 text-muted">
                {challenge.instructions.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </DetailsDisclosure>
            <div>
              <Button
                variant="primary"
                onClick={() => verify.mutate(challenge)}
                disabled={verify.isPending}
              >
                Comprobar registro publicado
              </Button>
            </div>
          </div>
        )}

        {error && (
          <p role="alert" className="text-xs text-danger">
            {error}
          </p>
        )}
      </div>
    </Section>
  );
}
