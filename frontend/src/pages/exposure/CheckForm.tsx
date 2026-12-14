import { useMutation, useQuery } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Input } from '../../components/ui/Input';
import { exposureApi } from '../../services/exposure';
import type { CheckKind, CheckPreview } from '../../types/exposure';
import { messageOf } from './PreviewPanel';
import { KIND_LABELS, PROVIDER_KINDS } from './labels';

const KINDS: CheckKind[] = ['email', 'domain_dns', 'domain_breach'];

const selectClass =
  'w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none';

/** Input form. It only prepares a preview; transmission happens after the user confirms it. */
export function CheckForm({ onPreview }: { onPreview: (preview: CheckPreview) => void }) {
  const [kind, setKind] = useState<CheckKind>('email');
  const [value, setValue] = useState('');
  const [providerId, setProviderId] = useState('');
  const [error, setError] = useState<string | null>(null);

  const providers = useQuery({
    queryKey: ['exposure', 'providers'],
    queryFn: () => exposureApi.listProviders(),
  });
  const usable = (providers.data ?? []).filter((p) => p.enabled && p.authorization_confirmed);
  const needsProvider = PROVIDER_KINDS.includes(kind);

  const prepare = useMutation({
    mutationFn: () =>
      exposureApi.prepareCheck({
        kind,
        value: value.trim(),
        provider_id: needsProvider ? providerId : null,
      }),
    onSuccess: (preview) => {
      setError(null);
      onPreview(preview);
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (needsProvider && !providerId) {
      setError('Selecciona un proveedor autorizado. Añádelo en la sección Proveedores.');
      return;
    }
    prepare.mutate();
  }

  const placeholder = kind === 'email' ? 'nombre@dominio.com' : 'dominio.com';
  const hint =
    kind === 'domain_breach'
      ? 'Solo para dominios verificados como propios (sección Propiedad del dominio).'
      : kind === 'domain_dns'
        ? 'Lee registros públicos SPF, DMARC y MX. No necesita propiedad del dominio.'
        : 'Solo se envía la dirección indicada al proveedor, tras tu confirmación.';

  return (
    <Card
      title="Nueva comprobación"
      headingId="exposure-new-check"
      description="Revisa la vista previa antes de confirmar."
    >
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="exposure-kind" className="text-xs font-medium text-ink-soft">
            Tipo de comprobación
          </label>
          <select
            id="exposure-kind"
            className={selectClass}
            value={kind}
            onChange={(event) => setKind(event.target.value as CheckKind)}
          >
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {KIND_LABELS[k]}
              </option>
            ))}
          </select>
        </div>

        <Input
          label={kind === 'email' ? 'Correo electrónico' : 'Dominio'}
          name="value"
          autoComplete="off"
          spellCheck={false}
          placeholder={placeholder}
          hint={hint}
          value={value}
          onChange={(event) => setValue(event.target.value)}
          error={error ?? undefined}
        />

        {needsProvider && (
          <div className="flex flex-col gap-1.5">
            <label htmlFor="exposure-provider" className="text-xs font-medium text-ink-soft">
              Proveedor autorizado
            </label>
            <select
              id="exposure-provider"
              className={selectClass}
              value={providerId}
              onChange={(event) => setProviderId(event.target.value)}
            >
              <option value="">Selecciona un proveedor</option>
              {usable.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
            {usable.length === 0 && (
              <p className="text-xs text-warning">
                No hay proveedores configurados. Para consultar filtraciones necesitas añadir uno.
                Mientras tanto, puedes usar “Dominio: configuración pública de correo (SPF, DMARC)”, que no necesita proveedor.
              </p>
            )}
          </div>
        )}

        <div>
          <Button
            type="submit"
            variant="primary"
            disabled={prepare.isPending || value.trim() === ''}
          >
            Preparar vista previa
          </Button>
        </div>
      </form>
    </Card>
  );
}
