import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Input } from '../../components/ui/Input';
import { Section } from '../../components/ui/Section';
import { exposureApi } from '../../services/exposure';
import type {
  GenericHttpConfig,
  ProviderInput,
  ProviderKind,
  ProviderView,
} from '../../types/exposure';
import { formatDateTime } from '../../utils/format';
import { messageOf } from './PreviewPanel';

const selectClass =
  'w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none';

const EMPTY_GENERIC: GenericHttpConfig = {
  base_url: '',
  email_path: '/',
  domain_path: null,
  auth_header: null,
  results_pointer: '',
  name_field: 'name',
};

/**
 * Configuration of breach-check providers. API keys are write-only: they go to the OS keyring
 * and are never shown again. Providers are only usable after the user confirms authorization.
 */
export function ProvidersSection() {
  const queryClient = useQueryClient();
  const providers = useQuery({
    queryKey: ['exposure', 'providers'],
    queryFn: () => exposureApi.listProviders(),
  });

  return (
    <Section
      title="Proveedores de comprobación"
      headingId="exposure-providers"
      defaultOpen={false}
      meta={providers.data ? String(providers.data.length) : undefined}
      description="Solo se usan proveedores que configuras y para los que confirmas autorización."
    >
      <div className="flex flex-col gap-5">
        {providers.data && providers.data.length === 0 && (
          <p className="text-sm text-muted">
            No hay proveedores configurados. Las comprobaciones de correo no están disponibles.
          </p>
        )}
        <ul className="flex flex-col gap-3">
          {(providers.data ?? []).map((provider) => (
            <ProviderItem
              key={provider.id}
              provider={provider}
              onChanged={() =>
                queryClient.invalidateQueries({ queryKey: ['exposure', 'providers'] })
              }
            />
          ))}
        </ul>
        <NewProviderForm
          onSaved={() => queryClient.invalidateQueries({ queryKey: ['exposure', 'providers'] })}
        />
      </div>
    </Section>
  );
}

function ProviderItem({ provider, onChanged }: { provider: ProviderView; onChanged: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const remove = useMutation({
    mutationFn: () => exposureApi.deleteProvider(provider.id),
    onSuccess: () => onChanged(),
    onError: (err) => setError(messageOf(err)),
  });
  return (
    <li className="flex flex-col gap-2 rounded-lg border border-line bg-surface/60 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-medium text-ink">{provider.label}</p>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={provider.enabled ? 'safe' : 'neutral'}>
            {provider.enabled ? 'Habilitado' : 'Deshabilitado'}
          </Badge>
          {!provider.authorization_confirmed && (
            <Badge tone="warning">Autorización pendiente</Badge>
          )}
        </div>
      </div>
      <DetailsDisclosure>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
          <dt className="text-muted">Tipo</dt>
          <dd className="text-ink-soft">
            {provider.kind === 'hibp' ? 'Have I Been Pwned' : 'HTTPS genérico'}
          </dd>
          <dt className="text-muted">Clave de API</dt>
          <dd className="text-ink-soft">
            {provider.has_api_key ? 'Configurada' : 'No configurada'}
          </dd>
          <dt className="text-muted">Creado</dt>
          <dd className="text-ink-soft">{formatDateTime(provider.created_at)}</dd>
          {provider.base_url && (
            <>
              <dt className="text-muted">URL base</dt>
              <dd className="break-all text-ink-soft">{provider.base_url}</dd>
            </>
          )}
        </dl>
      </DetailsDisclosure>
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
      <div>
        <Button
          size="sm"
          variant="danger"
          onClick={() => remove.mutate()}
          disabled={remove.isPending}
        >
          Eliminar proveedor
        </Button>
      </div>
    </li>
  );
}

function NewProviderForm({ onSaved }: { onSaved: () => void }) {
  const [kind, setKind] = useState<ProviderKind>('hibp');
  const [label, setLabel] = useState('Have I Been Pwned');
  const [apiKey, setApiKey] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [generic, setGeneric] = useState<GenericHttpConfig>(EMPTY_GENERIC);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const save = useMutation({
    mutationFn: (input: ProviderInput) => exposureApi.saveProvider(input),
    onSuccess: () => {
      setError(null);
      setSaved(true);
      setApiKey('');
      onSaved();
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaved(false);
    save.mutate({
      id: null,
      kind,
      label,
      base_url: null,
      enabled: enabled && authorized,
      authorization_confirmed: authorized,
      api_key: apiKey.trim() === '' ? null : apiKey.trim(),
      clear_api_key: false,
      generic:
        kind === 'generic_http'
          ? {
              ...generic,
              domain_path: generic.domain_path || null,
              auth_header: generic.auth_header || null,
            }
          : null,
    });
  }

  return (
    <form className="flex flex-col gap-4 border-t border-line pt-5" onSubmit={submit} noValidate>
      <p className="text-sm font-medium text-ink">Añadir proveedor</p>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="provider-kind" className="text-xs font-medium text-ink-soft">
          Tipo de proveedor
        </label>
        <select
          id="provider-kind"
          className={selectClass}
          value={kind}
          onChange={(event) => setKind(event.target.value as ProviderKind)}
        >
          <option value="hibp">Have I Been Pwned (API v3, requiere clave)</option>
          <option value="generic_http">HTTPS genérico (configuración propia)</option>
        </select>
      </div>
      <Input
        label="Nombre"
        value={label}
        onChange={(event) => setLabel(event.target.value)}
        maxLength={80}
      />

      {kind === 'hibp' && (
        <Input
          label="Clave de API del proveedor"
          type="password"
          autoComplete="off"
          value={apiKey}
          onChange={(event) => setApiKey(event.target.value)}
          hint="Es la clave de API del servicio, no tu contraseña. Se guarda en el almacén del sistema y no se vuelve a mostrar."
        />
      )}

      {kind === 'generic_http' && (
        <DetailsDisclosure
          defaultOpen
          label="Configuración de la fuente HTTP"
          hideLabel="Ocultar configuración"
          className="rounded-lg border border-line p-3"
        >
          <div className="flex flex-col gap-4 text-sm text-ink">
            <Input
              label="URL base (HTTPS)"
              value={generic.base_url}
              onChange={(event) => setGeneric({ ...generic, base_url: event.target.value })}
            />
            <Input
              label="Ruta de correo (contiene {value})"
              value={generic.email_path}
              onChange={(event) => setGeneric({ ...generic, email_path: event.target.value })}
            />
            <Input
              label="Ruta de dominio (opcional, contiene {value})"
              value={generic.domain_path ?? ''}
              onChange={(event) => setGeneric({ ...generic, domain_path: event.target.value })}
            />
            <Input
              label="Cabecera de la clave (opcional)"
              value={generic.auth_header ?? ''}
              onChange={(event) => setGeneric({ ...generic, auth_header: event.target.value })}
            />
            <Input
              label="Puntero JSON a la lista (vacío = raíz)"
              value={generic.results_pointer}
              onChange={(event) => setGeneric({ ...generic, results_pointer: event.target.value })}
            />
            <Input
              label="Campo con el nombre de la filtración"
              value={generic.name_field}
              onChange={(event) => setGeneric({ ...generic, name_field: event.target.value })}
            />
            {apiKey !== '' || generic.auth_header ? (
              <Input
                label="Clave de API (opcional)"
                type="password"
                autoComplete="off"
                value={apiKey}
                onChange={(event) => setApiKey(event.target.value)}
              />
            ) : null}
          </div>
        </DetailsDisclosure>
      )}

      <label className="flex items-start gap-2 text-xs text-ink-soft">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={authorized}
          onChange={(event) => setAuthorized(event.target.checked)}
        />
        Confirmo que tengo autorización para consultar este proveedor con los datos que indique
        KATIA en la vista previa.
      </label>
      <label className="flex items-center gap-2 text-xs text-ink-soft">
        <input
          type="checkbox"
          checked={enabled}
          disabled={!authorized}
          onChange={(event) => setEnabled(event.target.checked)}
        />
        Habilitar ahora (requiere la confirmación anterior)
      </label>

      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
      {saved && <p className="text-xs text-safe">Proveedor guardado.</p>}
      <div>
        <Button type="submit" variant="secondary" disabled={save.isPending || label.trim() === ''}>
          Guardar proveedor
        </Button>
      </div>
    </form>
  );
}
