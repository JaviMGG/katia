import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Input } from '../../components/ui/Input';
import { useAppSettings } from '../../hooks/useAppSettings';
import {
  CONNECTION_LABELS,
  OPERATION_LABELS,
  OUTCOME_LABELS,
  PROVIDER_BASE_URL_HINTS,
  PROVIDER_KIND_LABELS,
} from '../../pages/ai-assistant/labels';
import { aiApi } from '../../services/ai';
import { KatiaCommandError } from '../../services/tauri';
import type {
  AiPolicy,
  ConnectionStatus,
  ProviderInput,
  ProviderKind,
  ProviderView,
  RedactionOptions,
} from '../../types/ai';
import { formatDateTime } from '../../utils/format';

const KEYS = {
  providers: ['ai', 'providers'] as const,
  policy: ['ai', 'policy'] as const,
  usage: ['ai', 'usage'] as const,
};

const selectClass =
  'w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none';

const MAX_BUDGET = 5_000_000;
const MIN_TIMEOUT = 5;
const MAX_TIMEOUT = 300;

/**
 * AI provider configuration. API keys are write-only: they go to the OS keyring and only the
 * fact that one exists is shown. Remote providers receive data only through the assistant, after
 * the transmission preview.
 */
export function AiProvidersSection() {
  const settings = useAppSettings();
  const providers = useQuery({ queryKey: KEYS.providers, queryFn: () => aiApi.listProviders() });
  const policy = useQuery({ queryKey: KEYS.policy, queryFn: () => aiApi.getPolicy() });
  const usage = useQuery({ queryKey: KEYS.usage, queryFn: () => aiApi.listUsage(10) });

  return (
    <Card
      title="Proveedores de IA"
      headingId="ai-providers-heading"
      description="La IA es opcional. Con la IA desactivada, KATIA funciona igual. Las claves se guardan en el almacén del sistema y nunca se muestran de nuevo."
    >
      <div className="flex flex-col gap-6">
        <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
          <span>Estado de la IA:</span>
          <Badge tone={settings.data?.ai_enabled ? 'safe' : 'neutral'}>
            {settings.data?.ai_enabled
              ? 'Activada'
              : 'Desactivada (activa la opción en Ajustes generales)'}
          </Badge>
          {settings.data?.offline_mode && (
            <Badge tone="warning">
              Modo sin conexión: los proveedores remotos están bloqueados
            </Badge>
          )}
        </div>

        {providers.isError && <p className="text-sm text-danger">{messageOf(providers.error)}</p>}
        {providers.data && providers.data.length === 0 && (
          <p className="text-sm text-muted">
            No hay proveedores configurados. El asistente IA no está disponible.
          </p>
        )}

        <ul className="flex flex-col gap-3">
          {(providers.data ?? []).map((provider) => (
            <ProviderItem key={provider.id} provider={provider} />
          ))}
        </ul>

        <NewProviderForm />

        <PolicyForm policy={policy.data} loading={policy.isPending} error={policy.error} />

        <div className="flex flex-col gap-3 border-t border-line pt-5">
          <p className="text-sm font-medium text-ink">Uso reciente</p>
          <p className="text-xs text-muted">
            Solo se registran tokens, proveedor, modelo, resultado y fecha. Los límites de uso del
            proveedor no se consultan porque no están disponibles a través de su API en esta
            versión.
          </p>
          {usage.data && usage.data.length === 0 && (
            <p className="text-xs text-muted">Todavía no hay uso registrado.</p>
          )}
          {usage.data && usage.data.length > 0 && (
            <ul className="flex flex-col gap-1 text-xs text-ink-soft">
              {usage.data.map((entry) => (
                <li key={entry.id} className="flex flex-wrap gap-x-3">
                  <span>{formatDateTime(entry.occurred_at)}</span>
                  <span>{entry.provider_kind}</span>
                  <span>{entry.model}</span>
                  <span>{OPERATION_LABELS[entry.operation]}</span>
                  <span>{OUTCOME_LABELS[entry.outcome]}</span>
                  <span>
                    {entry.input_tokens === null && entry.output_tokens === null
                      ? 'tokens no informados'
                      : `${entry.total_tokens} tokens`}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Card>
  );
}

function stateTone(state: ConnectionStatus['state']): BadgeTone {
  return state === 'connected'
    ? 'safe'
    : state === 'disabled' || state === 'no_provider'
      ? 'neutral'
      : 'warning';
}

function ProviderItem({ provider }: { provider: ProviderView }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<ConnectionStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: KEYS.providers });

  const test = useMutation({
    mutationFn: () => aiApi.testProvider(provider.id),
    onSuccess: (result) => {
      setError(null);
      setStatus(result);
    },
    onError: (err) => setError(messageOf(err)),
  });
  const makeDefault = useMutation({
    mutationFn: (id: string | null) => aiApi.setDefaultProvider(id),
    onSuccess: () => {
      setError(null);
      void refresh();
      void queryClient.invalidateQueries({ queryKey: ['settings'] });
    },
    onError: (err) => setError(messageOf(err)),
  });
  const clearKey = useMutation({
    mutationFn: () =>
      aiApi.saveProvider({
        id: provider.id,
        kind: provider.kind,
        label: provider.label,
        base_url: provider.base_url,
        model: provider.model,
        enabled: provider.enabled,
        api_key: null,
        clear_api_key: true,
      }),
    onSuccess: () => {
      setError(null);
      void refresh();
    },
    onError: (err) => setError(messageOf(err)),
  });
  const remove = useMutation({
    mutationFn: () => aiApi.deleteProvider(provider.id),
    onSuccess: () => {
      void refresh();
      void queryClient.invalidateQueries({ queryKey: ['settings'] });
    },
    onError: (err) => setError(messageOf(err)),
  });

  const busy = test.isPending || makeDefault.isPending || clearKey.isPending || remove.isPending;

  return (
    <li className="flex flex-col gap-3 rounded-lg border border-line bg-surface/60 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <p className="text-sm font-medium text-ink">{provider.label}</p>
        <Badge tone="neutral">{PROVIDER_KIND_LABELS[provider.kind]}</Badge>
        <Badge tone={provider.enabled ? 'safe' : 'neutral'}>
          {provider.enabled ? 'Habilitado' : 'Deshabilitado'}
        </Badge>
        <Badge tone={provider.has_api_key ? 'safe' : 'neutral'}>
          {provider.has_api_key ? 'Clave configurada' : 'Sin clave'}
        </Badge>
        {provider.is_default && <Badge tone="blue">Predeterminado</Badge>}
        <Badge tone={provider.capabilities.local ? 'safe' : 'warning'}>
          {provider.capabilities.local ? 'Local' : 'Externo'}
        </Badge>
      </div>
      <p className="text-xs text-muted">
        Modelo: {provider.model} · Endpoint: {provider.base_url}
      </p>
      <div className="flex flex-wrap gap-2 text-xs text-muted">
        <span>Streaming: {provider.capabilities.streaming ? 'sí' : 'no'}</span>
        <span>· Herramientas: {provider.capabilities.tool_calling ? 'sí' : 'no'}</span>
        <span>
          · Herramientas en streaming:{' '}
          {provider.capabilities.tool_calling_while_streaming ? 'sí' : 'no'}
        </span>
        <span>· Salida JSON: {provider.capabilities.json_output ? 'sí' : 'no'}</span>
        <span>· Límites de uso: no disponibles vía API</span>
      </div>
      {!provider.capabilities.local && (
        <p className="text-xs text-warning">
          Probar la conexión envía un mensaje de prueba fijo a este proveedor externo. Ningún dato
          tuyo se incluye.
        </p>
      )}
      {status && (
        <p className="text-xs">
          <Badge tone={stateTone(status.state)}>{CONNECTION_LABELS[status.state]}</Badge>{' '}
          <span className="text-ink-soft">
            {status.message}
            {status.latency_ms !== null ? ` · ${status.latency_ms} ms` : ''}
          </span>
        </p>
      )}
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" onClick={() => test.mutate()} disabled={busy}>
          {test.isPending ? 'Probando…' : 'Probar conexión'}
        </Button>
        {provider.is_default ? (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => makeDefault.mutate(null)}
            disabled={busy}
          >
            Quitar predeterminado
          </Button>
        ) : (
          <Button
            size="sm"
            variant="secondary"
            onClick={() => makeDefault.mutate(provider.id)}
            disabled={busy || !provider.enabled}
          >
            Usar como predeterminado
          </Button>
        )}
        {provider.has_api_key && (
          <Button size="sm" variant="ghost" onClick={() => clearKey.mutate()} disabled={busy}>
            Quitar clave
          </Button>
        )}
        <Button size="sm" variant="danger" onClick={() => remove.mutate()} disabled={busy}>
          Eliminar proveedor
        </Button>
      </div>
    </li>
  );
}

function NewProviderForm() {
  const queryClient = useQueryClient();
  const [kind, setKind] = useState<ProviderKind>('ollama');
  const [label, setLabel] = useState('Ollama local');
  const [baseUrl, setBaseUrl] = useState('');
  const [model, setModel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const save = useMutation({
    mutationFn: (input: ProviderInput) => aiApi.saveProvider(input),
    onSuccess: () => {
      setError(null);
      setSaved(true);
      setApiKey('');
      void queryClient.invalidateQueries({ queryKey: KEYS.providers });
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaved(false);
    setError(null);
    if (model.trim() === '') {
      setError('Indica el modelo que quieres usar.');
      return;
    }
    save.mutate({
      id: null,
      kind,
      label: label.trim(),
      base_url: baseUrl.trim() === '' ? null : baseUrl.trim(),
      model: model.trim(),
      enabled,
      api_key: apiKey.trim() === '' ? null : apiKey.trim(),
      clear_api_key: false,
    });
  }

  const keyRequired = kind === 'qwen' || kind === 'openai';

  return (
    <form
      className="flex flex-col gap-4 border-t border-line pt-5"
      onSubmit={submit}
      noValidate
      aria-label="Añadir proveedor de IA"
    >
      <p className="text-sm font-medium text-ink">Añadir proveedor</p>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="ai-provider-kind" className="text-xs font-medium text-ink-soft">
          Tipo de proveedor
        </label>
        <select
          id="ai-provider-kind"
          className={selectClass}
          value={kind}
          onChange={(event) => {
            const next = event.target.value as ProviderKind;
            setKind(next);
            setLabel(
              next === 'ollama' ? 'Ollama local' : PROVIDER_KIND_LABELS[next].split(' (')[0],
            );
          }}
        >
          {(Object.keys(PROVIDER_KIND_LABELS) as ProviderKind[]).map((item) => (
            <option key={item} value={item}>
              {PROVIDER_KIND_LABELS[item]}
            </option>
          ))}
        </select>
        <p className="text-xs text-muted">{PROVIDER_BASE_URL_HINTS[kind]}</p>
      </div>
      <Input
        label="Nombre"
        value={label}
        maxLength={80}
        onChange={(event) => setLabel(event.target.value)}
      />
      <Input
        label="URL base (opcional)"
        value={baseUrl}
        placeholder={
          kind === 'ollama' ? 'http://localhost:11434' : 'Dejar vacío para el valor por defecto'
        }
        onChange={(event) => setBaseUrl(event.target.value)}
      />
      <Input
        label="Modelo"
        value={model}
        maxLength={128}
        placeholder={
          kind === 'ollama'
            ? 'Nombre exacto del modelo instalado en Ollama'
            : 'Identificador exacto del modelo'
        }
        onChange={(event) => setModel(event.target.value)}
        hint="Debe existir en el proveedor. KATIA no lo valida hasta que pruebes la conexión."
      />
      {kind !== 'ollama' && (
        <Input
          label={keyRequired ? 'Clave de API' : 'Clave de API (opcional)'}
          type="password"
          autoComplete="off"
          value={apiKey}
          onChange={(event) => setApiKey(event.target.value)}
          hint="Se guarda en el almacén del sistema. No se vuelve a mostrar."
        />
      )}
      <label className="flex items-center gap-3 text-xs text-ink">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(event) => setEnabled(event.target.checked)}
        />
        Habilitar este proveedor
      </label>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" disabled={save.isPending}>
          {save.isPending ? 'Guardando…' : 'Guardar proveedor'}
        </Button>
        {saved && !error && (
          <p className="text-sm text-safe">
            Proveedor guardado. Prueba la conexión antes de usarlo.
          </p>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
      </div>
    </form>
  );
}

function PolicyForm({
  policy,
  loading,
  error,
}: {
  policy: AiPolicy | undefined;
  loading: boolean;
  error: unknown;
}) {
  if (loading) return <p className="text-sm text-muted">Cargando política de IA…</p>;
  if (error) return <p className="text-sm text-danger">{messageOf(error)}</p>;
  if (!policy) return null;
  return <PolicyEditor key={JSON.stringify(policy)} initial={policy} />;
}

function PolicyEditor({ initial }: { initial: AiPolicy }) {
  const queryClient = useQueryClient();
  const [redaction, setRedaction] = useState<RedactionOptions>(initial.redaction);
  const [budget, setBudget] = useState(String(initial.session_token_budget));
  const [timeoutDraft, setTimeoutDraft] = useState(String(initial.timeout_secs));
  const [error, setError] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (next: AiPolicy) => aiApi.savePolicy(next),
    onSuccess: (saved) => {
      setError(null);
      queryClient.setQueryData(KEYS.policy, saved);
    },
    onError: (err) => setError(messageOf(err)),
  });
  const settings = useAppSettings();

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const tokens = Number(budget);
    const seconds = Number(timeoutDraft);
    if (!Number.isInteger(tokens) || tokens < 1 || tokens > MAX_BUDGET) {
      setError(`El presupuesto de tokens debe ser un entero entre 1 y ${MAX_BUDGET}.`);
      return;
    }
    if (!Number.isInteger(seconds) || seconds < MIN_TIMEOUT || seconds > MAX_TIMEOUT) {
      setError(`El tiempo de espera debe estar entre ${MIN_TIMEOUT} y ${MAX_TIMEOUT} segundos.`);
      return;
    }
    setError(null);
    save.mutate({ redaction, session_token_budget: tokens, timeout_secs: seconds });
  }

  const toggle = (key: keyof RedactionOptions, label: string) => (
    <label key={key} className="flex items-center gap-3 text-xs text-ink">
      <input
        type="checkbox"
        checked={redaction[key]}
        onChange={(event) => setRedaction({ ...redaction, [key]: event.target.checked })}
      />
      {label}
    </label>
  );

  return (
    <form
      onSubmit={submit}
      noValidate
      className="flex flex-col gap-4 border-t border-line pt-5"
      aria-label="Política de IA"
    >
      <p className="text-sm font-medium text-ink">Privacidad, presupuesto y tiempos</p>
      <div className="flex flex-col gap-2">
        <p className="text-xs text-muted">
          Redacción antes de enviar a un proveedor externo (la vista previa muestra el resultado):
        </p>
        {toggle('emails', 'Correos electrónicos')}
        {toggle('ip_addresses', 'Direcciones IP')}
        {toggle('file_paths', 'Rutas de archivos')}
        {toggle('hashes', 'Hashes (MD5, SHA-1, SHA-256)')}
        <p className="text-xs text-muted">
          Las claves con formato sk-… se redactan siempre que la redacción general esté activa.
        </p>
        {settings.data && !settings.data.redaction_enabled && (
          <p className="text-xs text-warning">
            La redacción general está desactivada en Ajustes generales; estas opciones no se
            aplican.
          </p>
        )}
      </div>
      <div className="grid gap-5 md:grid-cols-2">
        <Input
          label="Presupuesto de tokens por sesión"
          type="number"
          min={1}
          max={MAX_BUDGET}
          value={budget}
          onChange={(event) => setBudget(event.target.value)}
        />
        <Input
          label="Tiempo de espera por petición (s)"
          type="number"
          min={MIN_TIMEOUT}
          max={MAX_TIMEOUT}
          value={timeoutDraft}
          onChange={(event) => setTimeoutDraft(event.target.value)}
        />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" disabled={save.isPending}>
          {save.isPending ? 'Guardando…' : 'Guardar política'}
        </Button>
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}
      </div>
    </form>
  );
}

function messageOf(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'Error inesperado del módulo de IA.';
}
