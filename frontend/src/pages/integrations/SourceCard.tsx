import { useState, type FormEvent } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';

import { Badge, type BadgeTone } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Input } from '../../components/ui/Input';
import { command } from '../../services/tauri';
import type { SourceInfo } from '../../types/integrations';
import type { SourceState } from '../../types/result';
import { formatDateTime } from '../../utils/format';
import { SOURCE_STATE_LABELS } from '../../utils/labels';
import { errorMessage } from '../threat-intel/format';
import { sourcesQueryKey } from './queryKeys';
import { SourceConfigForm } from './SourceConfigForm';

const STATE_TONE: Record<SourceState, BadgeTone> = {
  connected: 'safe',
  disconnected: 'warning',
  error: 'danger',
  not_configured: 'neutral',
  offline: 'neutral',
};

/**
 * One source: status, one primary action, and limits and terms in a disclosure.
 * The API key is only written in the setup form; the UI shows "Configurada" or "No configurada", never the value.
 */
export function SourceCard({ info, offline }: { info: SourceInfo; offline: boolean }) {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [apiKey, setApiKey] = useState('');
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const isLocal = info.kind === 'local';
  const needsSetup = info.state === 'not_configured';

  const refresh = () => void queryClient.invalidateQueries({ queryKey: sourcesQueryKey });
  const onError = (error: unknown) => setMessage({ tone: 'error', text: errorMessage(error) });

  const saveKey = useMutation({
    mutationFn: (key: string) => command('integrations_set_api_key', { id: info.id, apiKey: key }),
    onSuccess: () => {
      setApiKey('');
      setMessage({ tone: 'ok', text: 'Clave guardada en el almacén del sistema.' });
      refresh();
    },
    onError,
  });

  const removeKey = useMutation({
    mutationFn: () => command('integrations_delete_api_key', { id: info.id }),
    onSuccess: () => {
      setMessage({ tone: 'ok', text: 'Clave eliminada.' });
      refresh();
    },
    onError,
  });

  const test = useMutation({
    mutationFn: () => command('integrations_test_source', { id: info.id }),
    onSuccess: (next) => {
      setMessage(
        next.state === 'connected'
          ? { tone: 'ok', text: 'Conexión correcta.' }
          : { tone: 'error', text: `Estado tras la prueba: ${SOURCE_STATE_LABELS[next.state]}.` },
      );
      refresh();
    },
    onError,
  });

  const submitKey = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (apiKey.trim()) {
      saveKey.mutate(apiKey.trim());
    }
  };

  const busy = saveKey.isPending || removeKey.isPending || test.isPending;

  return (
    <Card
      title={info.label}
      headingId={`source-${info.id}`}
      actions={<Badge tone={STATE_TONE[info.state]}>{SOURCE_STATE_LABELS[info.state]}</Badge>}
    >
      <p className="text-xs text-muted">
        {isLocal ? 'Local, sin red' : 'Remota'} · Última sincronización:{' '}
        {formatDateTime(info.last_sync)}
      </p>

      {info.last_error_code && (
        <p className="mt-2 text-xs text-danger">Último error: código {info.last_error_code}</p>
      )}

      {message && (
        <p
          role={message.tone === 'error' ? 'alert' : 'status'}
          className={`mt-3 text-sm ${message.tone === 'error' ? 'text-danger' : 'text-safe'}`}
        >
          {message.text}
        </p>
      )}

      {!isLocal && (
        <div className="mt-4 flex flex-wrap gap-2">
          {needsSetup ? (
            <Button
              size="sm"
              variant="primary"
              onClick={() => setEditing((value) => !value)}
              aria-expanded={editing}
            >
              {editing ? 'Cerrar configuración' : 'Configurar'}
            </Button>
          ) : (
            <>
              <Button
                size="sm"
                variant="primary"
                onClick={() => test.mutate()}
                disabled={busy || offline}
                title={offline ? 'No disponible en modo sin conexión' : undefined}
              >
                Probar conexión
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setEditing((value) => !value)}
                aria-expanded={editing}
              >
                {editing ? 'Cerrar configuración' : 'Configurar'}
              </Button>
            </>
          )}
        </div>
      )}

      {!isLocal && editing && (
        <div className="mt-4 flex flex-col gap-5 border-t border-line pt-4">
          <SourceConfigForm
            info={info}
            onSaved={() => {
              setEditing(false);
              refresh();
            }}
            onError={onError}
          />

          {info.requires_key && (
            <form
              onSubmit={submitKey}
              className="flex flex-col gap-3"
              aria-label={`Clave de API de ${info.label}`}
            >
              <Input
                label="Clave de API"
                type="password"
                autoComplete="off"
                value={apiKey}
                onChange={(event) => setApiKey(event.target.value)}
                placeholder={
                  info.has_api_key
                    ? 'Configurada. Escriba una nueva para reemplazarla'
                    : 'Pegue la clave'
                }
                hint={`Estado: ${info.has_api_key ? 'Configurada' : 'No configurada'}. Se guarda en el almacén del sistema y no se vuelve a mostrar.`}
              />
              <div className="flex flex-wrap gap-2">
                <Button type="submit" size="sm" variant="primary" disabled={!apiKey.trim() || busy}>
                  Guardar clave
                </Button>
                {info.has_api_key && (
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => removeKey.mutate()}
                    disabled={busy}
                  >
                    Eliminar clave
                  </Button>
                )}
              </div>
            </form>
          )}
        </div>
      )}

      <div className="mt-4 border-t border-line pt-3">
        <DetailsDisclosure label="Ver límites y términos" hideLabel="Ocultar límites y términos">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
            <dt className="text-muted">Límites</dt>
            <dd className="text-ink-soft">{info.limits}</dd>
            <dt className="text-muted">Términos</dt>
            <dd className="text-ink-soft">{info.terms}</dd>
            <dt className="text-muted">Autenticación</dt>
            <dd className="text-ink-soft">{info.auth}</dd>
            <dt className="text-muted">Disponibilidad</dt>
            <dd className="text-ink-soft">{info.availability}</dd>
          </dl>
        </DetailsDisclosure>
      </div>
    </Card>
  );
}
