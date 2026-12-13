import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';

import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import { command } from '../../services/tauri';
import type { SourceInfo } from '../../types/integrations';
import { errorMessage } from '../threat-intel/format';

/**
 * Configuration of a remote source. The generic HTTP shell needs a URL template with `{value}`,
 * an optional header name for its key, and the JSON pointer of the listed flag. Keys are not edited here.
 */
export function SourceConfigForm({
  info,
  onSaved,
  onError,
}: {
  info: SourceInfo;
  onSaved: () => void;
  onError: (error: unknown) => void;
}) {
  const isGeneric = info.id === 'generic_http';
  const [enabled, setEnabled] = useState(info.enabled);
  const [baseUrl, setBaseUrl] = useState(info.base_url ?? '');
  const [authHeader, setAuthHeader] = useState(info.auth_header ?? '');
  const [pointer, setPointer] = useState(info.listed_pointer ?? '');
  const [validation, setValidation] = useState<string | null>(null);

  const save = useMutation({
    mutationFn: () =>
      command('integrations_configure_source', {
        id: info.id,
        config: {
          enabled,
          base_url: isGeneric ? baseUrl.trim() || null : null,
          auth_header: isGeneric ? authHeader.trim() || null : null,
          listed_pointer: isGeneric ? pointer.trim() || null : null,
        },
      }),
    onSuccess: () => {
      setValidation(null);
      onSaved();
    },
    onError: (error) => {
      setValidation(errorMessage(error));
      onError(error);
    },
  });

  return (
    <form
      className="flex flex-col gap-4"
      aria-label={`Configuración de ${info.label}`}
      onSubmit={(event) => {
        event.preventDefault();
        if (isGeneric && enabled && (!baseUrl.trim() || !pointer.trim())) {
          setValidation('Para activar la fuente HTTP necesita URL y campo de resultado.');
          return;
        }
        save.mutate();
      }}
    >
      <label className="flex items-center gap-2 text-sm text-ink">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(event) => setEnabled(event.target.checked)}
        />
        Activar esta fuente
      </label>

      {isGeneric && (
        <>
          <Input
            label="URL con marcador {value}"
            value={baseUrl}
            onChange={(event) => setBaseUrl(event.target.value)}
            placeholder="https://servicio.ejemplo.com/api/{value}"
            autoComplete="off"
            spellCheck={false}
            hint="Solo HTTPS. Debe contener exactamente un {value}. No incluya claves en la URL."
          />
          <Input
            label="Cabecera de la clave (opcional)"
            value={authHeader}
            onChange={(event) => setAuthHeader(event.target.value)}
            placeholder="X-Api-Key"
            autoComplete="off"
          />
          <Input
            label="Campo de resultado (puntero JSON)"
            value={pointer}
            onChange={(event) => setPointer(event.target.value)}
            placeholder="/listed"
            autoComplete="off"
            hint="Campo booleano: true = listado, false o null = no listado."
          />
        </>
      )}

      {!isGeneric && (
        <p className="text-xs text-muted">
          El endpoint de esta fuente es fijo. Solo puede activarla o desactivarla.
        </p>
      )}

      {validation && (
        <p role="alert" className="text-sm text-danger">
          {validation}
        </p>
      )}
      <div>
        <Button type="submit" variant="primary" size="sm" disabled={save.isPending}>
          {save.isPending ? 'Guardando…' : 'Guardar configuración'}
        </Button>
      </div>
    </form>
  );
}
