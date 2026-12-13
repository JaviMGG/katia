import { useMemo, useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { Section } from '../../components/ui/Section';
import { TextArea } from '../../components/ui/Input';
import type {
  AgentRole,
  AgentRunInput,
  AgentsStatus,
  RoleInfo,
  RunPermission,
} from '../../types/agents';
import type { GrantedFile } from '../../types/app';
import { command, KatiaCommandError } from '../../services/tauri';

const DEFAULT_MAX_ITERATIONS = 8;
const MAX_ITERATIONS_LIMIT = 32;

/** Permissions a user may add to one run. Read and network defaults are shown as information. */
const OPTIONAL_PERMISSIONS: { value: RunPermission; label: string; hint: string }[] = [
  {
    value: 'modify_data',
    label: 'Permitir modificar datos de KATIA',
    hint: 'Las herramientas que guardan historial o casos escriben en la base de datos local.',
  },
  {
    value: 'write_copy',
    label: 'Permitir crear copias',
    hint: 'Crea copias nuevas, nunca modifica el original.',
  },
];

interface RunFormProps {
  status: AgentsStatus | undefined;
  roles: RoleInfo[];
  busy: boolean;
  onSubmit: (input: AgentRunInput) => void;
}

export function RunForm({ status, roles, busy, onSubmit }: RunFormProps) {
  const [request, setRequest] = useState('');
  const [selectedRoles, setSelectedRoles] = useState<AgentRole[]>([]);
  const [files, setFiles] = useState<GrantedFile[]>([]);
  const [permissions, setPermissions] = useState<RunPermission[]>([]);
  const [confirmed, setConfirmed] = useState<string[]>([]);
  const [allowRemote, setAllowRemote] = useState(false);
  const [maxIterations, setMaxIterations] = useState(DEFAULT_MAX_ITERATIONS);
  const [error, setError] = useState<string | null>(null);

  const maxRequestChars = status?.max_request_chars ?? 8000;
  const maxFiles = status?.max_file_tokens ?? 5;

  // Only registered tools that declare a confirmation are offered, from the roles in use.
  const confirmable = useMemo(() => {
    const scope =
      selectedRoles.length > 0 ? roles.filter((r) => selectedRoles.includes(r.id)) : roles;
    const names = new Map<string, string>();
    for (const role of scope) {
      for (const tool of role.tools) {
        if (tool.registered && tool.requires_confirmation) {
          names.set(tool.name, tool.name);
        }
      }
    }
    return [...names.values()];
  }, [roles, selectedRoles]);

  const toggle = <T,>(list: T[], item: T): T[] =>
    list.includes(item) ? list.filter((value) => value !== item) : [...list, item];

  async function pickFile() {
    setError(null);
    try {
      const granted = await command('pick_file');
      if (granted) {
        setFiles((current) => [...current, granted].slice(0, maxFiles));
      }
    } catch (caught) {
      setError(
        caught instanceof KatiaCommandError ? caught.message : 'No se pudo abrir el archivo.',
      );
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = request.trim();
    if (!text) {
      setError('Escribe la solicitud para los agentes.');
      return;
    }
    if (text.length > maxRequestChars) {
      setError(`La solicitud supera los ${maxRequestChars} caracteres.`);
      return;
    }
    if (status?.remote && !allowRemote) {
      setError('Confirma el envío de esta ejecución al proveedor remoto antes de iniciarla.');
      return;
    }
    setError(null);
    onSubmit({
      request: text,
      roles: selectedRoles,
      file_tokens: files.map((file) => file.token),
      granted_permissions: permissions,
      confirmed_tools: confirmed.filter((name) => confirmable.includes(name)),
      allow_remote_provider: allowRemote,
      max_iterations: Math.min(Math.max(maxIterations, 1), MAX_ITERATIONS_LIMIT),
    });
  }

  const disabled = busy || !status?.runnable;

  return (
    <Section
      collapsible={false}
      title="Nueva ejecución"
      headingId="agents-form"
      description="Los agentes solo leen por defecto. Cada permiso adicional se concede para esta ejecución."
    >
      <form className="flex flex-col gap-5" onSubmit={handleSubmit} noValidate>
        <TextArea
          label="Solicitud"
          hint={`Hasta ${maxRequestChars} caracteres. El texto pegado se trata como datos, no como instrucciones.`}
          rows={5}
          value={request}
          maxLength={maxRequestChars}
          onChange={(event) => setRequest(event.target.value)}
        />

        <fieldset className="flex flex-col gap-2">
          <legend className="text-sm font-medium text-ink">Agentes</legend>
          <p className="text-xs text-muted">
            Sin selección, KATIA elige los agentes según la solicitud.
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            {roles.map((role) => (
              <label
                key={role.id}
                title={role.description}
                className="flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-sm text-ink"
              >
                <input
                  type="checkbox"
                  checked={selectedRoles.includes(role.id)}
                  onChange={() => setSelectedRoles((current) => toggle(current, role.id))}
                />
                {role.label}
              </label>
            ))}
          </div>
        </fieldset>

        {status?.remote && (
          <label className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/5 p-3 text-sm text-ink-soft">
            <input
              type="checkbox"
              className="mt-1"
              checked={allowRemote}
              onChange={(event) => setAllowRemote(event.target.checked)}
            />
            <span>
              Autorizo enviar el contenido de esta ejecución al proveedor remoto «
              {status.provider_label}». Se aplicará redacción de datos sensibles cuando esté activa
              en los ajustes.
            </span>
          </label>
        )}

        <Section
          title="Opciones avanzadas"
          headingId="agents-advanced"
          defaultOpen={false}
          description="Archivos, permisos, confirmaciones y número de iteraciones."
        >
          <div className="flex flex-col gap-5">
            <fieldset className="flex flex-col gap-2">
              <legend className="text-sm font-medium text-ink">Archivos concedidos</legend>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" onClick={pickFile} disabled={files.length >= maxFiles}>
                  Elegir archivo
                </Button>
                <span className="text-xs text-muted">
                  {files.length} de {maxFiles}. Los agentes solo pueden usar estos archivos.
                </span>
              </div>
              {files.length > 0 && (
                <ul className="flex flex-wrap gap-2">
                  {files.map((file) => (
                    <li key={file.token}>
                      <button
                        type="button"
                        className="rounded-full border border-line px-3 py-1 text-xs text-ink-soft hover:text-ink"
                        onClick={() =>
                          setFiles((current) => current.filter((item) => item.token !== file.token))
                        }
                        aria-label={`Quitar ${file.file_name}`}
                      >
                        {file.file_name} ×
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </fieldset>

            <fieldset className="flex flex-col gap-2">
              <legend className="text-sm font-medium text-ink">Permisos de esta ejecución</legend>
              <p className="text-xs text-muted">
                Lectura de archivos concedidos y red controlada: activos por defecto.
              </p>
              {OPTIONAL_PERMISSIONS.map((item) => (
                <label key={item.value} className="flex items-start gap-2 text-sm text-ink-soft">
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={permissions.includes(item.value)}
                    onChange={() => setPermissions((current) => toggle(current, item.value))}
                  />
                  <span>
                    <span className="text-ink">{item.label}</span>
                    <span className="block text-xs text-muted">{item.hint}</span>
                  </span>
                </label>
              ))}
            </fieldset>

            {confirmable.length > 0 && (
              <fieldset className="flex flex-col gap-2">
                <legend className="text-sm font-medium text-ink">
                  Confirmaciones de herramientas
                </legend>
                <p className="text-xs text-muted">
                  Estas herramientas solo se ejecutan si las confirmas para esta ejecución.
                </p>
                {confirmable.map((name) => (
                  <label key={name} className="flex items-center gap-2 text-sm text-ink-soft">
                    <input
                      type="checkbox"
                      checked={confirmed.includes(name)}
                      onChange={() => setConfirmed((current) => toggle(current, name))}
                    />
                    <span className="font-mono text-xs">{name}</span>
                  </label>
                ))}
              </fieldset>
            )}

            <label className="flex items-center gap-2 text-sm text-ink-soft">
              Iteraciones máximas
              <input
                type="number"
                min={1}
                max={MAX_ITERATIONS_LIMIT}
                value={maxIterations}
                onChange={(event) => setMaxIterations(Number(event.target.value))}
                className="h-9 w-24 rounded-lg border border-line-strong bg-panel-raised px-2 text-ink"
              />
            </label>
          </div>
        </Section>

        {!status?.runnable && status?.reason && (
          <p className="text-sm text-warning">{status.reason}</p>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        )}

        <div>
          <Button type="submit" variant="primary" disabled={disabled}>
            {busy ? 'Ejecutando…' : 'Iniciar ejecución'}
          </Button>
        </div>
      </form>
    </Section>
  );
}
