import { useMutation } from '@tanstack/react-query';
import { FilePlus2, FileSearch, Fingerprint } from 'lucide-react';
import { useState, type FormEvent, type ReactNode } from 'react';

import { VerdictBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Section } from '../../components/ui/Section';
import { EmptyState } from '../../components/ui/EmptyState';
import { Input } from '../../components/ui/Input';
import { incidentsApi } from '../../services/incidents';
import { command } from '../../services/tauri';
import type { GrantedFile } from '../../types/app';
import type {
  EvidenceItem,
  ImportEvidenceKind,
  ManualEvidenceKind,
  NewEvidence,
} from '../../types/incidents';
import { EVIDENCE_KIND_LABELS, MANUAL_KIND_OPTIONS } from './labels';
import {
  FormError,
  RemoveControl,
  SelectField,
  TextAreaField,
  messageOf,
  useRefresh,
} from './shared';
import { formatDateTime } from '../../utils/format';

const IMPORT_KIND_OPTIONS: { value: ImportEvidenceKind; label: string }[] = [
  { value: 'file', label: 'Archivo' },
  { value: 'screenshot', label: 'Captura (PNG, JPEG, GIF o WEBP)' },
];

export function EvidenceTab({ caseId, evidence }: { caseId: string; evidence: EvidenceItem[] }) {
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <p className="text-xs text-muted">Las evidencias se retiran con motivo; nunca se borran.</p>
      {evidence.length === 0 ? (
        <EmptyState
          icon={Fingerprint}
          title="Sin evidencias"
          description="Importa un archivo o añade un indicador para empezar."
        />
      ) : (
        <ul className="flex flex-col gap-3">
          {evidence.map((item) => (
            <EvidenceRow key={item.id} caseId={caseId} item={item} />
          ))}
        </ul>
      )}
      <Section
        title="Añadir evidencia"
        description="Importa un archivo o captura, o añade un indicador o una nota."
        defaultOpen={false}
      >
        <div className="grid gap-5 xl:grid-cols-2">
          <ImportPanel caseId={caseId} />
          <ManualEvidencePanel caseId={caseId} />
        </div>
      </Section>
    </div>
  );
}

/** Imports a file the user picks in the native dialog. The frontend only ever sees the token. */
function ImportPanel({ caseId }: { caseId: string }) {
  const [grant, setGrant] = useState<GrantedFile | null>(null);
  const [kind, setKind] = useState<ImportEvidenceKind>('file');
  const [origin, setOrigin] = useState('');
  const [label, setLabel] = useState('');
  const [storeCopy, setStoreCopy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const refresh = useRefresh();

  const pick = useMutation({
    mutationFn: () => command('pick_file'),
    onSuccess: (file) => {
      setGrant(file);
      setError(null);
      setMessage(null);
    },
    onError: (err) => setError(messageOf(err)),
  });

  const importEvidence = useMutation({
    mutationFn: (file: GrantedFile) =>
      incidentsApi.importEvidence(caseId, file.token, {
        kind,
        label: label.trim() || null,
        origin: origin.trim(),
        store_copy: storeCopy,
      }),
    onSuccess: async (item) => {
      setGrant(null);
      setLabel('');
      setMessage(`Registrada ${item.reference}. SHA-256: ${item.sha256 ?? '—'}`);
      await refresh();
    },
    onError: (err) => {
      // The grant is single-use: the backend revokes it even when the import fails.
      setGrant(null);
      setError(messageOf(err));
    },
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!grant) {
      setError('Primero elige un archivo.');
      return;
    }
    if (!origin.trim()) {
      setError(
        'Indica el origen de la evidencia (por ejemplo, correo reenviado o equipo afectado).',
      );
      return;
    }
    setError(null);
    importEvidence.mutate(grant);
  }

  return (
    <Section
      collapsible={false}
      title="Importar archivo o captura"
      headingId="import-evidence"
      description="El original se lee en solo lectura. La copia en bóveda se verifica por hash tras escribirse."
    >
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        <div className="flex flex-wrap items-center gap-3">
          <Button
            variant="secondary"
            onClick={() => pick.mutate()}
            disabled={pick.isPending || importEvidence.isPending}
          >
            <FileSearch size={16} aria-hidden="true" />
            Elegir archivo
          </Button>
          {grant ? (
            <span className="text-sm text-ink-soft">
              {grant.file_name} <span className="text-muted">({grant.size_bytes} bytes)</span>
            </span>
          ) : (
            <span className="text-sm text-muted">Ningún archivo elegido</span>
          )}
        </div>
        <SelectField label="Tipo" value={kind} onChange={setKind} options={IMPORT_KIND_OPTIONS} />
        <Input
          label="Origen"
          value={origin}
          maxLength={300}
          onChange={(e) => setOrigin(e.target.value)}
          required
        />
        <Input
          label="Etiqueta (opcional)"
          hint="Si se deja vacía se usa el nombre del archivo."
          value={label}
          maxLength={200}
          onChange={(e) => setLabel(e.target.value)}
        />
        <label className="flex items-start gap-2 text-sm text-ink-soft">
          <input
            type="checkbox"
            className="mt-1"
            checked={storeCopy}
            onChange={(e) => setStoreCopy(e.target.checked)}
          />
          <span>
            Guardar una copia verificada en la bóveda del caso (el original no se modifica).
          </span>
        </label>
        <FormError message={error} />
        {message && <p className="text-sm text-safe">{message}</p>}
        <div>
          <Button type="submit" variant="primary" disabled={!grant || importEvidence.isPending}>
            <FilePlus2 size={16} aria-hidden="true" />
            Importar
          </Button>
        </div>
      </form>
    </Section>
  );
}

function ManualEvidencePanel({ caseId }: { caseId: string }) {
  const [kind, setKind] = useState<ManualEvidenceKind>('domain');
  const [label, setLabel] = useState('');
  const [value, setValue] = useState('');
  const [origin, setOrigin] = useState('');
  const [notes, setNotes] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const refresh = useRefresh();
  const needsValue = kind !== 'note';

  const add = useMutation({
    mutationFn: (input: NewEvidence) => incidentsApi.addManualEvidence(caseId, input),
    onSuccess: async (item) => {
      setLabel('');
      setValue('');
      setNotes('');
      setMessage(`Añadida ${item.reference}.`);
      await refresh();
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!label.trim()) {
      setError('La etiqueta es obligatoria.');
      return;
    }
    if (needsValue && !value.trim()) {
      setError('Introduce el valor del indicador.');
      return;
    }
    setError(null);
    setMessage(null);
    add.mutate({
      kind,
      label: label.trim(),
      value: needsValue ? value.trim() : null,
      origin: origin.trim() || null,
      notes: notes.trim() || null,
    });
  }

  return (
    <Section
      collapsible={false}
      title="Añadir indicador o nota"
      headingId="manual-evidence"
      description="Los valores se validan y normalizan (dominios en minúsculas, URLs sin credenciales, hashes en hexadecimal)."
    >
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        <SelectField label="Tipo" value={kind} onChange={setKind} options={MANUAL_KIND_OPTIONS} />
        <Input
          label="Etiqueta"
          value={label}
          maxLength={200}
          onChange={(e) => setLabel(e.target.value)}
          required
        />
        {needsValue && (
          <Input
            label="Valor"
            value={value}
            maxLength={2048}
            onChange={(e) => setValue(e.target.value)}
            className="font-mono"
          />
        )}
        <Input
          label="Origen (opcional)"
          value={origin}
          maxLength={300}
          onChange={(e) => setOrigin(e.target.value)}
        />
        <TextAreaField
          label={kind === 'note' ? 'Contenido de la nota' : 'Notas (opcional)'}
          value={notes}
          onChange={setNotes}
          maxLength={20000}
        />
        <FormError message={error} />
        {message && <p className="text-sm text-safe">{message}</p>}
        <div>
          <Button type="submit" variant="secondary" disabled={add.isPending}>
            Añadir a la evidencia
          </Button>
        </div>
      </form>
    </Section>
  );
}

function EvidenceRow({ caseId, item }: { caseId: string; item: EvidenceItem }) {
  const [editing, setEditing] = useState(false);
  const [label, setLabel] = useState(item.label);
  const [origin, setOrigin] = useState(item.origin);
  const [notes, setNotes] = useState(item.notes);
  const [error, setError] = useState<string | null>(null);
  const refresh = useRefresh();
  const retired = item.removed !== null;

  const save = useMutation({
    mutationFn: () =>
      incidentsApi.updateEvidence(caseId, item.id, {
        label: label.trim(),
        origin: origin.trim(),
        notes,
      }),
    onSuccess: async () => {
      setEditing(false);
      setError(null);
      await refresh();
    },
    onError: (err) => setError(messageOf(err)),
  });

  const remove = useMutation({
    mutationFn: (reason: string) => incidentsApi.removeEvidence(caseId, item.id, reason),
    onSuccess: refresh,
    onError: (err) => setError(messageOf(err)),
  });

  return (
    <li
      className={`flex flex-col gap-3 rounded-lg border border-line p-4 ${retired ? 'opacity-60' : ''}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs text-muted">{item.reference}</span>
        <Badge tone="blue">{EVIDENCE_KIND_LABELS[item.kind]}</Badge>
        {item.verdict && <VerdictBadge verdict={item.verdict} />}
        {retired && <Badge tone="danger">Retirada</Badge>}
        <span className="text-sm font-medium text-ink">{item.label}</span>
      </div>

      <div className="flex flex-col gap-1 text-sm text-ink-soft">
        {item.value && (
          <p className="min-w-0">
            <span className="text-muted">
              {item.kind === 'file' || item.kind === 'screenshot' ? 'Nombre original: ' : 'Valor: '}
            </span>
            <span className="font-mono break-all">{item.value}</span>
          </p>
        )}
        <p className="text-xs text-muted">
          Origen: {item.origin || '—'} · Importada (local): {formatDateTime(item.imported_at)}
        </p>
      </div>

      <DetailsDisclosure>
        <dl className="grid gap-x-6 gap-y-2 md:grid-cols-2">
          {item.sha256 && (
            <Field label="SHA-256">
              <span className="font-mono break-all">{item.sha256}</span>
            </Field>
          )}
          {item.file_size !== null && <Field label="Tamaño">{item.file_size} bytes</Field>}
          {item.media_type && <Field label="Tipo de imagen">{item.media_type}</Field>}
          {(item.kind === 'file' || item.kind === 'screenshot') && (
            <Field label="Copia en bóveda">
              {item.stored_copy ? 'Sí, verificada por hash' : 'No'}
            </Field>
          )}
          {item.source_module && <Field label="Módulo">{item.source_module}</Field>}
        </dl>
      </DetailsDisclosure>

      {item.result && (
        <p className="rounded-md bg-panel-raised p-3 text-sm text-ink-soft">
          {item.result.summary}{' '}
          <span className="text-muted">
            (resultado del módulo; las heurísticas no son confirmaciones y la ausencia de
            detecciones no implica seguridad)
          </span>
        </p>
      )}
      {item.notes && !editing && (
        <p className="whitespace-pre-wrap text-sm text-ink-soft">{item.notes}</p>
      )}
      {retired && item.removed && (
        <p className="text-sm text-danger">
          Retirada el {formatDateTime(item.removed.at)}. Motivo: {item.removed.reason}
        </p>
      )}

      {!retired && editing && (
        <div className="flex flex-col gap-3 rounded-lg border border-line-strong p-3">
          <Input
            label="Etiqueta"
            value={label}
            maxLength={200}
            onChange={(e) => setLabel(e.target.value)}
          />
          <Input
            label="Origen"
            value={origin}
            maxLength={300}
            onChange={(e) => setOrigin(e.target.value)}
          />
          <TextAreaField label="Notas" value={notes} onChange={setNotes} maxLength={20000} />
          <FormError message={error} />
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="primary"
              disabled={save.isPending || !label.trim()}
              onClick={() => save.mutate()}
            >
              Guardar
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
              Cancelar
            </Button>
          </div>
        </div>
      )}

      {!retired && !editing && (
        <div className="flex flex-wrap items-start gap-2">
          <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>
            Editar
          </Button>
          <RemoveControl
            label="Retirar"
            busy={remove.isPending}
            onRemove={(reason) => remove.mutate(reason)}
          />
        </div>
      )}
      {!editing && <FormError message={error} />}
    </li>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="text-ink-soft">{children}</dd>
    </div>
  );
}
