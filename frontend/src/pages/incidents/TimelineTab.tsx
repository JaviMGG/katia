import { useMutation } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Section } from '../../components/ui/Section';
import { EmptyState } from '../../components/ui/EmptyState';
import { Input } from '../../components/ui/Input';
import { incidentsApi } from '../../services/incidents';
import type { EvidenceItem, TimelineEntry } from '../../types/incidents';
import { formatDateTime } from '../../utils/format';
import { CalendarClock } from 'lucide-react';
import {
  FormError,
  RemoveControl,
  SelectField,
  TextAreaField,
  localInputToIso,
  localInputValue,
  messageOf,
  useRefresh,
} from './shared';

export function TimelineTab({
  caseId,
  entries,
  evidence,
}: {
  caseId: string;
  entries: TimelineEntry[];
  evidence: EvidenceItem[];
}) {
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <p className="text-xs text-muted">
        Ordenada por fecha del evento (UTC). Las entradas retiradas se conservan con su motivo.
      </p>
      {entries.length === 0 ? (
        <EmptyState
          icon={CalendarClock}
          title="Sin eventos"
          description="Registra cuándo ocurrió cada hecho relevante."
        />
      ) : (
        <ol className="flex flex-col gap-3">
          {entries.map((entry) => (
            <TimelineItem key={entry.id} caseId={caseId} entry={entry} evidence={evidence} />
          ))}
        </ol>
      )}
      <Section
        title="Añadir evento"
        description="La fecha se introduce en hora local del equipo y se guarda en UTC."
        defaultOpen={false}
      >
        <NewEntryForm caseId={caseId} evidence={evidence} />
      </Section>
    </div>
  );
}

function NewEntryForm({ caseId, evidence }: { caseId: string; evidence: EvidenceItem[] }) {
  const [when, setWhen] = useState(localInputValue);
  const [event, setEvent] = useState('');
  const [author, setAuthor] = useState('');
  const [source, setSource] = useState('');
  const [description, setDescription] = useState('');
  const [evidenceId, setEvidenceId] = useState('');
  const [error, setError] = useState<string | null>(null);
  const refresh = useRefresh();

  const add = useMutation({
    mutationFn: (occurredAt: string) =>
      incidentsApi.addTimelineEntry(caseId, {
        occurred_at: occurredAt,
        event: event.trim(),
        author: author.trim(),
        source: source.trim(),
        description: description.trim() || null,
        evidence_id: evidenceId || null,
      }),
    onSuccess: async () => {
      setEvent('');
      setDescription('');
      setError(null);
      await refresh();
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(eventForm: FormEvent<HTMLFormElement>) {
    eventForm.preventDefault();
    const iso = localInputToIso(when);
    if (!iso) {
      setError('La fecha y hora del evento no es válida.');
      return;
    }
    if (!event.trim() || !author.trim() || !source.trim()) {
      setError('El evento, el autor y la fuente son obligatorios.');
      return;
    }
    setError(null);
    add.mutate(iso);
  }

  const evidenceOptions = [
    { value: '', label: 'Sin evidencia vinculada' },
    ...evidence.map((item) => ({ value: item.id, label: `${item.reference} · ${item.label}` })),
  ];

  return (
    <div>
      <form className="grid gap-4 md:grid-cols-2" onSubmit={submit} noValidate>
        <Input
          label="Fecha y hora del evento"
          type="datetime-local"
          value={when}
          onChange={(e) => setWhen(e.target.value)}
        />
        <Input
          label="Evento"
          value={event}
          maxLength={200}
          onChange={(e) => setEvent(e.target.value)}
          required
        />
        <Input
          label="Autor de la entrada"
          value={author}
          maxLength={160}
          onChange={(e) => setAuthor(e.target.value)}
          required
        />
        <Input
          label="Fuente"
          hint="Por ejemplo: registro de servidor, correo, testimonio."
          value={source}
          maxLength={200}
          onChange={(e) => setSource(e.target.value)}
          required
        />
        <SelectField
          label="Evidencia vinculada"
          value={evidenceId}
          onChange={setEvidenceId}
          options={evidenceOptions}
        />
        <div className="md:col-span-2">
          <TextAreaField
            label="Descripción"
            value={description}
            onChange={setDescription}
            maxLength={20000}
          />
        </div>
        <div className="md:col-span-2">
          <FormError message={error} />
        </div>
        <div className="md:col-span-2">
          <Button type="submit" variant="secondary" disabled={add.isPending}>
            Añadir a la cronología
          </Button>
        </div>
      </form>
    </div>
  );
}

function TimelineItem({
  caseId,
  entry,
  evidence,
}: {
  caseId: string;
  entry: TimelineEntry;
  evidence: EvidenceItem[];
}) {
  const [editing, setEditing] = useState(false);
  const [event, setEvent] = useState(entry.event);
  const [description, setDescription] = useState(entry.description);
  const [error, setError] = useState<string | null>(null);
  const refresh = useRefresh();
  const retired = entry.removed !== null;
  const linked = entry.evidence_id
    ? evidence.find((item) => item.id === entry.evidence_id)
    : undefined;

  const save = useMutation({
    mutationFn: () =>
      incidentsApi.updateTimelineEntry(caseId, entry.id, {
        event: event.trim(),
        description,
      }),
    onSuccess: async () => {
      setEditing(false);
      setError(null);
      await refresh();
    },
    onError: (err) => setError(messageOf(err)),
  });

  const remove = useMutation({
    mutationFn: (reason: string) => incidentsApi.removeTimelineEntry(caseId, entry.id, reason),
    onSuccess: refresh,
    onError: (err) => setError(messageOf(err)),
  });

  return (
    <li
      className={`flex flex-col gap-2 rounded-lg border border-line p-4 ${retired ? 'opacity-60' : ''}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <time dateTime={entry.occurred_at} className="font-mono text-xs text-muted">
          {formatDateTime(entry.occurred_at)}
        </time>
        <span className="text-sm font-medium text-ink">{entry.event}</span>
        {retired && <Badge tone="danger">Retirada</Badge>}
        {linked && <Badge tone="blue">{linked.reference}</Badge>}
      </div>
      <p className="text-xs text-muted">
        Autor: {entry.author} · Fuente: {entry.source}
      </p>
      {entry.description && !editing && (
        <p className="whitespace-pre-wrap text-sm text-ink-soft">{entry.description}</p>
      )}
      {retired && entry.removed && (
        <p className="text-sm text-danger">
          Retirada el {formatDateTime(entry.removed.at)}. Motivo: {entry.removed.reason}
        </p>
      )}

      {!retired && editing && (
        <div className="flex flex-col gap-3 rounded-lg border border-line-strong p-3">
          <Input
            label="Evento"
            value={event}
            maxLength={200}
            onChange={(e) => setEvent(e.target.value)}
          />
          <TextAreaField
            label="Descripción"
            value={description}
            onChange={setDescription}
            maxLength={20000}
          />
          <FormError message={error} />
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="primary"
              disabled={save.isPending || !event.trim()}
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
        <div className="flex flex-wrap gap-2">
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
