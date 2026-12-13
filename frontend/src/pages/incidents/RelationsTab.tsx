import { useMutation } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Section } from '../../components/ui/Section';
import { EmptyState } from '../../components/ui/EmptyState';
import { Input } from '../../components/ui/Input';
import { incidentsApi } from '../../services/incidents';
import type {
  EntityKind,
  EntityRef,
  EvidenceItem,
  Relation,
  RelationKind,
  TimelineEntry,
} from '../../types/incidents';
import { ENTITY_KIND_LABELS, ENTITY_KIND_OPTIONS, RELATION_LABELS } from './labels';
import { RelationGraph } from './RelationGraph';
import { FormError, RemoveControl, SelectField, messageOf, useRefresh } from './shared';
import { Network } from 'lucide-react';

const RELATION_OPTIONS = (Object.keys(RELATION_LABELS) as RelationKind[]).map((value) => ({
  value,
  label: RELATION_LABELS[value],
}));

const KIND_OPTIONS = ENTITY_KIND_OPTIONS.map((value) => ({
  value,
  label: ENTITY_KIND_LABELS[value],
}));

export function RelationsTab({
  caseId,
  relations,
  evidence,
  entries,
}: {
  caseId: string;
  relations: Relation[];
  evidence: EvidenceItem[];
  entries: TimelineEntry[];
}) {
  const active = relations.filter((relation) => relation.removed === null);
  return (
    <div className="flex min-w-0 flex-col gap-4">
      {relations.length === 0 ? (
        <p className="text-sm text-muted">Todavía no hay relaciones.</p>
      ) : (
        <ul className="flex flex-col gap-3" aria-label="Relaciones registradas">
          {relations.map((relation) => (
            <RelationRow key={relation.id} caseId={caseId} relation={relation} />
          ))}
        </ul>
      )}
      <Section
        title="Añadir relación"
        description="El backend valida cada extremo y comprueba que existe en el caso."
        defaultOpen={false}
      >
        <NewRelationForm caseId={caseId} evidence={evidence} entries={entries} />
      </Section>
      <Section
        title="Gráfico de relaciones"
        description="Cada nodo es una entidad del caso. Las relaciones retiradas no se dibujan."
        defaultOpen={false}
      >
        {active.length === 0 ? (
          <EmptyState
            icon={Network}
            title="Sin relaciones"
            description="Relaciona dominios, IPs, archivos, hashes, URLs, eventos u otros casos."
          />
        ) : (
          <RelationGraph relations={relations} />
        )}
      </Section>
    </div>
  );
}

/** Value input adapted to the entity kind: file and event take a choice from the case. */
function EntityValueField({
  kind,
  value,
  onChange,
  evidence,
  entries,
}: {
  kind: EntityKind;
  value: string;
  onChange: (value: string) => void;
  evidence: EvidenceItem[];
  entries: TimelineEntry[];
}) {
  if (kind === 'file') {
    const files = evidence.filter((item) => item.kind === 'file' || item.kind === 'screenshot');
    return (
      <SelectField
        label="Archivo"
        value={value}
        onChange={onChange}
        options={[
          { value: '', label: 'Elige un archivo del caso' },
          ...files.map((item) => ({
            value: item.reference,
            label: `${item.reference} · ${item.label}`,
          })),
        ]}
      />
    );
  }
  if (kind === 'event') {
    return (
      <SelectField
        label="Evento"
        value={value}
        onChange={onChange}
        options={[
          { value: '', label: 'Elige un evento del caso' },
          ...entries.map((entry) => ({ value: entry.id, label: entry.event })),
        ]}
      />
    );
  }
  return (
    <Input
      label="Valor"
      hint={
        kind === 'case' ? 'Identificador de otro caso, por ejemplo INC-20261201-A1B2C3.' : undefined
      }
      value={value}
      maxLength={2048}
      onChange={(event) => onChange(event.target.value)}
      className="font-mono"
    />
  );
}

function NewRelationForm({
  caseId,
  evidence,
  entries,
}: {
  caseId: string;
  evidence: EvidenceItem[];
  entries: TimelineEntry[];
}) {
  const [fromKind, setFromKind] = useState<EntityKind>('domain');
  const [fromValue, setFromValue] = useState('');
  const [relation, setRelation] = useState<RelationKind>('related_to');
  const [toKind, setToKind] = useState<EntityKind>('ip');
  const [toValue, setToValue] = useState('');
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const refresh = useRefresh();

  const add = useMutation({
    mutationFn: (input: { from: EntityRef; to: EntityRef }) =>
      incidentsApi.addRelation(caseId, {
        from: input.from,
        to: input.to,
        relation,
        note: note.trim() || null,
      }),
    onSuccess: async () => {
      setFromValue('');
      setToValue('');
      setNote('');
      setError(null);
      await refresh();
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!fromValue.trim() || !toValue.trim()) {
      setError('Indica los dos extremos de la relación.');
      return;
    }
    setError(null);
    add.mutate({
      from: { kind: fromKind, value: fromValue.trim() },
      to: { kind: toKind, value: toValue.trim() },
    });
  }

  return (
    <div>
      <form className="grid gap-4 md:grid-cols-2" onSubmit={submit} noValidate>
        <SelectField
          label="Origen: tipo"
          value={fromKind}
          onChange={(next) => {
            setFromKind(next);
            setFromValue('');
          }}
          options={KIND_OPTIONS}
        />
        <EntityValueField
          kind={fromKind}
          value={fromValue}
          onChange={setFromValue}
          evidence={evidence}
          entries={entries}
        />
        <SelectField
          label="Relación"
          value={relation}
          onChange={setRelation}
          options={RELATION_OPTIONS}
        />
        <Input
          label="Nota (opcional)"
          value={note}
          maxLength={20000}
          onChange={(event) => setNote(event.target.value)}
        />
        <SelectField
          label="Destino: tipo"
          value={toKind}
          onChange={(next) => {
            setToKind(next);
            setToValue('');
          }}
          options={KIND_OPTIONS}
        />
        <EntityValueField
          kind={toKind}
          value={toValue}
          onChange={setToValue}
          evidence={evidence}
          entries={entries}
        />
        <div className="md:col-span-2">
          <FormError message={error} />
        </div>
        <div className="md:col-span-2">
          <Button type="submit" variant="secondary" disabled={add.isPending}>
            Añadir relación
          </Button>
        </div>
      </form>
    </div>
  );
}

function RelationRow({ caseId, relation }: { caseId: string; relation: Relation }) {
  const [error, setError] = useState<string | null>(null);
  const refresh = useRefresh();
  const retired = relation.removed !== null;
  const remove = useMutation({
    mutationFn: (reason: string) => incidentsApi.removeRelation(caseId, relation.id, reason),
    onSuccess: refresh,
    onError: (err) => setError(messageOf(err)),
  });
  return (
    <li
      className={`flex flex-col gap-2 rounded-lg border border-line p-3 ${retired ? 'opacity-60' : ''}`}
    >
      <div className="flex flex-wrap items-center gap-2 text-sm text-ink">
        <Badge tone="neutral">{ENTITY_KIND_LABELS[relation.from.kind]}</Badge>
        <span className="font-mono text-xs break-all">{relation.from.value}</span>
        <span className="text-muted">{RELATION_LABELS[relation.relation]}</span>
        <Badge tone="neutral">{ENTITY_KIND_LABELS[relation.to.kind]}</Badge>
        <span className="font-mono text-xs break-all">{relation.to.value}</span>
        {retired && <Badge tone="danger">Retirada</Badge>}
      </div>
      {relation.note && <p className="text-sm text-ink-soft">{relation.note}</p>}
      {retired && relation.removed && (
        <p className="text-sm text-danger">Motivo de la retirada: {relation.removed.reason}</p>
      )}
      {!retired && (
        <RemoveControl
          label="Retirar relación"
          busy={remove.isPending}
          onRemove={(reason) => remove.mutate(reason)}
        />
      )}
      <FormError message={error} />
    </li>
  );
}
