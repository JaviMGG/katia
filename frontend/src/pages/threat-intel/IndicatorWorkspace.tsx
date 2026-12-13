import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Trash2 } from 'lucide-react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { EmptyState } from '../../components/ui/EmptyState';
import { Input, TextArea } from '../../components/ui/Input';
import { Section } from '../../components/ui/Section';
import { command } from '../../services/tauri';
import type {
  Classification,
  ExportFormat,
  IndicatorDetail,
  RelationKind,
} from '../../types/threat';
import {
  CLASSIFICATION_LABELS,
  RELATION_LABELS,
  downloadText,
  errorMessage,
  exportFileName,
  KIND_LABELS,
} from './format';
import { formatDateTime } from '../../utils/format';

const CLASSIFICATIONS: Classification[] = ['unclassified', 'benign', 'suspicious', 'malicious'];
const RELATIONS: RelationKind[] = ['resolves_to', 'contains', 'communicates_with', 'related_to'];

const PREVIEW_COUNT = 5;

const fieldClass =
  'w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none';

/** Manual classification, investigation notes and relations for one indicator. Local only. */
export function IndicatorWorkspace({ value }: { value: string }) {
  const queryClient = useQueryClient();
  const [showAllNotes, setShowAllNotes] = useState(false);
  const [showAllRelations, setShowAllRelations] = useState(false);
  const queryKey = ['threat', 'indicator', value] as const;
  const detail = useQuery({
    queryKey,
    queryFn: () => command('threat_get_indicator', { value }),
  });
  const [noteDraft, setNoteDraft] = useState('');
  const [relationTarget, setRelationTarget] = useState('');
  const [relationKind, setRelationKind] = useState<RelationKind>('related_to');
  const [relationNote, setRelationNote] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const store = (next: IndicatorDetail) => queryClient.setQueryData(queryKey, next);
  const onMutationError = (err: unknown) => setLocalError(errorMessage(err));

  const setClassification = useMutation({
    mutationFn: (classification: Classification) =>
      command('threat_set_classification', { value, classification }),
    onSuccess: (next) => {
      store(next);
      setLocalError(null);
    },
    onError: onMutationError,
  });

  const addNote = useMutation({
    mutationFn: (body: string) => command('threat_add_note', { value, body }),
    onSuccess: (next) => {
      store(next);
      setNoteDraft('');
      setLocalError(null);
    },
    onError: onMutationError,
  });

  const deleteNote = useMutation({
    mutationFn: (noteId: string) => command('threat_delete_note', { noteId }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey });
      setLocalError(null);
    },
    onError: onMutationError,
  });

  const addRelation = useMutation({
    mutationFn: () =>
      command('threat_add_relation', {
        sourceValue: value,
        targetValue: relationTarget.trim(),
        relationKind,
        note: relationNote.trim() || null,
      }),
    onSuccess: (next) => {
      store(next);
      setRelationTarget('');
      setRelationNote('');
      setLocalError(null);
    },
    onError: onMutationError,
  });

  const deleteRelation = useMutation({
    mutationFn: (relationId: string) => command('threat_delete_relation', { relationId }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey });
      setLocalError(null);
    },
    onError: onMutationError,
  });

  const exportIndicator = useMutation({
    mutationFn: async (format: ExportFormat) => ({
      format,
      content: await command('threat_export_indicator', { value, format }),
    }),
    onSuccess: ({ format, content }) => {
      downloadText(exportFileName(`indicador-${value}`, format, new Date()), content, format);
      setLocalError(null);
    },
    onError: onMutationError,
  });

  const submitNote = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (noteDraft.trim()) {
      addNote.mutate(noteDraft);
    }
  };

  const submitRelation = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (relationTarget.trim()) {
      addRelation.mutate();
    }
  };

  const data = detail.data;
  const indicator = data?.indicator ?? null;

  return (
    <Section
      title="Investigación del indicador"
      headingId="ti-workspace"
      defaultOpen={false}
      description="Clasificación manual, notas y relaciones. Son datos suyos, no detecciones."
    >
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <span className="text-xs text-muted">Exportar indicador:</span>
        <Button
          size="sm"
          onClick={() => exportIndicator.mutate('json')}
          disabled={exportIndicator.isPending}
        >
          JSON
        </Button>
        <Button
          size="sm"
          onClick={() => exportIndicator.mutate('csv')}
          disabled={exportIndicator.isPending}
        >
          CSV
        </Button>
      </div>
      {detail.isPending && <p className="text-sm text-muted">Cargando registro…</p>}
      {detail.isError && <p className="text-sm text-danger">{errorMessage(detail.error)}</p>}
      {localError && (
        <p role="alert" className="mb-4 text-sm text-danger">
          {localError}
        </p>
      )}

      {data && (
        <div className="flex flex-col gap-6">
          <section aria-labelledby="ti-classification" className="flex flex-wrap items-end gap-3">
            <div className="flex flex-col gap-1.5">
              <label
                id="ti-classification"
                htmlFor="ti-classification-select"
                className="text-xs font-medium text-ink-soft"
              >
                Clasificación manual
              </label>
              <select
                id="ti-classification-select"
                className={fieldClass}
                value={indicator?.classification ?? 'unclassified'}
                onChange={(event) => setClassification.mutate(event.target.value as Classification)}
                disabled={setClassification.isPending}
              >
                {CLASSIFICATIONS.map((item) => (
                  <option key={item} value={item}>
                    {CLASSIFICATION_LABELS[item]}
                  </option>
                ))}
              </select>
            </div>
            {indicator && <Badge tone="neutral">{KIND_LABELS[indicator.kind]}</Badge>}
            {indicator?.last_lookup_at && (
              <p className="text-xs text-muted">
                Última consulta: {formatDateTime(indicator.last_lookup_at)}
              </p>
            )}
          </section>

          <section aria-labelledby="ti-notes" className="flex flex-col gap-3">
            <h3 id="ti-notes" className="text-sm font-semibold text-ink">
              Notas de investigación
            </h3>
            {data.notes.length === 0 ? (
              <EmptyState
                title="Sin notas"
                description="Añada observaciones de la investigación."
              />
            ) : (
              <ul className="flex flex-col gap-2">
                {(showAllNotes ? data.notes : data.notes.slice(0, PREVIEW_COUNT)).map((note) => (
                  <li
                    key={note.id}
                    className="flex items-start justify-between gap-3 rounded-lg border border-line bg-surface/60 p-3"
                  >
                    <div className="min-w-0">
                      <p className="whitespace-pre-wrap break-words text-sm text-ink-soft">
                        {note.body}
                      </p>
                      <p className="mt-1 text-xs text-muted">{formatDateTime(note.created_at)}</p>
                    </div>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label="Eliminar nota"
                      onClick={() => deleteNote.mutate(note.id)}
                      disabled={deleteNote.isPending}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            {data.notes.length > PREVIEW_COUNT && (
              <button
                type="button"
                onClick={() => setShowAllNotes((value) => !value)}
                className="self-start text-xs font-medium text-electric-soft hover:text-ink"
              >
                {showAllNotes ? 'Ver menos' : `Ver más (${data.notes.length - PREVIEW_COUNT})`}
              </button>
            )}
            <form onSubmit={submitNote} className="flex flex-col gap-3" aria-label="Nueva nota">
              <TextArea
                label="Nueva nota"
                value={noteDraft}
                onChange={(event) => setNoteDraft(event.target.value)}
                maxLength={10000}
              />
              <div>
                <Button type="submit" disabled={!noteDraft.trim() || addNote.isPending}>
                  Añadir nota
                </Button>
              </div>
            </form>
          </section>

          <section aria-labelledby="ti-relations" className="flex flex-col gap-3">
            <h3 id="ti-relations" className="text-sm font-semibold text-ink">
              Relaciones
            </h3>
            {data.relations.length === 0 ? (
              <EmptyState
                title="Sin relaciones"
                description="Relacione este indicador con otros que haya observado."
              />
            ) : (
              <ul className="flex flex-col gap-2 text-sm">
                {(showAllRelations ? data.relations : data.relations.slice(0, PREVIEW_COUNT)).map(
                  (relation) => (
                    <li
                      key={relation.id}
                      className="flex items-center justify-between gap-3 rounded-lg border border-line bg-surface/60 p-3"
                    >
                      <span className="min-w-0 break-all font-mono text-xs text-ink-soft">
                        {relation.source.value} · {RELATION_LABELS[relation.relation_kind]} ·{' '}
                        {relation.target.value}
                        {relation.note && (
                          <span className="ml-2 font-sans text-muted">({relation.note})</span>
                        )}
                      </span>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label="Eliminar relación"
                        onClick={() => deleteRelation.mutate(relation.id)}
                        disabled={deleteRelation.isPending}
                      >
                        <Trash2 size={14} aria-hidden="true" />
                      </Button>
                    </li>
                  ),
                )}
              </ul>
            )}
            {data.relations.length > PREVIEW_COUNT && (
              <button
                type="button"
                onClick={() => setShowAllRelations((value) => !value)}
                className="self-start text-xs font-medium text-electric-soft hover:text-ink"
              >
                {showAllRelations
                  ? 'Ver menos'
                  : `Ver más (${data.relations.length - PREVIEW_COUNT})`}
              </button>
            )}
            <form
              onSubmit={submitRelation}
              className="grid gap-3 md:grid-cols-[1fr_14rem_1fr]"
              aria-label="Nueva relación"
            >
              <Input
                label="Indicador relacionado"
                value={relationTarget}
                onChange={(event) => setRelationTarget(event.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
              <div className="flex flex-col gap-1.5">
                <label htmlFor="ti-relation-kind" className="text-xs font-medium text-ink-soft">
                  Tipo de relación
                </label>
                <select
                  id="ti-relation-kind"
                  className={fieldClass}
                  value={relationKind}
                  onChange={(event) => setRelationKind(event.target.value as RelationKind)}
                >
                  {RELATIONS.map((item) => (
                    <option key={item} value={item}>
                      {RELATION_LABELS[item]}
                    </option>
                  ))}
                </select>
              </div>
              <Input
                label="Nota (opcional)"
                value={relationNote}
                onChange={(event) => setRelationNote(event.target.value)}
                maxLength={500}
              />
              <div className="md:col-span-3">
                <Button type="submit" disabled={!relationTarget.trim() || addRelation.isPending}>
                  Añadir relación
                </Button>
              </div>
            </form>
          </section>
        </div>
      )}
    </Section>
  );
}
