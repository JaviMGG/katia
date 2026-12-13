import { useMutation } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { Section } from '../../components/ui/Section';
import { Input } from '../../components/ui/Input';
import { incidentsApi } from '../../services/incidents';
import type { CaseCategory, CasePriority } from '../../types/incidents';
import { CATEGORY_LABELS, PRIORITY_LABELS } from './labels';
import { FormError, SelectField, TextAreaField, messageOf, useRefresh } from './shared';

const PRIORITY_OPTIONS = (Object.keys(PRIORITY_LABELS) as CasePriority[]).map((value) => ({
  value,
  label: PRIORITY_LABELS[value],
}));
const CATEGORY_OPTIONS = (Object.keys(CATEGORY_LABELS) as CaseCategory[]).map((value) => ({
  value,
  label: CATEGORY_LABELS[value],
}));

function todayLocal(): string {
  const now = new Date();
  const offsetMs = now.getTimezoneOffset() * 60_000;
  return new Date(now.getTime() - offsetMs).toISOString().slice(0, 10);
}

export function NewCaseForm({
  onCreated,
  onCancel,
}: {
  onCreated: (caseId: string) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState('');
  const [openedOn, setOpenedOn] = useState(todayLocal);
  const [priority, setPriority] = useState<CasePriority>('medium');
  const [category, setCategory] = useState<CaseCategory>('other');
  const [description, setDescription] = useState('');
  const [error, setError] = useState<string | null>(null);
  const refresh = useRefresh();

  const create = useMutation({
    mutationFn: () =>
      incidentsApi.createCase({
        name: name.trim(),
        opened_on: openedOn,
        priority,
        category,
        description: description.trim(),
      }),
    onSuccess: async (created) => {
      await refresh();
      onCreated(created.id);
    },
    onError: (err) => setError(messageOf(err)),
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!name.trim()) {
      setError('El nombre del caso es obligatorio.');
      return;
    }
    setError(null);
    create.mutate();
  }

  return (
    <Section
      collapsible={false}
      title="Nuevo caso de incidente"
      headingId="new-case-title"
      description="El identificador se genera automáticamente y es único."
    >
      <form className="grid gap-4 md:grid-cols-2" onSubmit={submit} noValidate>
        <div className="md:col-span-2">
          <Input
            label="Nombre del caso"
            value={name}
            maxLength={160}
            onChange={(event) => setName(event.target.value)}
            required
          />
        </div>
        <Input
          label="Fecha de apertura"
          type="date"
          value={openedOn}
          onChange={(event) => setOpenedOn(event.target.value)}
        />
        <SelectField
          label="Prioridad"
          value={priority}
          onChange={setPriority}
          options={PRIORITY_OPTIONS}
        />
        <SelectField
          label="Categoría"
          value={category}
          onChange={setCategory}
          options={CATEGORY_OPTIONS}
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
        <div className="flex gap-2 md:col-span-2">
          <Button type="submit" variant="primary" disabled={create.isPending}>
            Crear caso
          </Button>
          <Button variant="ghost" onClick={onCancel}>
            Cancelar
          </Button>
        </div>
      </form>
    </Section>
  );
}
