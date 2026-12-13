import { useMutation } from '@tanstack/react-query';
import { useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Section } from '../../components/ui/Section';
import { Input } from '../../components/ui/Input';
import { incidentsApi } from '../../services/incidents';
import type {
  CaseCategory,
  CasePatch,
  CasePriority,
  CaseStatus,
  CaseDetail,
} from '../../types/incidents';
import { CATEGORY_LABELS, PRIORITY_LABELS, STATUS_LABELS } from './labels';
import { FormError, SelectField, TextAreaField, messageOf, useRefresh } from './shared';
import { formatDateTime } from '../../utils/format';

const STATUS_OPTIONS = (Object.keys(STATUS_LABELS) as CaseStatus[]).map((value) => ({
  value,
  label: STATUS_LABELS[value],
}));
const PRIORITY_OPTIONS = (Object.keys(PRIORITY_LABELS) as CasePriority[]).map((value) => ({
  value,
  label: PRIORITY_LABELS[value],
}));
const CATEGORY_OPTIONS = (Object.keys(CATEGORY_LABELS) as CaseCategory[]).map((value) => ({
  value,
  label: CATEGORY_LABELS[value],
}));

export function OverviewTab({ detail }: { detail: CaseDetail }) {
  return (
    <div className="flex min-w-0 flex-col gap-4">
      {/* Keyed by the last update so the form resets after every saved change. */}
      <CaseEditForm key={detail.case.updated_at} detail={detail} />
      <DetailsDisclosure label="Ver datos de registro">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted">Identificador</dt>
          <dd className="font-mono text-ink">{detail.case.identifier}</dd>
          <dt className="text-muted">Fecha de apertura</dt>
          <dd className="text-ink">{detail.case.opened_on}</dd>
          <dt className="text-muted">Creado</dt>
          <dd className="text-ink">{formatDateTime(detail.case.created_at)}</dd>
          <dt className="text-muted">Última modificación</dt>
          <dd className="text-ink">{formatDateTime(detail.case.updated_at)}</dd>
        </dl>
      </DetailsDisclosure>
    </div>
  );
}

function CaseEditForm({ detail }: { detail: CaseDetail }) {
  const original = detail.case;
  const [name, setName] = useState(original.name);
  const [description, setDescription] = useState(original.description);
  const [observations, setObservations] = useState(original.observations);
  const [status, setStatus] = useState<CaseStatus>(original.status);
  const [priority, setPriority] = useState<CasePriority>(original.priority);
  const [category, setCategory] = useState<CaseCategory>(original.category);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const refresh = useRefresh();

  const save = useMutation({
    mutationFn: async () => {
      const patch: CasePatch = {};
      if (name.trim() !== original.name) patch.name = name.trim();
      if (description !== original.description) patch.description = description;
      if (observations !== original.observations) patch.observations = observations;
      if (status !== original.status) patch.status = status;
      if (priority !== original.priority) patch.priority = priority;
      if (category !== original.category) patch.category = category;
      if (Object.keys(patch).length === 0) return null;
      return incidentsApi.updateCase(original.id, patch);
    },
    onSuccess: async () => {
      setSaved(true);
      await refresh();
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
    setSaved(false);
    save.mutate();
  }

  return (
    <Section
      collapsible={false}
      title="Datos del caso"
      headingId="case-edit"
      description="Cada cambio queda registrado en el historial con el valor anterior."
    >
      <form className="grid gap-4 md:grid-cols-2" onSubmit={submit} noValidate>
        <div className="md:col-span-2">
          <Input
            label="Nombre"
            value={name}
            maxLength={160}
            onChange={(event) => setName(event.target.value)}
          />
        </div>
        <SelectField label="Estado" value={status} onChange={setStatus} options={STATUS_OPTIONS} />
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
          <TextAreaField
            label="Observaciones"
            value={observations}
            onChange={setObservations}
            maxLength={20000}
          />
        </div>
        <div className="flex flex-wrap items-center gap-3 md:col-span-2">
          <Button type="submit" variant="primary" disabled={save.isPending}>
            Guardar cambios
          </Button>
          {saved && !error && <span className="text-sm text-safe">Cambios guardados.</span>}
        </div>
        <div className="md:col-span-2">
          <FormError message={error} />
        </div>
      </form>
    </Section>
  );
}
