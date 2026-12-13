import { useQuery } from '@tanstack/react-query';
import { Siren } from 'lucide-react';
import { useState } from 'react';

import { Button } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { EmptyState } from '../../components/ui/EmptyState';
import { incidentKeys, incidentsApi } from '../../services/incidents';
import { CaseList } from './CaseList';
import { CaseWorkspace } from './CaseWorkspace';
import { NewCaseForm } from './NewCaseForm';
import { messageOf } from './shared';

export default function IncidentsPage() {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const cases = useQuery({
    queryKey: incidentKeys.cases,
    queryFn: () => incidentsApi.listCases(),
  });

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Investigación de incidentes"
        description="Organiza evidencias, cronología y relaciones de cada caso. Nada se borra: las retiradas quedan en el historial."
        action={
          <Button
            variant="primary"
            onClick={() => {
              setCreating(true);
            }}
          >
            Nuevo caso
          </Button>
        }
      />
      <div className="grid gap-5 xl:grid-cols-[20rem_minmax(0,1fr)]">
        <aside className="flex min-w-0 flex-col gap-4">
          <Section title="Casos" headingId="incident-cases" collapsible={false}>
            {cases.isPending && <p className="text-sm text-muted">Cargando casos…</p>}
            {cases.isError && <p className="text-sm text-danger">{messageOf(cases.error)}</p>}
            {cases.data && (
              <CaseList
                cases={cases.data}
                selectedId={selectedId}
                onSelect={(id) => {
                  setCreating(false);
                  setSelectedId(id);
                }}
              />
            )}
          </Section>
        </aside>

        <div className="min-w-0">
          {creating ? (
            <NewCaseForm
              onCancel={() => setCreating(false)}
              onCreated={(id) => {
                setCreating(false);
                setSelectedId(id);
              }}
            />
          ) : selectedId ? (
            <CaseWorkspace
              key={selectedId}
              caseId={selectedId}
              onClosed={() => setSelectedId(null)}
            />
          ) : (
            <div className="rounded-lg border border-line bg-panel/80">
              <EmptyState
                icon={Siren}
                title="Selecciona o crea un caso"
                description="Un caso reúne evidencias, indicadores, cronología y relaciones. Cada caso recibe un identificador único generado por KATIA."
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
