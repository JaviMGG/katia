import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldAlert } from 'lucide-react';
import { useState } from 'react';

import { Button } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { ResultLayout } from '../../components/result/ResultLayout';
import { KatiaCommandError, command } from '../../services/tauri';
import { getFileAnalysis, inspectFile, listFileAnalyses } from '../../services/file';
import type { FileInspection } from '../../types/file';
import { FileDetails } from './FileDetails';
import { FileHistory } from './FileHistory';

const HISTORY_KEY = ['file-analyses'] as const;

function errorText(error: unknown): string | null {
  if (!error) {
    return null;
  }
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'Error inesperado al analizar el archivo.';
}

export default function FileSafetyPage() {
  const queryClient = useQueryClient();
  const [current, setCurrent] = useState<FileInspection | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const history = useQuery({
    queryKey: HISTORY_KEY,
    queryFn: () => listFileAnalyses(50),
  });

  const inspect = useMutation({
    mutationFn: async () => {
      // The native dialog runs in the backend. Cancelling returns null and nothing happens.
      const granted = await command('pick_file');
      if (!granted) {
        return null;
      }
      return inspectFile(granted.token);
    },
    onSuccess: (inspection) => {
      if (inspection) {
        setCurrent(inspection);
        setSelectedId(null);
      }
      void queryClient.invalidateQueries({ queryKey: HISTORY_KEY });
    },
  });

  const open = useMutation({
    mutationFn: (id: string) => getFileAnalysis(id),
    onSuccess: (inspection, id) => {
      setCurrent(inspection);
      setSelectedId(id);
    },
  });

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Seguridad de archivos"
        description="Examina un archivo sin ejecutarlo. Todo ocurre en este equipo: el archivo no se envía, no se ejecuta ni se modifica."
        action={
          <Button variant="primary" onClick={() => inspect.mutate()} disabled={inspect.isPending}>
            {inspect.isPending ? 'Analizando…' : 'Seleccionar archivo'}
          </Button>
        }
      />

      {inspect.error && <p className="text-sm text-danger">{errorText(inspect.error)}</p>}
      {open.error && <p className="text-sm text-danger">{errorText(open.error)}</p>}

      {current && (
        <section aria-label="Resultado del análisis" className="flex flex-col gap-5">
          <ResultLayout result={current.result} />
          <Section
            title="Reputación y motores externos"
            headingId="file-reputation"
            defaultOpen={false}
          >
            <div className="flex flex-col gap-2 text-sm text-ink-soft">
              <p>
                <span className="font-medium text-ink">{current.reputation.source}</span>:{' '}
                {current.reputation.detail}
              </p>
              {current.engines.map((engine) => (
                <p key={engine.engine}>
                  <span className="font-medium text-ink">{engine.engine}</span>: {engine.detail}
                </p>
              ))}
              <p className="flex items-center gap-2 text-xs text-muted">
                <ShieldAlert size={14} aria-hidden="true" />
                Un resultado sin detecciones no equivale a un archivo seguro.
              </p>
            </div>
          </Section>
          <Section
            title="Detalles técnicos"
            headingId="file-technical"
            description="Hashes, cabeceras, secciones, importaciones y cadenas."
            defaultOpen={false}
          >
            <FileDetails report={current.report} />
          </Section>
        </section>
      )}

      <FileHistory
        items={history.data}
        isLoading={history.isLoading}
        errorMessage={errorText(history.error)}
        selectedId={selectedId}
        onOpen={(id) => open.mutate(id)}
      />
    </div>
  );
}
