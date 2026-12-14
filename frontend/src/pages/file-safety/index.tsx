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
          <ResultLayout result={current.result} showFooter={false}>
            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
              <Section
                title="Reputación y motores externos"
                headingId="file-reputation"
                collapsible={false}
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
              <div className="rounded-lg border border-line bg-panel/80 p-4">
                <p className="text-section font-semibold text-ink">Resumen técnico</p>
                <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
                  <dt className="text-muted">Formato</dt>
                  <dd className="text-ink-soft">{current.report.format.detected}</dd>
                  <dt className="text-muted">SHA-256</dt>
                  <dd className="break-all font-mono text-xs text-ink-soft">{current.report.hashes.sha256}</dd>
                  <dt className="text-muted">Tamaño</dt>
                  <dd className="text-ink-soft">{current.report.size_bytes} bytes</dd>
                </dl>
              </div>
            </div>
            <Section
              title="Detalles técnicos"
              headingId="file-technical"
              description="Hashes, cabeceras, secciones, importaciones y cadenas."
              collapsible={false}
            >
              <FileDetails report={current.report} />
            </Section>
            <div className="flex flex-col gap-2">
              <Section title="Evidencias" headingId="file-evidence" collapsible={false} meta={String(current.result.evidence.length)}>
                <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-xs">
                  {current.result.evidence.map((item, index) => (
                    <div key={`${item.label}-${index}`} className="contents">
                      <dt className="text-muted">{item.label}</dt>
                      <dd className="min-w-0 break-all font-mono text-ink-soft">
                        {item.value}
                        <span className="ml-2 font-sans text-xs text-muted">({item.source})</span>
                      </dd>
                    </div>
                  ))}
                </dl>
              </Section>
              <Section title="Fuentes" headingId="file-sources" collapsible={false} meta={String(current.result.sources.length)}>
                <ul className="flex flex-col gap-2 text-sm">
                  {current.result.sources.map((source) => (
                    <li key={source.source} className="flex flex-col gap-0.5">
                      <p className="flex items-center gap-2 text-ink">
                        <span className="font-medium">{source.source}</span>
                        <span className="text-xs text-muted">· {source.state}</span>
                      </p>
                    </li>
                  ))}
                </ul>
              </Section>
              <Section title="Limitaciones" headingId="file-limitations" collapsible={false} meta={String(current.result.limitations.length)}>
                <ul className="list-disc space-y-1 pl-5 text-sm text-ink-soft">
                  {current.result.limitations.map((item, index) => <li key={index}>{item}</li>)}
                </ul>
              </Section>
            </div>
          </ResultLayout>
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
