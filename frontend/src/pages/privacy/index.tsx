import { useMutation, useQueryClient } from '@tanstack/react-query';
import { FileSearch, ShieldAlert } from 'lucide-react';
import { useState } from 'react';

import { PageHeader } from '../../components/ui/PageHeader';
import { ResultLayout } from '../../components/result/ResultLayout';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { command, KatiaCommandError } from '../../services/tauri';
import { analyzePrivacy } from '../../services/privacy';
import type { GrantedFile } from '../../types/app';
import type { PrivacyAnalysis } from '../../types/privacy';
import { CleanPanel } from './CleanPanel';
import { FindingsTable } from './FindingsTable';
import { FORMAT_LABELS, formatBytes } from './labels';
import { HistoryPanel, privacyHistoryKey } from './HistoryPanel';

export default function PrivacyPage() {
  const queryClient = useQueryClient();
  const [file, setFile] = useState<GrantedFile | null>(null);
  const [analysis, setAnalysis] = useState<PrivacyAnalysis | null>(null);
  const [error, setError] = useState<string | null>(null);

  const pick = useMutation({
    mutationFn: () => command('pick_file'),
    onSuccess: (granted) => {
      if (granted) {
        setFile(granted);
        setAnalysis(null);
        setError(null);
      }
    },
    onError: (failure: unknown) => setError(messageOf(failure)),
  });

  const analyze = useMutation({
    mutationFn: (token: string) => analyzePrivacy(token),
    onMutate: () => setError(null),
    onSuccess: (result) => {
      setAnalysis(result);
      void queryClient.invalidateQueries({ queryKey: privacyHistoryKey });
    },
    onError: (failure: unknown) => setError(messageOf(failure)),
  });

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Inspector de privacidad"
        description="Revisa qué datos personales contienen los metadatos de un archivo y crea una copia limpia. El original nunca se modifica."
      />

      <Card title="Archivo" headingId="privacy-file">
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <Button onClick={() => pick.mutate()} disabled={pick.isPending}>
              <FileSearch size={16} aria-hidden="true" />
              {file ? 'Elegir otro archivo' : 'Elegir archivo'}
            </Button>
            {file ? (
              <p className="min-w-0 truncate text-sm text-ink-soft">
                <span className="font-medium text-ink">{file.file_name}</span>
                <span className="text-muted"> · {formatBytes(file.size_bytes)}</span>
              </p>
            ) : (
              <p className="text-sm text-muted">Ningún archivo seleccionado.</p>
            )}
          </div>
          <p className="text-xs text-muted">Formatos: JPEG, PNG, TIFF, HEIC, PDF y Office.</p>
          <div>
            <Button
              variant="primary"
              onClick={() => file && analyze.mutate(file.token)}
              disabled={!file || analyze.isPending}
            >
              {analyze.isPending ? 'Analizando…' : 'Analizar metadatos'}
            </Button>
          </div>
          {error && (
            <p role="alert" className="text-sm text-danger">
              {error}
            </p>
          )}
        </div>
      </Card>

      {analysis && (
        <section aria-label="Resultado del análisis" className="flex flex-col gap-5">
          <p className="flex items-center gap-2 text-xs text-muted">
            <ShieldAlert size={14} aria-hidden="true" />
            Formato detectado: {FORMAT_LABELS[analysis.format]}. Valores ocultos por defecto.
          </p>
          <ResultLayout result={analysis.result} />
          <FindingsTable findings={analysis.findings} />
          {file && <CleanPanel key={analysis.analysis_id} token={file.token} analysis={analysis} />}
        </section>
      )}

      <HistoryPanel />
    </div>
  );
}

function messageOf(failure: unknown): string {
  if (failure instanceof KatiaCommandError) {
    return failure.message;
  }
  return 'Error inesperado. Inténtalo de nuevo.';
}
