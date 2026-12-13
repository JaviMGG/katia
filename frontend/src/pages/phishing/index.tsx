import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';

import { PageHeader } from '../../components/ui/PageHeader';
import { Card } from '../../components/ui/Card';
import { cn } from '../../utils/cn';
import {
  analyzePhishingFile,
  analyzePhishingText,
  getPhishingAnalysis,
} from '../../services/phishing';
import { KatiaCommandError } from '../../services/tauri';
import type { PhishingReport, PhishingTextKind } from '../../types/phishing';
import { HistoryList, PHISHING_HISTORY_KEY } from './HistoryList';
import { InputPanel } from './InputPanel';
import { ReportDetails } from './ReportDetails';

type Tab = 'analyze' | 'history';

function errorMessage(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'No se pudo completar el análisis.';
}

export default function PhishingPage() {
  const [tab, setTab] = useState<Tab>('analyze');
  const [report, setReport] = useState<PhishingReport | null>(null);
  const queryClient = useQueryClient();

  const onReport = (next: PhishingReport) => {
    setReport(next);
    void queryClient.invalidateQueries({ queryKey: PHISHING_HISTORY_KEY });
  };

  const textMutation = useMutation({
    mutationFn: (input: { kind: PhishingTextKind; content: string }) =>
      analyzePhishingText(input.kind, input.content),
    onSuccess: onReport,
  });
  const fileMutation = useMutation({
    mutationFn: (token: string) => analyzePhishingFile(token),
    onSuccess: onReport,
  });
  const openMutation = useMutation({
    mutationFn: (id: string) => getPhishingAnalysis(id),
    onSuccess: (loaded) => {
      setReport(loaded);
      setTab('analyze');
    },
  });

  const analysisPending = textMutation.isPending || fileMutation.isPending;
  const analysisError = textMutation.isError
    ? errorMessage(textMutation.error)
    : fileMutation.isError
      ? errorMessage(fileMutation.error)
      : null;

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Estafas y phishing"
        description="Analiza un mensaje, SMS, URL o correo. Es un análisis local y heurístico: no se abren enlaces ni adjuntos. Sin indicadores no significa que el mensaje sea legítimo."
      />

      <div role="tablist" aria-label="Secciones de estafas y phishing" className="flex gap-2">
        <TabButton active={tab === 'analyze'} onClick={() => setTab('analyze')}>
          Analizar
        </TabButton>
        <TabButton active={tab === 'history'} onClick={() => setTab('history')}>
          Historial
        </TabButton>
      </div>

      {openMutation.isError && (
        <Card title="Historial" headingId="phishing-open-error">
          <p className="text-sm text-danger">{errorMessage(openMutation.error)}</p>
        </Card>
      )}

      {tab === 'analyze' ? (
        <div className="flex flex-col gap-6">
          <InputPanel
            pending={analysisPending}
            error={analysisError}
            onAnalyzeText={(kind, content) => textMutation.mutate({ kind, content })}
            onAnalyzeFile={(token) => fileMutation.mutate(token)}
          />
          {report && <ReportDetails report={report} />}
        </div>
      ) : (
        <HistoryList
          onOpen={(id) => openMutation.mutate(id)}
          openingId={openMutation.isPending ? (openMutation.variables ?? null) : null}
        />
      )}
    </div>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: string;
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={cn(
        'rounded-lg border px-4 py-2 text-sm font-medium transition-colors',
        active
          ? 'border-electric-soft bg-panel-raised text-ink'
          : 'border-line-strong text-ink-soft hover:text-ink',
      )}
    >
      {children}
    </button>
  );
}
