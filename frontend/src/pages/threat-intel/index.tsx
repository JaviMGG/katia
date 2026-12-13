import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';

import { ResultLayout } from '../../components/result/ResultLayout';
import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { PageHeader } from '../../components/ui/PageHeader';
import { KatiaCommandError, command } from '../../services/tauri';
import type { AnalysisResult } from '../../types/result';
import type { ExportFormat, IndicatorInfo } from '../../types/threat';
import { HistoryList } from './HistoryList';
import { IndicatorWorkspace } from './IndicatorWorkspace';
import { LookupForm } from './LookupForm';
import { downloadText, errorMessage, exportFileName } from './format';

interface Current {
  value: string;
  result: AnalysisResult;
}

export default function ThreatIntelPage() {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState('');
  const [classified, setClassified] = useState<IndicatorInfo | null>(null);
  const [current, setCurrent] = useState<Current | null>(null);
  const [pendingConfirmation, setPendingConfirmation] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const classify = useMutation({
    mutationFn: (value: string) => command('threat_classify', { value }),
    onSuccess: (info) => {
      setClassified(info);
      setError(null);
    },
    onError: (err) => {
      setClassified(null);
      setError(errorMessage(err));
    },
  });

  const lookup = useMutation({
    mutationFn: ({ value, confirmed }: { value: string; confirmed: boolean }) =>
      command('threat_lookup', { value, confirmed }),
    onSuccess: (result, variables) => {
      setCurrent({ value: variables.value, result });
      setPendingConfirmation(null);
      setError(null);
      setNotice(null);
      void queryClient.invalidateQueries({ queryKey: ['threat', 'history'] });
    },
    onError: (err, variables) => {
      if (err instanceof KatiaCommandError && err.code === 'confirmation_required') {
        setPendingConfirmation(variables.value);
        setError(null);
        return;
      }
      setError(errorMessage(err));
    },
  });

  const exportResult = useMutation({
    mutationFn: async ({ format, result }: { format: ExportFormat; result: AnalysisResult }) => ({
      format,
      content: await command('threat_export_result', { format, result }),
    }),
    onSuccess: ({ format, content }, variables) => {
      const base = `consulta-${variables.result.tool}`;
      downloadText(exportFileName(base, format, new Date()), content, format);
      setNotice(`Resultado exportado en formato ${format.toUpperCase()}.`);
    },
    onError: (err) => setError(errorMessage(err)),
  });

  const runLookup = (value: string, confirmed: boolean) => {
    setError(null);
    lookup.mutate({ value, confirmed });
  };

  const openHistoryItem = (value: string, result: AnalysisResult) => {
    setDraft(value);
    setCurrent({ value, result });
    setPendingConfirmation(null);
    setError(null);
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Inteligencia de amenazas"
        description="Consulta un indicador en las fuentes configuradas. Sin detecciones no significa que sea seguro."
      />

      <Card
        title="Consulta de indicador"
        headingId="ti-lookup"
        description="Pega una IP, dominio, URL o hash."
      >
        <LookupForm
          value={draft}
          onValueChange={(next) => {
            setDraft(next);
            setClassified(null);
          }}
          onClassify={() => classify.mutate(draft)}
          onLookup={() => runLookup(draft, false)}
          classifying={classify.isPending}
          looking={lookup.isPending}
          classified={classified}
          pendingConfirmation={pendingConfirmation}
          onConfirm={() => pendingConfirmation && runLookup(pendingConfirmation, true)}
          onCancelConfirmation={() => setPendingConfirmation(null)}
        />
        {error && (
          <p role="alert" className="mt-4 text-sm text-danger">
            {error}
          </p>
        )}
      </Card>

      {current && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="min-w-0 break-all text-sm text-ink-soft">
              Indicador: <span className="font-mono text-ink">{current.value}</span>
            </p>
            <div className="flex shrink-0 flex-wrap gap-2">
              <Button
                size="sm"
                onClick={() => exportResult.mutate({ format: 'json', result: current.result })}
                disabled={exportResult.isPending}
              >
                Exportar JSON
              </Button>
              <Button
                size="sm"
                onClick={() => exportResult.mutate({ format: 'csv', result: current.result })}
                disabled={exportResult.isPending}
              >
                Exportar CSV
              </Button>
            </div>
          </div>
          {notice && (
            <p role="status" className="text-sm text-safe">
              {notice}
            </p>
          )}
          <ResultLayout result={current.result} />
          <IndicatorWorkspace value={current.value} />
        </>
      )}

      <HistoryList onOpen={openHistoryItem} />
    </div>
  );
}
