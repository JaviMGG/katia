import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';

import { Badge } from '../../components/ui/Badge';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { PageHeader } from '../../components/ui/PageHeader';
import { agentsApi } from '../../services/agents';
import { KatiaCommandError } from '../../services/tauri';
import type { AgentEvent, AgentRunInput, AgentsStatus } from '../../types/agents';
import { RunForm } from './RunForm';
import { type LiveRun, RunView } from './RunView';
import { RunLog } from './RunLog';

export default function AgentsPage() {
  const queryClient = useQueryClient();
  const [live, setLive] = useState<LiveRun | null>(null);
  const [selectedRun, setSelectedRun] = useState<string | null>(null);

  const status = useQuery({ queryKey: ['agents', 'status'], queryFn: () => agentsApi.status() });
  const roles = useQuery({ queryKey: ['agents', 'roles'], queryFn: () => agentsApi.listRoles() });
  const runs = useQuery({ queryKey: ['agents', 'runs'], queryFn: () => agentsApi.listRuns(50) });

  const busy = live !== null && (live.status === 'running' || live.status === 'starting');

  async function start(input: AgentRunInput) {
    setSelectedRun(null);
    setLive({ runId: null, mode: null, steps: [], status: 'starting', report: null, error: null });
    const onEvent = (event: AgentEvent) => {
      setLive((current) => {
        if (!current) {
          return current;
        }
        switch (event.type) {
          case 'run_started':
            return { ...current, runId: event.run_id, mode: event.mode, status: 'running' };
          case 'step':
            return { ...current, steps: [...current.steps, event.step] };
          case 'run_finished':
            return { ...current, status: event.status };
        }
      });
    };
    try {
      const report = await agentsApi.startRun(input, onEvent);
      setLive((current) =>
        current ? { ...current, report, status: report.status, runId: report.run_id } : current,
      );
      setSelectedRun(report.run_id);
    } catch (caught) {
      const message =
        caught instanceof KatiaCommandError ? caught.message : 'La ejecución no pudo iniciarse.';
      setLive((current) => (current ? { ...current, status: 'failed', error: message } : current));
    } finally {
      await queryClient.invalidateQueries({ queryKey: ['agents', 'runs'] });
    }
  }

  async function cancel() {
    if (live?.runId) {
      await agentsApi.cancelRun(live.runId);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Agentes"
        description="Agentes especializados que analizan una solicitud con herramientas validadas. Sus interpretaciones de IA no sustituyen a los resultados técnicos."
      />

      <StatusCard status={status.data} loading={status.isPending} />

      <RunForm
        status={status.data}
        roles={roles.data ?? []}
        busy={busy}
        onSubmit={(input) => void start(input)}
      />

      <RunView live={live} roles={roles.data ?? []} onCancel={() => void cancel()} />

      <RunLog
        runs={runs.data ?? []}
        roles={roles.data ?? []}
        selectedId={selectedRun}
        onSelect={setSelectedRun}
      />
    </div>
  );
}

function StatusCard({ status, loading }: { status: AgentsStatus | undefined; loading: boolean }) {
  return (
    <div className="rounded-lg border border-line bg-panel/80 px-4 py-3">
      {loading && <p className="text-sm text-muted">Comprobando el estado de la IA…</p>}
      {status && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <Badge tone={status.runnable ? 'safe' : 'warning'}>
            {status.runnable ? 'Lista' : 'No disponible'}
          </Badge>
          {status.provider_label && <span className="text-ink">{status.provider_label}</span>}
          {status.remote && <Badge tone="warning">Remoto</Badge>}
          {(status.model || status.mode) && (
            <div className="ml-auto">
              <DetailsDisclosure label="Ver detalles" hideLabel="Ocultar detalles">
                {status.model && (
                  <p>
                    Modelo: <span className="font-mono">{status.model}</span>
                  </p>
                )}
                {status.mode && (
                  <p>
                    Modo:{' '}
                    {status.mode === 'tool_calling'
                      ? 'Llamadas nativas'
                      : 'Plan JSON (alternativa)'}
                  </p>
                )}
              </DetailsDisclosure>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
