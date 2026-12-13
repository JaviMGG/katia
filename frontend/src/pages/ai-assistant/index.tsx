import { useQuery } from '@tanstack/react-query';
import { Brain, Settings as SettingsIcon } from 'lucide-react';
import { Link } from 'react-router-dom';

import { EmptyState } from '../../components/ui/EmptyState';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { useAppSettings } from '../../hooks/useAppSettings';
import { aiApi } from '../../services/ai';
import { KatiaCommandError } from '../../services/tauri';
import { AssistantChat } from './AssistantChat';

export default function AiAssistantPage() {
  const settings = useAppSettings();
  const aiEnabled = settings.data?.ai_enabled === true;
  const providers = useQuery({
    queryKey: ['ai', 'providers'],
    queryFn: () => aiApi.listProviders(),
    enabled: aiEnabled,
  });

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Asistente IA"
        description="Explica resultados de KATIA. Sus respuestas son interpretaciones, no detecciones."
      />

      {settings.isPending && <p className="text-sm text-muted">Cargando configuración…</p>}

      {settings.isError && (
        <p role="alert" className="text-sm text-danger">
          {messageOf(settings.error)}
        </p>
      )}

      {settings.data && !aiEnabled && (
        <div className="rounded-lg border border-line bg-panel/80">
          <EmptyState
            icon={Brain}
            title="La IA está desactivada"
            description="KATIA funciona sin IA; todas las herramientas técnicas siguen disponibles."
            action={
              <Link
                to="/settings"
                className="inline-flex items-center gap-2 text-sm text-electric-soft hover:text-ink"
              >
                <SettingsIcon size={15} aria-hidden="true" />
                Activar la IA en Ajustes
              </Link>
            }
          />
        </div>
      )}

      {aiEnabled && providers.isPending && (
        <p className="text-sm text-muted">Cargando proveedores…</p>
      )}

      {aiEnabled && providers.isError && (
        <p role="alert" className="text-sm text-danger">
          {messageOf(providers.error)}
        </p>
      )}

      {aiEnabled &&
        providers.data &&
        (() => {
          const provider = providers.data.find((item) => item.is_default && item.enabled);
          if (!provider) {
            return (
              <Section
                collapsible={false}
                title="Sin proveedor"
                headingId="ai-no-provider"
                description="Configura un proveedor de IA y márcalo como predeterminado."
              >
                <Link
                  to="/settings"
                  className="inline-flex items-center gap-2 text-sm text-electric-soft hover:text-ink"
                >
                  <SettingsIcon size={15} aria-hidden="true" />
                  Configurar proveedores en Ajustes
                </Link>
              </Section>
            );
          }
          return <AssistantChat provider={provider} />;
        })()}
    </div>
  );
}

function messageOf(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'No se pudo cargar la configuración.';
}
