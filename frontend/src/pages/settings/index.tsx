import { useRef, useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { Input, TextArea } from '../../components/ui/Input';
import { PageHeader } from '../../components/ui/PageHeader';
import { Section } from '../../components/ui/Section';
import { PaletteGrid } from '../../components/theme/PalettePicker';
import { useAppSettings, useSaveSettings } from '../../hooks/useAppSettings';
import { KatiaCommandError } from '../../services/tauri';
import type { AppSettings } from '../../types/app';
import { AiProvidersSection } from './AiProvidersSection';
import { IntegrationsSection } from './IntegrationsSection';

const MAX_RETENTION_DAYS = 3650;
const MAX_FILE_SIZE_MB = 2048;
const FORM_ID = 'settings-form';

export default function SettingsPage() {
  const settingsQuery = useAppSettings();
  const saveMutation = useSaveSettings();
  const aiProvidersRef = useRef<HTMLDivElement>(null);

  // A hash link would change the hash router's route, so the section is scrolled into view instead.
  const scrollToAiProviders = () => {
    aiProvidersRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Ajustes"
        description="Configuración local de KATIA. Los cambios se guardan en este equipo."
        action={
          settingsQuery.data ? (
            <Button
              type="submit"
              form={FORM_ID}
              variant="primary"
              size="sm"
              disabled={saveMutation.isPending}
            >
              {saveMutation.isPending ? 'Guardando…' : 'Guardar ajustes'}
            </Button>
          ) : undefined
        }
      />

      {settingsQuery.isPending && <p className="text-sm text-muted">Cargando configuración…</p>}

      {settingsQuery.isError && (
        <Section title="Configuración" collapsible={false} headingId="settings-load-error">
          <p className="text-sm text-danger">{errorMessage(settingsQuery.error)}</p>
        </Section>
      )}

      {settingsQuery.data && (
        // Keyed by content: after a save the query returns new data and the form resets to it.
        <SettingsForm
          key={JSON.stringify(settingsQuery.data)}
          initial={settingsQuery.data}
          saveMutation={saveMutation}
          onOpenAiProviders={scrollToAiProviders}
        />
      )}

      {/* Outside the form: its own forms and buttons must not submit the settings form. */}
      <Section title="Apariencia" collapsible={false} headingId="settings-group-appearance">
        <p className="mb-4 text-xs text-muted">
          Elige la paleta de colores. El cambio se aplica al instante y se recuerda en este equipo.
        </p>
        <PaletteGrid />
      </Section>

      <div ref={aiProvidersRef} className="scroll-mt-6">
        <AiProvidersSection />
      </div>

      <Section title="Integraciones" collapsible={false} headingId="settings-group-integrations">
        <p className="mb-4 text-xs text-muted">
          Fuentes de datos externas. Son opcionales: KATIA funciona sin ellas.
        </p>
        <IntegrationsSection />
      </Section>
    </div>
  );
}

interface Draft {
  retention: string;
  maxFileMb: string;
  offlineMode: boolean;
  aiEnabled: boolean;
  redactionEnabled: boolean;
  confirmExternal: boolean;
  domains: string;
}

function SettingsForm({
  initial,
  saveMutation,
  onOpenAiProviders,
}: {
  initial: AppSettings;
  saveMutation: ReturnType<typeof useSaveSettings>;
  onOpenAiProviders: () => void;
}) {
  const [draft, setDraft] = useState<Draft>({
    retention: String(initial.retention_days),
    maxFileMb: String(initial.max_file_size_mb),
    offlineMode: initial.offline_mode,
    aiEnabled: initial.ai_enabled,
    redactionEnabled: initial.redaction_enabled,
    confirmExternal: initial.confirm_external_transmission,
    domains: initial.authorized_domains.join('\n'),
  });
  const [validationError, setValidationError] = useState<string | null>(null);

  const update = <K extends keyof Draft>(key: K, value: Draft[K]) => {
    setDraft((current) => ({ ...current, [key]: value }));
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const retention = Number(draft.retention);
    const maxFile = Number(draft.maxFileMb);
    if (!Number.isInteger(retention) || retention < 1 || retention > MAX_RETENTION_DAYS) {
      setValidationError(
        `La retención debe ser un número entero entre 1 y ${MAX_RETENTION_DAYS} días.`,
      );
      return;
    }
    if (!Number.isInteger(maxFile) || maxFile < 1 || maxFile > MAX_FILE_SIZE_MB) {
      setValidationError(`El tamaño máximo debe estar entre 1 y ${MAX_FILE_SIZE_MB} MiB.`);
      return;
    }
    setValidationError(null);
    const domains = draft.domains
      .split(/[\n,]/)
      .map((domain) => domain.trim())
      .filter((domain) => domain.length > 0);
    saveMutation.mutate({
      ...initial,
      retention_days: retention,
      max_file_size_mb: maxFile,
      offline_mode: draft.offlineMode,
      ai_enabled: draft.aiEnabled,
      redaction_enabled: draft.redactionEnabled,
      confirm_external_transmission: draft.confirmExternal,
      authorized_domains: domains,
    });
  };

  return (
    <form
      id={FORM_ID}
      onSubmit={handleSubmit}
      className="flex flex-col gap-6"
      aria-label="Ajustes generales"
    >
      <Section title="General" collapsible={false} headingId="settings-group-general">
        <p className="mb-4 text-xs text-muted">Historial, archivos y modo de funcionamiento.</p>
        <div className="grid gap-5 md:grid-cols-2">
          <Input
            label="Días que se guarda el historial"
            type="number"
            min={1}
            max={MAX_RETENTION_DAYS}
            value={draft.retention}
            onChange={(event) => update('retention', event.target.value)}
            hint="Pasado este tiempo se borran el historial y la caché local."
          />
          <Input
            label="Tamaño máximo de archivo (MiB)"
            type="number"
            min={1}
            max={MAX_FILE_SIZE_MB}
            value={draft.maxFileMb}
            onChange={(event) => update('maxFileMb', event.target.value)}
            hint="Límite para revisar archivos locales."
          />
        </div>
        <div className="mt-5">
          <Toggle
            label="Modo sin conexión"
            description="Ninguna herramienta hará peticiones de red. Los datos indicarán su antigüedad."
            checked={draft.offlineMode}
            onChange={(value) => update('offlineMode', value)}
          />
        </div>
        <div className="mt-6 border-t border-line pt-5">
          <h3 className="text-sm font-medium text-ink">Dominios autorizados</h3>
          <p className="mb-3 mt-0.5 text-xs text-muted">
            Solo para dominios que usted controla o tiene autorización para revisar. La auditoría
            web solo se ejecuta sobre estos dominios.
          </p>
          <TextArea
            label="Un dominio por línea"
            value={draft.domains}
            onChange={(event) => update('domains', event.target.value)}
            placeholder="ejemplo.com"
          />
        </div>
      </Section>

      <Section title="Privacidad y IA" collapsible={false} headingId="settings-group-privacy-ai">
        <div className="flex flex-col gap-5">
          <Toggle
            label="Filtrar datos antes de enviarlos a proveedores externos"
            description="Aplica un filtro por patrones. No detecta todos los datos personales."
            checked={draft.redactionEnabled}
            onChange={(value) => update('redactionEnabled', value)}
          />
          <Toggle
            label="Pedir confirmación antes de enviar datos fuera del equipo"
            description="Recomendado. Se muestra qué información se enviará a cada proveedor."
            checked={draft.confirmExternal}
            onChange={(value) => update('confirmExternal', value)}
          />
          <Toggle
            label="Activar funciones de IA"
            description="Desactivadas, KATIA funciona igual. La IA solo interpreta resultados técnicos."
            checked={draft.aiEnabled}
            onChange={(value) => update('aiEnabled', value)}
          />
          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-line pt-4">
            <p className="text-sm text-ink-soft">
              {initial.default_ai_provider
                ? 'Hay un proveedor de IA predeterminado.'
                : 'No hay un proveedor de IA predeterminado.'}
            </p>
            <Button size="sm" onClick={onOpenAiProviders}>
              Ver proveedores de IA
            </Button>
          </div>
        </div>
      </Section>

      <div className="flex flex-wrap items-center gap-4">
        {validationError && <p className="text-sm text-danger">{validationError}</p>}
        {saveMutation.isError && (
          <p className="text-sm text-danger">{errorMessage(saveMutation.error)}</p>
        )}
        {saveMutation.isSuccess && !saveMutation.isPending && (
          <p className="text-sm text-safe">Ajustes guardados.</p>
        )}
      </div>
    </form>
  );
}

function Toggle({
  label,
  description,
  checked,
  onChange,
}: {
  label: string;
  description?: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <p className="text-sm font-medium text-ink">{label}</p>
        {description && <p className="mt-0.5 text-xs text-muted">{description}</p>}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={`relative mt-0.5 h-6 w-11 shrink-0 rounded-full border transition-colors duration-200 ${
          checked ? 'border-electric bg-electric/80' : 'border-line-strong bg-panel-raised'
        }`}
      >
        <span
          aria-hidden="true"
          className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-transform duration-200 ${
            checked ? 'translate-x-[22px]' : 'translate-x-0.5'
          }`}
        />
      </button>
    </div>
  );
}

function errorMessage(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'Error inesperado al comunicarse con el backend.';
}
