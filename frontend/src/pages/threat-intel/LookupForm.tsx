import { Search, Tags } from 'lucide-react';

import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import type { IndicatorInfo } from '../../types/threat';
import { KIND_LABELS } from './format';

export interface LookupFormProps {
  value: string;
  onValueChange: (value: string) => void;
  onClassify: () => void;
  onLookup: () => void;
  classifying: boolean;
  looking: boolean;
  classified: IndicatorInfo | null;
  pendingConfirmation: string | null;
  onConfirm: () => void;
  onCancelConfirmation: () => void;
}

export function LookupForm({
  value,
  onValueChange,
  onClassify,
  onLookup,
  classifying,
  looking,
  classified,
  pendingConfirmation,
  onConfirm,
  onCancelConfirmation,
}: LookupFormProps) {
  const canSubmit = value.trim().length > 0 && !looking;
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (canSubmit) {
          onLookup();
        }
      }}
    >
      <Input
        label="IP, dominio, URL, SHA-256, SHA-1 o MD5"
        value={value}
        onChange={(event) => onValueChange(event.target.value)}
        placeholder="203.0.113.5 · ejemplo.com · e3b0c4…"
        autoComplete="off"
        spellCheck={false}
        hint="Clasificar es local. Consultar puede enviar el indicador a fuentes externas configuradas."
      />
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" onClick={onClassify} disabled={!value.trim() || classifying}>
          <Tags size={14} aria-hidden="true" />
          {classifying ? 'Clasificando…' : 'Clasificar'}
        </Button>
        <Button type="submit" variant="primary" disabled={!canSubmit}>
          <Search size={14} aria-hidden="true" />
          {looking ? 'Consultando…' : 'Consultar fuentes'}
        </Button>
        {classified && <Badge tone="blue">Tipo: {KIND_LABELS[classified.kind]}</Badge>}
      </div>

      {pendingConfirmation && (
        <div
          role="alertdialog"
          aria-labelledby="ti-confirm-title"
          className="flex flex-col gap-3 rounded-lg border border-warning/50 bg-warning/5 p-4"
        >
          <p id="ti-confirm-title" className="text-sm font-medium text-ink">
            Confirmar envío a fuentes externas
          </p>
          <p className="text-sm text-ink-soft">
            Para consultar, KATIA enviará el indicador{' '}
            <span className="font-mono">{pendingConfirmation}</span> a las fuentes externas activas.
            Un indicador como una URL puede revelar actividad interna. ¿Desea continuar?
          </p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" onClick={onConfirm} disabled={looking}>
              Confirmar y consultar
            </Button>
            <Button size="sm" variant="ghost" onClick={onCancelConfirmation}>
              Cancelar
            </Button>
          </div>
        </div>
      )}
    </form>
  );
}
