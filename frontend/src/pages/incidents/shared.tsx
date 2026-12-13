import { useQueryClient } from '@tanstack/react-query';
import { useId, useState, type ReactNode } from 'react';

import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';
import type { BadgeTone } from '../../components/ui/Badge';
import { KatiaCommandError } from '../../services/tauri';
import { incidentKeys } from '../../services/incidents';
import type { CasePriority, CaseStatus } from '../../types/incidents';

export const fieldSelectClass =
  'w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none disabled:opacity-50';

export const STATUS_TONE: Record<CaseStatus, BadgeTone> = {
  open: 'blue',
  investigating: 'violet',
  contained: 'warning',
  resolved: 'safe',
  closed: 'neutral',
};

export const PRIORITY_TONE: Record<CasePriority, BadgeTone> = {
  low: 'neutral',
  medium: 'blue',
  high: 'warning',
  critical: 'danger',
};

/** Message for a failed command. Backend messages never include paths or file contents. */
export function messageOf(error: unknown): string {
  if (error instanceof KatiaCommandError || error instanceof Error) {
    return error.message;
  }
  return 'Ha ocurrido un error inesperado';
}

export function FormError({ message }: { message: string | null | undefined }) {
  if (!message) {
    return null;
  }
  return (
    <p role="alert" className="text-sm text-danger">
      {message}
    </p>
  );
}

/** Returns a function that refreshes every incident query after a mutation. */
export function useRefresh() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: incidentKeys.all });
}

interface SelectFieldProps<T extends string> {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: { value: T; label: string }[];
  disabled?: boolean;
}

export function SelectField<T extends string>({
  label,
  value,
  onChange,
  options,
  disabled,
}: SelectFieldProps<T>) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-xs font-medium text-ink-soft">
        {label}
      </label>
      <select
        id={id}
        className={fieldSelectClass}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value as T)}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}

export function TextAreaField({
  label,
  value,
  onChange,
  hint,
  maxLength,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: string;
  maxLength?: number;
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-xs font-medium text-ink-soft">
        {label}
      </label>
      <textarea
        id={id}
        value={value}
        maxLength={maxLength}
        onChange={(event) => onChange(event.target.value)}
        className={`${fieldSelectClass} min-h-20 resize-y`}
      />
      {hint && <p className="text-xs text-muted">{hint}</p>}
    </div>
  );
}

/** Local date-time string (`YYYY-MM-DDTHH:MM`) for a `datetime-local` input. */
export function localInputValue(date: Date = new Date()): string {
  const offsetMs = date.getTimezoneOffset() * 60_000;
  return new Date(date.getTime() - offsetMs).toISOString().slice(0, 16);
}

/** Converts a `datetime-local` value (local time) to RFC 3339 UTC. Returns null when invalid. */
export function localInputToIso(value: string): string | null {
  const time = Date.parse(value);
  return Number.isNaN(time) ? null : new Date(time).toISOString();
}

/** Two-step removal: asks for a reason, which is stored in the case history. */
export function RemoveControl({
  label,
  onRemove,
  busy,
}: {
  label: string;
  onRemove: (reason: string) => void;
  busy?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  if (!open) {
    return (
      <Button size="sm" variant="ghost" onClick={() => setOpen(true)}>
        {label}
      </Button>
    );
  }
  return (
    <div className="flex flex-wrap items-end gap-2">
      <div className="min-w-56 flex-1">
        <Input
          label="Motivo de la retirada (obligatorio)"
          hint="Se conserva en el historial. El elemento no se borra."
          value={reason}
          maxLength={1000}
          onChange={(event) => setReason(event.target.value)}
        />
      </div>
      <Button
        size="sm"
        variant="danger"
        disabled={!reason.trim() || busy}
        onClick={() => onRemove(reason.trim())}
      >
        Confirmar retirada
      </Button>
      <Button size="sm" variant="ghost" onClick={() => setOpen(false)}>
        Cancelar
      </Button>
    </div>
  );
}

export function Table({ headers, children }: { headers: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[40rem] border-separate border-spacing-0 text-left text-sm">
        <thead>
          <tr>
            {headers.map((header) => (
              <th
                key={header}
                scope="col"
                className="border-b border-line px-3 py-2 text-xs font-medium text-ink-soft"
              >
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export const cellClass = 'border-b border-line/60 px-3 py-2 align-top text-ink-soft';
export const monoClass = 'font-mono text-xs break-all text-ink';
