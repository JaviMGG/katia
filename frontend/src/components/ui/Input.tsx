import { useId, type InputHTMLAttributes, type TextareaHTMLAttributes } from 'react';

import { cn } from '../../utils/cn';

interface FieldFrame {
  label: string;
  hint?: string;
  error?: string;
}

const fieldClass =
  'w-full rounded-lg border border-line-strong bg-surface px-3 py-1.5 text-sm text-ink placeholder:text-muted focus-visible:border-electric-soft disabled:opacity-50';

export type InputProps = InputHTMLAttributes<HTMLInputElement> & FieldFrame;

export function Input({ label, hint, error, id, className, ...props }: InputProps) {
  const generated = useId();
  const inputId = id ?? generated;
  const describedBy = error ? `${inputId}-error` : hint ? `${inputId}-hint` : undefined;
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={inputId} className="text-xs font-medium text-ink-soft">
        {label}
      </label>
      <input
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        className={cn(fieldClass, error && 'border-danger', className)}
        {...props}
      />
      {hint && !error && (
        <p id={`${inputId}-hint`} className="text-xs text-muted">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${inputId}-error`} className="text-xs text-danger-soft">
          {error}
        </p>
      )}
    </div>
  );
}

export type TextAreaProps = TextareaHTMLAttributes<HTMLTextAreaElement> & FieldFrame;

export function TextArea({ label, hint, error, id, className, ...props }: TextAreaProps) {
  const generated = useId();
  const inputId = id ?? generated;
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={inputId} className="text-xs font-medium text-ink-soft">
        {label}
      </label>
      <textarea
        id={inputId}
        aria-invalid={error ? true : undefined}
        className={cn(
          fieldClass,
          'min-h-24 resize-y font-mono text-xs',
          error && 'border-danger',
          className,
        )}
        {...props}
      />
      {hint && !error && <p className="text-xs text-muted">{hint}</p>}
      {error && <p className="text-xs text-danger-soft">{error}</p>}
    </div>
  );
}
