import type { ReactNode } from 'react';

import { cn } from '../../utils/cn';

export type StatTone = 'default' | 'safe' | 'warning' | 'danger';

const valueTones: Record<StatTone, string> = {
  default: 'text-ink',
  safe: 'text-safe',
  warning: 'text-warning',
  danger: 'text-danger-soft',
};

export interface StatCardProps {
  /** Short label, 12px muted. */
  label: string;
  /** One value only. */
  value: ReactNode;
  /** Optional single line of context under the value. */
  hint?: string;
  tone?: StatTone;
  className?: string;
}

export function StatCard({ label, value, hint, tone = 'default', className }: StatCardProps) {
  return (
    <div className={cn('min-w-0 rounded-lg border border-line bg-panel/80 px-4 py-3', className)}>
      <p className="truncate text-xs text-muted" title={label}>
        {label}
      </p>
      <p className={cn('mt-1 text-title font-semibold tabular-nums', valueTones[tone])}>{value}</p>
      {hint && (
        <p className="mt-0.5 truncate text-xs text-muted" title={hint}>
          {hint}
        </p>
      )}
    </div>
  );
}
