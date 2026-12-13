import type { ReactNode } from 'react';

import { cn } from '../../utils/cn';

export type BadgeTone = 'blue' | 'violet' | 'fuchsia' | 'danger' | 'warning' | 'safe' | 'neutral';

const tones: Record<BadgeTone, string> = {
  blue: 'border-electric/40 bg-electric/10 text-electric-soft',
  violet: 'border-violet/40 bg-violet/10 text-violet-soft',
  fuchsia: 'border-fuchsia/50 border-dashed bg-fuchsia/5 text-fuchsia',
  danger: 'border-danger/40 bg-danger/10 text-danger-soft',
  warning: 'border-warning/40 bg-warning/10 text-warning',
  safe: 'border-safe/40 bg-safe/10 text-safe',
  neutral: 'border-line-strong bg-panel-raised text-ink-soft',
};

export interface BadgeProps {
  tone?: BadgeTone;
  children: ReactNode;
  className?: string;
  title?: string;
}

export function Badge({ tone = 'neutral', children, className, title }: BadgeProps) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}
