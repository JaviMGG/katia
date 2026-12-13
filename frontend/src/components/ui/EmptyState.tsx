import type { LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';

export interface EmptyStateProps {
  icon?: LucideIcon;
  /** One short line. */
  title: string;
  /** Optional single supporting sentence. */
  description?: string;
  /** Optional single action (for example one Button). */
  action?: ReactNode;
}

/** Compact empty state: one title line, optional sentence and one optional action. */
export function EmptyState({ icon: Icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-5 text-center">
      {Icon && (
        <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-line-strong bg-panel-raised text-electric-soft">
          <Icon size={18} aria-hidden="true" />
        </div>
      )}
      <p className="text-sm font-medium text-ink-soft">{title}</p>
      {description && <p className="max-w-md text-xs text-muted">{description}</p>}
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}
