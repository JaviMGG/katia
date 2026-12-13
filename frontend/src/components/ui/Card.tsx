import type { ReactNode } from 'react';

import { cn } from '../../utils/cn';

export interface CardProps {
  title?: string;
  description?: string;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  /** Element id of the heading, for aria-labelledby. */
  headingId?: string;
}

export function Card({ title, description, actions, children, className, headingId }: CardProps) {
  return (
    <section
      aria-labelledby={title && headingId ? headingId : undefined}
      className={cn('rounded-lg border border-line bg-panel/80 p-4', className)}
    >
      {(title || actions) && (
        <header className="mb-3 flex items-start justify-between gap-3">
          <div className="min-w-0">
            {title && (
              <h2 id={headingId} className="text-section font-semibold text-ink">
                {title}
              </h2>
            )}
            {description && <p className="mt-0.5 text-xs text-muted">{description}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}
