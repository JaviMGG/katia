import type { ReactNode } from 'react';

export interface PageHeaderProps {
  /** Page title. Rendered as the only h1 of the page. */
  title: string;
  /** One short line explaining what the page is for. */
  description?: string;
  /** Optional single primary action, aligned right. */
  action?: ReactNode;
}

export function PageHeader({ title, description, action }: PageHeaderProps) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-title font-semibold tracking-tight text-ink">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm text-muted">{description}</p>}
      </div>
      {action && <div className="flex shrink-0 items-center gap-2">{action}</div>}
    </header>
  );
}
