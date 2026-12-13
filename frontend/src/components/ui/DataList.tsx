import type { ReactNode } from 'react';

import { cn } from '../../utils/cn';

export interface DataListItem {
  id: string;
  /** Main line. Truncated with a title tooltip. */
  title: string;
  /** Secondary line, muted and truncated. */
  subtitle?: string;
  /** Short meta (date, count). Wraps below the title on narrow widths. */
  meta?: string;
  /** Badges or a single button, aligned right. */
  trailing?: ReactNode;
}

export interface DataListProps {
  items: DataListItem[];
  /** Accessible name of the list. */
  label: string;
  /** Shown when there are no items. Omit to render nothing. */
  emptyText?: string;
  className?: string;
}

/**
 * Dense list rows that replace wide tables. Long text is truncated (full text in title),
 * and rows wrap on narrow widths instead of scrolling sideways.
 */
export function DataList({ items, label, emptyText, className }: DataListProps) {
  if (items.length === 0) {
    return emptyText ? <p className="text-xs text-muted">{emptyText}</p> : null;
  }
  return (
    <ul
      aria-label={label}
      className={cn(
        'divide-y divide-line overflow-hidden rounded-lg border border-line',
        className,
      )}
    >
      {items.map((item) => (
        <li key={item.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm">
          <div className="min-w-0 flex-[1_1_12rem]">
            <p className="truncate text-ink" title={item.title}>
              {item.title}
            </p>
            {item.subtitle && (
              <p className="truncate text-xs text-muted" title={item.subtitle}>
                {item.subtitle}
              </p>
            )}
          </div>
          {item.meta && (
            <span className="shrink-0 whitespace-nowrap text-xs text-muted">{item.meta}</span>
          )}
          {item.trailing && <div className="flex shrink-0 items-center gap-2">{item.trailing}</div>}
        </li>
      ))}
    </ul>
  );
}
