import { ChevronDown } from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';

import { cn } from '../../utils/cn';

export interface SectionProps {
  /** Section title (15px semibold). */
  title: string;
  /** Optional one-line description under the title. */
  description?: string;
  /** Short text in the header (for example a count). Stays visible when collapsed. */
  meta?: ReactNode;
  /** Set to false for an always-open section with no toggle. Default true. */
  collapsible?: boolean;
  /**
   * Initial state of a collapsible section. Default true. Pass false for secondary content.
   * The state is local to the component and is not persisted.
   */
  defaultOpen?: boolean;
  /** Element id of the heading, for aria-labelledby. */
  headingId?: string;
  className?: string;
  children?: ReactNode;
}

/**
 * Titled block of a page. Collapsible by default: the header is a button with aria-expanded.
 * Use defaultOpen={false} for secondary content such as technical details or history.
 */
export function Section({
  title,
  description,
  meta,
  collapsible = true,
  defaultOpen = true,
  headingId,
  className,
  children,
}: SectionProps) {
  const reactId = useId();
  const contentId = `${reactId}-content`;
  const [open, setOpen] = useState(defaultOpen);

  const titleBlock = (
    <span className="min-w-0 text-left">
      <span className="block text-section font-semibold text-ink">{title}</span>
      {description && <span className="block text-xs text-muted">{description}</span>}
    </span>
  );

  if (!collapsible) {
    return (
      <section
        aria-labelledby={headingId}
        className={cn('rounded-lg border border-line bg-panel/80 p-4', className)}
      >
        <header className="mb-3 flex items-start justify-between gap-3">
          <h2 id={headingId}>{titleBlock}</h2>
          {meta && <div className="shrink-0 text-xs text-muted">{meta}</div>}
        </header>
        {children}
      </section>
    );
  }

  return (
    <section
      aria-labelledby={headingId}
      className={cn('rounded-lg border border-line bg-panel/80', className)}
    >
      <h2 id={headingId}>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={contentId}
          onClick={() => setOpen((value) => !value)}
          className="flex w-full items-center justify-between gap-3 rounded-lg px-4 py-3 hover:bg-panel-raised/40 focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-electric-soft"
        >
          {titleBlock}
          <span className="flex shrink-0 items-center gap-2 text-xs text-muted">
            {meta}
            <ChevronDown
              size={16}
              aria-hidden="true"
              className={cn('transition-transform duration-150', open && 'rotate-180')}
            />
          </span>
        </button>
      </h2>
      <div id={contentId} hidden={!open} className="border-t border-line px-4 py-3">
        {children}
      </div>
    </section>
  );
}
