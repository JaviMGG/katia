import { ChevronDown } from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';

import { cn } from '../../utils/cn';

export interface DetailsDisclosureProps {
  /** Technical content: hashes, raw headers, paths, JSON. */
  children: ReactNode;
  /** Text of the button while collapsed. */
  label?: string;
  /** Text of the button while expanded. */
  hideLabel?: string;
  defaultOpen?: boolean;
  className?: string;
}

/** Hides technical data behind a "Ver detalles" button (aria-expanded, aria-controls). */
export function DetailsDisclosure({
  children,
  label = 'Ver detalles',
  hideLabel = 'Ocultar detalles',
  defaultOpen = false,
  className,
}: DetailsDisclosureProps) {
  const contentId = useId();
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className={cn('min-w-0', className)}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={contentId}
        onClick={() => setOpen((value) => !value)}
        className="inline-flex items-center gap-1 rounded text-xs font-medium text-electric-soft hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-electric-soft"
      >
        <ChevronDown
          size={14}
          aria-hidden="true"
          className={cn('transition-transform duration-150', open && 'rotate-180')}
        />
        {open ? hideLabel : label}
      </button>
      <div
        id={contentId}
        hidden={!open}
        className="mt-2 min-w-0 break-words rounded-md border border-line bg-surface/60 p-3 text-xs text-ink-soft"
      >
        {children}
      </div>
    </div>
  );
}
