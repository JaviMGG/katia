import { Check, Palette } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { usePaletteStore } from '../../stores/palette';
import { cn } from '../../utils/cn';
import { findPalette, PALETTE_GROUPS, PALETTES, type PaletteDef } from '../../utils/palettes';

function PaletteCard({
  palette,
  active,
  onSelect,
}: {
  palette: PaletteDef;
  active: boolean;
  onSelect: () => void;
}) {
  const { tokens } = palette;
  return (
    <button
      type="button"
      aria-pressed={active}
      aria-label={`Usar paleta ${palette.name}`}
      onClick={onSelect}
      className={cn(
        'group relative overflow-hidden rounded-xl border bg-panel p-3 text-left transition-all duration-200',
        active
          ? 'border-electric ring-2 ring-electric/30'
          : 'border-line hover:border-line-strong hover:bg-panel-raised/50',
      )}
    >
      <div
        className="relative h-14 overflow-hidden rounded-lg border border-line p-1.5 transition-transform duration-200 group-hover:scale-[1.02]"
        style={{ backgroundColor: tokens.canvas }}
      >
        <div className="flex h-full gap-1.5">
          <div
            className="flex w-1/4 flex-col gap-1 rounded-md p-1"
            style={{ backgroundColor: tokens.surface }}
          >
            <span
              className="h-1 w-full rounded-full"
              style={{ backgroundColor: tokens.electric }}
            />
            <span
              className="h-1 w-2/3 rounded-full opacity-60"
              style={{ backgroundColor: tokens.violet }}
            />
            <span
              className="h-1 w-1/2 rounded-full opacity-30"
              style={{ backgroundColor: tokens.violet }}
            />
          </div>
          <div
            className="flex flex-1 flex-col gap-1 rounded-md p-1.5"
            style={{ backgroundColor: tokens.panel }}
          >
            <span
              className="h-1.5 w-1/3 rounded-full"
              style={{ backgroundColor: tokens.electric }}
            />
            <span
              className="h-1 w-4/5 rounded-full opacity-50"
              style={{ backgroundColor: tokens['ink-soft'] }}
            />
            <span
              className="h-1 w-3/5 rounded-full opacity-30"
              style={{ backgroundColor: tokens['ink-soft'] }}
            />
            <span
              className="mt-auto h-2.5 w-8 rounded-sm"
              style={{ backgroundColor: tokens.electric }}
            />
          </div>
        </div>
        <span
          className={cn(
            'absolute right-1.5 top-1.5 flex h-5 w-5 items-center justify-center rounded-full shadow transition-all duration-200',
            active ? 'scale-100 opacity-100' : 'scale-50 opacity-0',
          )}
          style={{ backgroundColor: tokens.electric, color: tokens.canvas }}
        >
          <Check size={12} aria-hidden="true" />
        </span>
      </div>
      <div className="mt-2.5 flex items-center gap-2">
        <span
          className="h-3 w-3 shrink-0 rounded-full border border-line-strong"
          style={{ backgroundColor: palette.swatch }}
        />
        <p className="truncate text-sm font-medium text-ink">{palette.name}</p>
      </div>
      {palette.description && (
        <p className="mt-0.5 text-[11px] leading-snug text-muted">{palette.description}</p>
      )}
    </button>
  );
}

export function PaletteGrid({ compact = false }: { compact?: boolean }) {
  const selected = usePaletteStore((state) => state.palette);
  const setPalette = usePaletteStore((state) => state.setPalette);

  return (
    <div className="space-y-4">
      {PALETTE_GROUPS.map((group) => {
        const items = PALETTES.filter((palette) => palette.group === group.id);
        if (items.length === 0) {
          return null;
        }
        return (
          <div key={group.id}>
            <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
              {group.label}
            </p>
            <div
              className={cn('grid gap-2.5', compact ? 'grid-cols-2' : 'grid-cols-2 sm:grid-cols-3')}
            >
              {items.map((palette) => (
                <PaletteCard
                  key={palette.id}
                  palette={palette}
                  active={selected === palette.id}
                  onSelect={() => setPalette(palette.id)}
                />
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function PaletteSwitcher() {
  const selected = usePaletteStore((state) => state.palette);
  const setPalette = usePaletteStore((state) => state.setPalette);
  const current = findPalette(selected);
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (!containerRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open]);

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-label="Cambiar paleta de colores"
        aria-haspopup="dialog"
        aria-expanded={open}
        title="Cambiar paleta de colores"
        className="flex h-7 max-w-[12rem] items-center gap-1.5 rounded-lg border border-line-strong bg-panel-raised px-2.5 text-xs font-medium text-ink-soft transition-colors duration-150 hover:border-electric-soft hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-electric-soft"
      >
        <span className="flex h-4 w-4 shrink-0 items-center justify-center">
          <span
            aria-hidden="true"
            className="h-3 w-3 rounded-full border border-black/20"
            style={{ backgroundColor: current.swatch }}
          />
        </span>
        <span className="truncate">{current.name}</span>
        <Palette size={14} aria-hidden="true" className="shrink-0 opacity-50" />
      </button>
      {open && (
        <div
          role="dialog"
          aria-label="Paletas de color"
          className="absolute right-0 top-full z-50 mt-2 max-h-[70vh] w-60 overflow-y-auto rounded-xl border border-line bg-panel p-2 shadow-2xl"
        >
          <div className="flex flex-col gap-2">
            {PALETTE_GROUPS.map((group) => {
              const items = PALETTES.filter((palette) => palette.group === group.id);
              if (items.length === 0) {
                return null;
              }
              return (
                <div key={group.id}>
                  <p className="px-2 pb-1 text-xs font-semibold uppercase tracking-wide text-muted">
                    {group.label}
                  </p>
                  <div className="flex flex-col gap-0.5">
                    {items.map((palette) => (
                      <button
                        key={palette.id}
                        type="button"
                        aria-label={`Usar paleta ${palette.name}`}
                        onClick={() => {
                          setPalette(palette.id);
                          setOpen(false);
                        }}
                        className="flex items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm text-ink-soft transition-colors duration-150 hover:bg-panel-raised hover:text-ink"
                      >
                        <span
                          aria-hidden="true"
                          className="h-3 w-3 shrink-0 rounded-full border border-black/20"
                          style={{ backgroundColor: palette.swatch }}
                        />
                        <span className="flex-1 truncate">{palette.name}</span>
                        {selected === palette.id && (
                          <Check size={14} aria-hidden="true" className="text-electric-soft" />
                        )}
                      </button>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
