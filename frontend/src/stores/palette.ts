import { create } from 'zustand';

import { DEFAULT_PALETTE_ID, findPalette, isPaletteId, type PaletteId } from '../utils/palettes';

const STORAGE_KEY = 'katia.ui.palette';

function readPalette(): PaletteId {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored && isPaletteId(stored)) {
      return stored;
    }
  } catch {
    // Storage can be unavailable; fall back to the default palette.
  }
  return DEFAULT_PALETTE_ID;
}

function applyPalette(id: PaletteId): void {
  if (typeof document === 'undefined') {
    return;
  }
  const palette = findPalette(id);
  const { tokens } = palette;
  const root = document.documentElement;
  for (const [token, value] of Object.entries(tokens)) {
    root.style.setProperty(`--color-${token}`, value);
  }
  root.style.colorScheme = palette.scheme ?? 'dark';
  root.dataset.palette = id;
}

const initialPalette = readPalette();
applyPalette(initialPalette);

interface PaletteState {
  palette: PaletteId;
  setPalette: (palette: PaletteId) => void;
}

export const usePaletteStore = create<PaletteState>((set) => ({
  palette: initialPalette,
  setPalette: (palette) => {
    applyPalette(palette);
    try {
      window.localStorage.setItem(STORAGE_KEY, palette);
    } catch {
      // Preference is not persisted when storage is unavailable; the palette still changes.
    }
    set({ palette });
  },
}));

export { applyPalette };
