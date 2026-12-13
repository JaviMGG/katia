import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { usePaletteStore } from '../../stores/palette';
import { PaletteSwitcher } from './PalettePicker';

const STORAGE_KEY = 'katia.ui.palette';

describe('PaletteSwitcher', () => {
  beforeEach(() => {
    usePaletteStore.getState().setPalette('violet');
    window.localStorage.clear();
  });

  afterEach(() => {
    usePaletteStore.getState().setPalette('katia-light');
    window.localStorage.clear();
  });

  it('applies and persists the selected palette', () => {
    render(<PaletteSwitcher />);

    fireEvent.click(screen.getByRole('button', { name: 'Cambiar paleta de colores' }));
    expect(screen.getByRole('dialog', { name: 'Paletas de color' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Usar paleta KATIA' }));

    expect(document.documentElement.dataset.palette).toBe('katia-light');
    expect(document.documentElement.style.getPropertyValue('--color-electric')).toBe('#d63a26');
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('katia-light');
  });
});
