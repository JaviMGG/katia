import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { PrivacyFinding } from '../../types/privacy';
import { FindingsTable } from './FindingsTable';

const gpsFinding: PrivacyFinding = {
  id: 'f1',
  group: 'gps',
  field: 'GPSLatitude/GPSLongitude (decimal)',
  value: '41.400000, 2.166667',
  masked_value: '** (oculto)',
  location: 'JPEG APP1 EXIF (segmento #2)',
  confidence: 'confirmed',
  severity: 'high',
  pattern: null,
};

const emailFinding: PrivacyFinding = {
  id: 'f2',
  group: 'email',
  field: 'Artist',
  value: 'juan.perez@ejemplo.com',
  masked_value: 'j***@e***.com',
  location: 'JPEG APP1 EXIF (segmento #2)',
  confidence: 'heuristic',
  severity: 'medium',
  pattern: 'email',
};

describe('FindingsTable', () => {
  it('shows masked values by default and reveals one value on request', () => {
    render(<FindingsTable findings={[gpsFinding, emailFinding]} />);

    expect(screen.getByText('** (oculto)')).toBeTruthy();
    expect(screen.getByText('j***@e***.com')).toBeTruthy();
    expect(screen.queryByText('41.400000, 2.166667')).toBeNull();
    expect(screen.queryByText('juan.perez@ejemplo.com')).toBeNull();

    fireEvent.click(
      screen.getByRole('button', { name: 'Mostrar valor de GPSLatitude/GPSLongitude (decimal)' }),
    );
    expect(screen.getByText('41.400000, 2.166667')).toBeTruthy();
    expect(screen.queryByText('juan.perez@ejemplo.com')).toBeNull();
  });

  it('reveals all values at once and labels heuristic patterns', () => {
    render(<FindingsTable findings={[gpsFinding, emailFinding]} />);

    fireEvent.click(screen.getByRole('button', { name: 'Mostrar valores' }));
    expect(screen.getByText('juan.perez@ejemplo.com')).toBeTruthy();
    expect(screen.getByText('Patrón: email')).toBeTruthy();
    expect(screen.getByText('Heurística')).toBeTruthy();
    expect(screen.getByText('Confirmado')).toBeTruthy();
  });

  it('explains when nothing was found without implying safety', () => {
    render(<FindingsTable findings={[]} />);
    expect(screen.getByText('Sin datos encontrados')).toBeTruthy();
    expect(screen.getByText(/no garantiza que el archivo no contenga/)).toBeTruthy();
  });
});
