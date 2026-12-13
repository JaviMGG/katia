import { describe, expect, it } from 'vitest';

import { dataAgeLabel, exportFileName } from './format';

describe('dataAgeLabel', () => {
  const now = new Date('2026-12-13T12:00:00.000Z');

  it('states the age of cached data in hours instead of presenting it as current', () => {
    const label = dataAgeLabel('2026-12-13T06:00:00.000Z', now);
    expect(label).toContain('hace');
    expect(label).toContain('6');
  });

  it('handles missing and invalid timestamps explicitly', () => {
    expect(dataAgeLabel(null, now)).toBe('sin fecha de obtención');
    expect(dataAgeLabel('no es una fecha', now)).toBe('fecha no válida');
  });
});

describe('exportFileName', () => {
  it('removes characters that are unsafe in file names', () => {
    const name = exportFileName(
      'https://ejemplo.es/../x?y=1',
      'csv',
      new Date('2026-12-13T12:00:00Z'),
    );
    expect(name).not.toMatch(/[/:?=]/);
    expect(name.endsWith('.csv')).toBe(true);
  });
});
