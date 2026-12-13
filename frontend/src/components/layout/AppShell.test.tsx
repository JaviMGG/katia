import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it } from 'vitest';

import { AppShell } from './AppShell';

describe('AppShell', () => {
  it('renders the sidebar sections, navigation items and page outlet', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <Routes>
          <Route element={<AppShell />}>
            <Route index element={<p>Contenido de prueba</p>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.getAllByText('KATIA').length).toBeGreaterThan(0);
    expect(screen.getByText('Seguridad personal')).toBeTruthy();
    expect(screen.getByText('Investigación de seguridad')).toBeTruthy();
    expect(screen.getByText('Inteligencia')).toBeTruthy();
    expect(screen.getByText('Sistema')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Enlaces y QR' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Ajustes' })).toBeTruthy();
    expect(screen.getByText('Contenido de prueba')).toBeTruthy();
  });
});
