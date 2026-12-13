import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { dashboardApi } from '../../services/dashboard';
import type { DashboardSummary } from '../../types/dashboard';
import DashboardPage from './index';

const EMPTY_SUMMARY: DashboardSummary = {
  recentAnalyses: [],
  openCases: 0,
  vulnerabilityFindingsCount: 0,
  integrations: [],
  ai: { configured: false, providerName: null, status: 'no_provider' },
  recentActivity: [],
};

function renderDashboard() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('DashboardPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows a loading message while the summary is pending', () => {
    vi.spyOn(dashboardApi, 'summary').mockReturnValue(new Promise(() => {}));
    renderDashboard();
    expect(screen.getByText('Cargando panel…')).toBeTruthy();
  });

  it('shows an alert with a retry action when the summary fails', async () => {
    vi.spyOn(dashboardApi, 'summary').mockRejectedValue(new Error('fallo'));
    renderDashboard();
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('No se pudo cargar el panel');
    expect(screen.getByRole('button', { name: 'Reintentar' })).toBeTruthy();
  });

  it('shows empty states when nothing has been stored yet', async () => {
    vi.spyOn(dashboardApi, 'summary').mockResolvedValue(EMPTY_SUMMARY);
    renderDashboard();
    await waitFor(() => {
      expect(screen.getByText('Todavía no hay análisis guardados')).toBeTruthy();
    });
    expect(screen.getByText('Ninguna configurada')).toBeTruthy();
    expect(screen.getByText('Sin fuentes configuradas', { exact: false })).toBeTruthy();
  });

  it('keeps activity and integrations collapsed by default and lists the ten tools', async () => {
    vi.spyOn(dashboardApi, 'summary').mockResolvedValue(EMPTY_SUMMARY);
    renderDashboard();
    const activityToggle = await screen.findByRole('button', { name: /Actividad reciente/ });
    expect(activityToggle.getAttribute('aria-expanded')).toBe('false');
    expect(
      screen.getByRole('button', { name: /Integraciones/ }).getAttribute('aria-expanded'),
    ).toBe('false');
    expect(screen.getByRole('link', { name: /Enlaces y QR/ })).toBeTruthy();
    expect(screen.getByRole('link', { name: /Auditoría web/ })).toBeTruthy();
  });
});
