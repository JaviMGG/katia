import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { CheckPreview } from '../../types/exposure';
import { PreviewPanel } from './PreviewPanel';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

const preview: CheckPreview = {
  preview_id: 'preview-1',
  kind: 'email',
  target_display: 'a***@example.com',
  provider_label: 'Have I Been Pwned (API v3)',
  destination: 'Have I Been Pwned (API v3) (haveibeenpwned.com), HTTPS',
  fields: [
    {
      name: 'correo',
      value: 'ana@example.com',
      purpose: 'Buscar listados de filtraciones de esta cuenta',
    },
  ],
  offline: false,
  notes: ['Al confirmar se transmitirán exactamente los datos indicados.'],
  expires_at: '2030-01-01T00:00:00.000Z',
};

function renderPanel(onDone = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { mutations: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <PreviewPanel preview={preview} onDone={onDone} onReport={vi.fn()} />
    </QueryClientProvider>,
  );
  return onDone;
}

describe('PreviewPanel', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('shows the destination and the exact value that would be sent before any confirmation', () => {
    renderPanel();
    expect(screen.getByText(preview.destination)).toBeTruthy();
    expect(screen.getByText(/ana@example\.com/)).toBeTruthy();
    expect(invokeMock).not.toHaveBeenCalled();
  });

  it('cancelling discards the preview through the backend and closes the panel', async () => {
    invokeMock.mockResolvedValue(undefined);
    const onDone = renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Cancelar' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(invokeMock).toHaveBeenCalledWith('exposure_cancel_check', { previewId: 'preview-1' });
  });

  it('confirming runs the previewed check by id only', async () => {
    invokeMock.mockResolvedValue({ check: {}, result: {}, new_alerts: [] });
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Confirmar y comprobar' }));
    await waitFor(() =>
      expect(invokeMock).toHaveBeenCalledWith('exposure_run_check', { previewId: 'preview-1' }),
    );
  });
});
