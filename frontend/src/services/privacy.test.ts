import { beforeEach, describe, expect, it, vi } from 'vitest';

const invokeMock = vi.hoisted(() => vi.fn());

vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import { KatiaCommandError } from './tauri';
import { analyzePrivacy, exportCleanCopy } from './privacy';

describe('privacy service', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('sends the grant token, never a path', async () => {
    invokeMock.mockResolvedValue({ result: {} });
    await analyzePrivacy('token-123');
    expect(invokeMock).toHaveBeenCalledWith('privacy_analyze', { token: 'token-123' });
  });

  it('sends the previewed hash with snake_case keys matching the Rust parameters', async () => {
    invokeMock.mockResolvedValue({});
    const hash = 'a'.repeat(64);
    await exportCleanCopy('token-123', hash);
    expect(invokeMock).toHaveBeenCalledWith('privacy_export_clean', {
      token: 'token-123',
      expected_sha256: hash,
    });
  });

  it('maps backend errors to KatiaCommandError', async () => {
    invokeMock.mockRejectedValue({ code: 'cancelled', message: 'operación cancelada' });
    await expect(exportCleanCopy('t', 'a'.repeat(64))).rejects.toBeInstanceOf(KatiaCommandError);
  });
});
