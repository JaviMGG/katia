import { beforeEach, describe, expect, it, vi } from 'vitest';

const invokeMock = vi.hoisted(() => vi.fn());

vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import { KatiaCommandError } from './tauri';
import { getFileAnalysis, inspectFile, listFileAnalyses } from './file';

describe('file service', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('sends the grant token, never a path', async () => {
    invokeMock.mockResolvedValue({ result: {} });
    await inspectFile('token-123');
    expect(invokeMock).toHaveBeenCalledWith('file_inspect', { token: 'token-123' });
  });

  it('passes the optional limit to the history command', async () => {
    invokeMock.mockResolvedValue([]);
    await listFileAnalyses(20);
    expect(invokeMock).toHaveBeenCalledWith('file_list_analyses', { limit: 20 });
  });

  it('maps backend errors to KatiaCommandError with the stable code', async () => {
    invokeMock.mockRejectedValue({
      code: 'not_found',
      message: 'no encontrado: concesión de archivo',
    });
    const error = await getFileAnalysis('x').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(KatiaCommandError);
    expect((error as KatiaCommandError).code).toBe('not_found');
  });

  it('maps unknown failures to a generic error', async () => {
    invokeMock.mockRejectedValue('boom');
    const error = await inspectFile('t').catch((e: unknown) => e);
    expect((error as KatiaCommandError).code).toBe('unknown');
  });
});
