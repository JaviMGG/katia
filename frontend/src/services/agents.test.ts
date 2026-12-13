import { beforeEach, describe, expect, it, vi } from 'vitest';

const invokeMock = vi.hoisted(() => vi.fn());

vi.mock('@tauri-apps/api/core', () => {
  class ChannelDouble {
    onmessage: ((value: unknown) => void) | undefined;
  }
  return { invoke: invokeMock, Channel: ChannelDouble };
});

import { agentsApi } from './agents';
import { KatiaCommandError } from './tauri';

describe('agents service', () => {
  beforeEach(() => {
    invokeMock.mockReset();
  });

  it('sends the run input unchanged and a channel for live steps', async () => {
    invokeMock.mockResolvedValue({ run_id: 'r1' });
    const input = {
      request: 'Revisa el archivo',
      roles: ['privacy_analyst' as const],
      file_tokens: ['token-1'],
      granted_permissions: ['modify_data' as const],
      confirmed_tools: [],
      allow_remote_provider: false,
    };
    const onEvent = vi.fn();
    await agentsApi.startRun(input, onEvent);

    expect(invokeMock).toHaveBeenCalledWith('agents_start_run', {
      input,
      onEvent: expect.objectContaining({ onmessage: expect.any(Function) }),
    });
    const [, args] = invokeMock.mock.calls[0] as [
      string,
      { onEvent: { onmessage: (v: unknown) => void } },
    ];
    args.onEvent.onmessage({ type: 'run_finished', run_id: 'r1', status: 'completed' });
    expect(onEvent).toHaveBeenCalledWith({
      type: 'run_finished',
      run_id: 'r1',
      status: 'completed',
    });
  });

  it('cancels by run id with the Rust parameter name in camelCase', async () => {
    invokeMock.mockResolvedValue(true);
    await expect(agentsApi.cancelRun('abc')).resolves.toBe(true);
    expect(invokeMock).toHaveBeenCalledWith('agents_cancel_run', { runId: 'abc' });
  });

  it('turns backend errors into KatiaCommandError with their code', async () => {
    invokeMock.mockRejectedValue({ code: 'permission_denied', message: 'no permitido' });
    const error = await agentsApi.getRun('x').catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(KatiaCommandError);
    expect((error as KatiaCommandError).code).toBe('permission_denied');
  });
});
