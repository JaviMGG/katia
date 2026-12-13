// Link & QR inspector service. Calls the commands registered for the `link` area.
// These commands are not yet in the shared CommandMap (services/tauri.ts), so they are invoked
// here with the same error mapping as `command()`. Move them into CommandMap when it is updated.

import { invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type { LinkRecord } from '../types/link';
import { KatiaCommandError } from './tauri';

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function callLink<T>(name: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(name, args);
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}

/** Analyzes a URL. `remote` follows redirects with headers only; it makes network requests. */
export function inspectLink(url: string, remote: boolean): Promise<LinkRecord> {
  return callLink<LinkRecord>('link_inspect', { url, remote });
}

/** Reads QR codes from a granted image token (see `pick_file`). Payloads are never opened. */
export function readQrCode(token: string): Promise<LinkRecord> {
  return callLink<LinkRecord>('link_qr_read', { token });
}

/** Most recent link and QR analyses, newest first. */
export function listLinkHistory(limit?: number): Promise<LinkRecord[]> {
  return callLink<LinkRecord[]>('link_history', { limit });
}
