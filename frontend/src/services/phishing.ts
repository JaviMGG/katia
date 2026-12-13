import { invoke } from '@tauri-apps/api/core';

import type { KatiaErrorPayload } from '../types/app';
import type { PhishingHistoryItem, PhishingReport, PhishingTextKind } from '../types/phishing';
import { KatiaCommandError } from './tauri';

// The phishing commands are not in CommandMap (services/tauri.ts belongs to the foundation).
// Once the integrator adds them there, these wrappers can be replaced by `command()`.

function isErrorPayload(value: unknown): value is KatiaErrorPayload {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as { code?: unknown }).code === 'string' &&
    typeof (value as { message?: unknown }).message === 'string'
  );
}

async function invokePhishing<T>(name: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(name, args);
  } catch (error: unknown) {
    if (isErrorPayload(error)) {
      throw new KatiaCommandError(error);
    }
    throw new KatiaCommandError({ code: 'unknown', message: 'Error desconocido del backend' });
  }
}

/** Analyzes pasted text, an SMS, a conversation, URLs or raw headers. */
export function analyzePhishingText(
  kind: PhishingTextKind,
  content: string,
): Promise<PhishingReport> {
  return invokePhishing<PhishingReport>('analyze_phishing_text', { kind, content });
}

/** Analyzes an EML message from a grant token returned by `pick_file`. */
export function analyzePhishingFile(token: string): Promise<PhishingReport> {
  return invokePhishing<PhishingReport>('analyze_phishing_file', { token });
}

export function listPhishingHistory(limit?: number): Promise<PhishingHistoryItem[]> {
  return invokePhishing<PhishingHistoryItem[]>('list_phishing_history', { limit });
}

export function getPhishingAnalysis(id: string): Promise<PhishingReport> {
  return invokePhishing<PhishingReport>('get_phishing_analysis', { id });
}

/** Largest pasted text accepted by the backend, in bytes. Mirrors `MAX_PASTED_BYTES`. */
export const MAX_PASTED_BYTES = 512 * 1024;
