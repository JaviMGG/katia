import { describe, expect, it } from 'vitest';

import {
  CHECK_STATUS_LABELS,
  CHECK_STATUS_TONES,
  isPlausibleDomain,
  normalizeDomainInput,
} from './labels';

describe('web audit labels', () => {
  it('normalizes domain input', () => {
    expect(normalizeDomainInput('  Example.COM. ')).toBe('example.com');
  });

  it('accepts public names and rejects URLs, IP literals and single labels', () => {
    expect(isPlausibleDomain('example.com')).toBe(true);
    expect(isPlausibleDomain('a-b.example.org')).toBe(true);
    expect(isPlausibleDomain('https://example.com')).toBe(false);
    expect(isPlausibleDomain('10.0.0.1')).toBe(false);
    expect(isPlausibleDomain('localhost')).toBe(false);
  });

  it('gives every check status a label and a tone; error is never shown as a pass', () => {
    for (const status of ['pass', 'warning', 'fail', 'info', 'error'] as const) {
      expect(CHECK_STATUS_LABELS[status]).toBeTruthy();
      expect(CHECK_STATUS_TONES[status]).toBeTruthy();
    }
    expect(CHECK_STATUS_LABELS.error).not.toBe(CHECK_STATUS_LABELS.pass);
    expect(CHECK_STATUS_TONES.error).not.toBe(CHECK_STATUS_TONES.pass);
  });
});
