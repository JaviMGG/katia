import { describe, expect, it } from 'vitest';

import { parseAnalysisResult } from './attachments';

const VALID = {
  tool: 'link_inspect',
  summary: 'Resumen',
  risk: 'medium',
  verdict: 'suspicious_heuristic',
  indicators: [],
  evidence: [],
  sources: [],
  analyzed_at: '2026-01-01T00:00:00.000Z',
  limitations: [],
  recommendations: [],
};

describe('parseAnalysisResult', () => {
  it('accepts a result with the AnalysisResult shape', () => {
    const parsed = parseAnalysisResult(JSON.stringify(VALID));
    expect(parsed.ok).toBe(true);
  });

  it('rejects invalid JSON', () => {
    const parsed = parseAnalysisResult('{no json');
    expect(parsed.ok).toBe(false);
  });

  it('rejects an unknown verdict instead of collapsing it', () => {
    const parsed = parseAnalysisResult(JSON.stringify({ ...VALID, verdict: 'safe' }));
    expect(parsed.ok).toBe(false);
  });

  it('rejects objects missing required arrays', () => {
    const withoutIndicators: Record<string, unknown> = { ...VALID };
    delete withoutIndicators.indicators;
    expect(parseAnalysisResult(JSON.stringify(withoutIndicators)).ok).toBe(false);
  });
});
