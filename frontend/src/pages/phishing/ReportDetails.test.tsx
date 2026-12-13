import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import type { PhishingReport } from '../../types/phishing';
import { ReportDetails } from './ReportDetails';

const report: PhishingReport = {
  result: {
    tool: 'phishing_analyze_text',
    summary: 'Se han detectado 2 indicadores heurísticos.',
    risk: 'high',
    verdict: 'suspicious_heuristic',
    indicators: [],
    evidence: [],
    sources: [],
    analyzed_at: '2026-12-13T10:00:00.000Z',
    limitations: ['Análisis local por reglas.'],
    recommendations: ['No abras los enlaces del mensaje.'],
  },
  input_kind: 'eml',
  input_sha256: 'ab'.repeat(32),
  input_bytes: 2048,
  links: [
    {
      url: 'https://login.evil.example.xyz/bbva',
      origin: 'html_anchor',
      host: 'login.evil.example.xyz',
      domain: 'example.xyz',
      visible_text: 'www.bbva.es',
    },
  ],
  domains: [{ domain: 'example.xyz', occurrences: 2 }],
  sender: null,
  auth: [
    { mechanism: 'spf', state: 'no_information', result: null, source: null },
    { mechanism: 'dmarc', state: 'fail', result: 'fail', source: 'Authentication-Results' },
  ],
  attachments: [],
};

describe('ReportDetails', () => {
  it('shows links and domains as text and never as clickable anchors', () => {
    const { container } = render(<ReportDetails report={report} />);
    expect(screen.getByText('https://login.evil.example.xyz/bbva')).toBeTruthy();
    expect(screen.getByText('Texto visible:', { exact: false })).toBeTruthy();
    expect(container.querySelectorAll('a[href]')).toHaveLength(0);
  });

  it('reports missing authentication as no information, never as a pass', () => {
    render(<ReportDetails report={report} />);
    expect(screen.getByText(/Sin información en el mensaje/)).toBeTruthy();
    expect(screen.getByText(/Fallido \(fail\)/)).toBeTruthy();
    expect(screen.queryByText(/Correcto \(pass\)/)).toBeNull();
  });

  it('labels the heuristic nature of the result', () => {
    render(<ReportDetails report={report} />);
    expect(screen.getByText('Sospechoso por heurística.', { exact: false })).toBeTruthy();
  });
});
