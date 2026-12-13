import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { VerdictBadge } from '../result/VerdictBadge';
import type { Verdict } from '../../types/result';
import { DataList } from './DataList';
import { DetailsDisclosure } from './DetailsDisclosure';
import { Section } from './Section';

describe('Section', () => {
  it('is closed when defaultOpen is false and toggles aria-expanded', () => {
    render(
      <Section title="Evidencias" defaultOpen={false}>
        <p>Contenido interno</p>
      </Section>,
    );
    const toggle = screen.getByRole('button', { name: /Evidencias/ });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(screen.getByText('Contenido interno').closest('[hidden]')).not.toBeNull();

    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('Contenido interno').closest('[hidden]')).toBeNull();
  });

  it('is open by default and has no toggle when not collapsible', () => {
    const { unmount } = render(
      <Section title="Abierta">
        <p>Visible</p>
      </Section>,
    );
    expect(screen.getByRole('button', { name: /Abierta/ }).getAttribute('aria-expanded')).toBe(
      'true',
    );
    unmount();

    render(
      <Section title="Fija" collapsible={false}>
        <p>Siempre</p>
      </Section>,
    );
    expect(screen.queryByRole('button', { name: /Fija/ })).toBeNull();
    expect(screen.getByText('Siempre')).toBeTruthy();
  });
});

describe('DetailsDisclosure', () => {
  it('reveals technical content through the "Ver detalles" button', () => {
    render(
      <DetailsDisclosure>
        <code>sha256:abc</code>
      </DetailsDisclosure>,
    );
    const button = screen.getByRole('button', { name: 'Ver detalles' });
    expect(button.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(button);
    expect(
      screen.getByRole('button', { name: 'Ocultar detalles' }).getAttribute('aria-expanded'),
    ).toBe('true');
  });
});

describe('DataList', () => {
  it('keeps the full text in the title attribute for truncated rows', () => {
    const long = 'https://ejemplo.invalido/ruta/muy/larga/que-no-cabe';
    render(<DataList label="Historial" items={[{ id: '1', title: long, meta: 'Hoy' }]} />);
    expect(screen.getByText(long).getAttribute('title')).toBe(long);
    expect(screen.getByText('Hoy')).toBeTruthy();
  });

  it('renders the empty text when there are no items', () => {
    render(<DataList label="Vacío" items={[]} emptyText="Nada que mostrar" />);
    expect(screen.getByText('Nada que mostrar')).toBeTruthy();
  });
});

describe('VerdictBadge', () => {
  it('shows five distinct short labels with the full label in the tooltip', () => {
    const verdicts: Verdict[] = [
      'malicious_confirmed',
      'suspicious_heuristic',
      'no_known_detections',
      'not_analyzed',
      'unknown',
    ];
    const shorts = new Set<string>();
    for (const verdict of verdicts) {
      const { container, unmount } = render(<VerdictBadge verdict={verdict} />);
      const badge = container.querySelector('span[title]');
      expect(badge).not.toBeNull();
      shorts.add(badge?.textContent ?? '');
      unmount();
    }
    expect(shorts.size).toBe(5);
  });
});
