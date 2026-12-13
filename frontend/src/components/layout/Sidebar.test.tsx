import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { Sidebar } from './Sidebar';

const STORAGE_KEY = 'katia.ui.sidebarCollapsed';

function renderSidebar() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Sidebar />
    </MemoryRouter>,
  );
}

describe('Sidebar collapse', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  afterEach(() => {
    window.localStorage.clear();
  });

  it('toggles between expanded and collapsed and persists the preference', () => {
    renderSidebar();
    const toggle = screen.getByRole('button', { name: 'Contraer menú lateral' });
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('Seguridad personal')).toBeTruthy();

    fireEvent.click(toggle);

    const expandToggle = screen.getByRole('button', { name: 'Expandir menú lateral' });
    expect(expandToggle.getAttribute('aria-expanded')).toBe('false');
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('1');
    // Links keep their accessible names when labels are visually hidden.
    expect(screen.getByRole('link', { name: 'Ajustes' })).toBeTruthy();

    fireEvent.click(expandToggle);
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe('0');
    expect(screen.getByRole('button', { name: 'Contraer menú lateral' })).toBeTruthy();
  });

  it('starts collapsed when the stored preference says so', () => {
    window.localStorage.setItem(STORAGE_KEY, '1');
    renderSidebar();
    expect(
      screen.getByRole('button', { name: 'Expandir menú lateral' }).getAttribute('aria-expanded'),
    ).toBe('false');
  });
});
