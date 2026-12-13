import { PanelRightClose, PanelRightOpen } from 'lucide-react';
import { useState } from 'react';
import { NavLink } from 'react-router-dom';

import { Logo } from '../brand/Logo';
import { APP_ROUTES, SECTION_LABELS, type NavSection } from '../../routes';
import { cn } from '../../utils/cn';

const SECTION_ORDER: NavSection[] = ['overview', 'personal', 'research', 'intelligence', 'system'];

/** UI preference only. Not sensitive, so localStorage is acceptable here. */
const COLLAPSED_STORAGE_KEY = 'katia.ui.sidebarCollapsed';
const NAV_ID = 'sidebar-nav';

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(COLLAPSED_STORAGE_KEY) === '1';
  } catch {
    // Storage can be unavailable (privacy modes). Fall back to the expanded sidebar.
    return false;
  }
}

function writeCollapsed(value: boolean): void {
  try {
    window.localStorage.setItem(COLLAPSED_STORAGE_KEY, value ? '1' : '0');
  } catch {
    // Preference is not persisted when storage is unavailable; the toggle still works.
  }
}

export function Sidebar() {
  const [collapsed, setCollapsed] = useState<boolean>(readCollapsed);

  const toggleCollapsed = () => {
    const next = !collapsed;
    setCollapsed(next);
    writeCollapsed(next);
  };

  return (
    <aside
      className={cn(
        'flex h-full shrink-0 flex-col border-l border-line bg-surface transition-[width] duration-200',
        collapsed ? 'w-16' : 'w-56',
      )}
    >
      <div
        className={cn('flex items-center gap-3 py-4', collapsed ? 'justify-center px-2' : 'px-4')}
      >
        <Logo size={32} />
        {!collapsed && (
          <div className="min-w-0 leading-tight">
            <p className="text-sm font-semibold tracking-wider text-ink">KATIA</p>
            <p
              className="truncate text-xs text-muted"
              title="Plataforma de inteligencia de ciberseguridad"
            >
              Inteligencia de ciberseguridad
            </p>
          </div>
        )}
      </div>

      <div className={cn('flex pb-1', collapsed ? 'justify-center px-2' : 'justify-end px-3')}>
        <button
          type="button"
          onClick={toggleCollapsed}
          aria-label={collapsed ? 'Expandir menú lateral' : 'Contraer menú lateral'}
          aria-expanded={!collapsed}
          aria-controls={NAV_ID}
          title={collapsed ? 'Expandir menú lateral' : 'Contraer menú lateral'}
          className="flex h-8 w-8 items-center justify-center rounded-lg text-muted transition-colors duration-150 hover:bg-panel hover:text-ink focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-electric-soft"
        >
          {collapsed ? (
            <PanelRightOpen size={16} aria-hidden="true" />
          ) : (
            <PanelRightClose size={16} aria-hidden="true" />
          )}
        </button>
      </div>

      <nav
        id={NAV_ID}
        aria-label="Navegación principal"
        className={cn('flex-1 overflow-y-auto overflow-x-hidden pb-3', collapsed ? 'px-2' : 'px-3')}
      >
        {SECTION_ORDER.map((section, index) => {
          const items = APP_ROUTES.filter((route) => route.section === section);
          const heading = SECTION_LABELS[section];
          return (
            <div key={section} className="mb-3">
              {heading &&
                (collapsed ? (
                  <>
                    {index > 0 && (
                      <div aria-hidden="true" className="mx-2 mb-2 border-t border-line" />
                    )}
                    <p className="sr-only">{heading}</p>
                  </>
                ) : (
                  <p className="px-3 pb-1 pt-2 text-xs font-semibold uppercase tracking-wide text-muted">
                    {heading}
                  </p>
                ))}
              <ul className="flex flex-col gap-0.5">
                {items.map((route) => {
                  const Icon = route.icon;
                  return (
                    <li key={route.slug}>
                      <NavLink
                        to={route.path}
                        end={route.path === '/'}
                        title={collapsed ? route.label : undefined}
                        className={({ isActive }) =>
                          cn(
                            'group relative flex items-center gap-3 rounded-md py-1.5 text-sm transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-electric-soft',
                            collapsed ? 'justify-center px-0' : 'px-3',
                            isActive
                              ? 'bg-electric/15 font-medium text-ink ring-1 ring-inset ring-electric-soft/35'
                              : 'text-ink-soft hover:bg-panel hover:text-ink',
                          )
                        }
                      >
                        {({ isActive }) => (
                          <>
                            {isActive && (
                              <span
                                aria-hidden="true"
                                className="absolute right-0 top-1/2 h-5 w-0.5 -translate-y-1/2 rounded-full bg-gradient-to-b from-electric to-violet"
                              />
                            )}
                            <Icon
                              size={16}
                              aria-hidden="true"
                              className={
                                isActive
                                  ? 'shrink-0 text-electric-soft'
                                  : 'shrink-0 text-muted group-hover:text-ink-soft'
                              }
                            />
                            <span className={collapsed ? 'sr-only' : 'truncate'}>
                              {route.label}
                            </span>
                          </>
                        )}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      {!collapsed && (
        <div className="border-t border-line px-4 py-2 text-xs text-muted">
          v0.1.0 · Uso defensivo
        </div>
      )}
    </aside>
  );
}
