import {
  Activity,
  Bot,
  Bug,
  Cable,
  FileSearch,
  Globe,
  History,
  LayoutDashboard,
  Link2,
  MailWarning,
  Package,
  Radar,
  Settings,
  ShieldCheck,
  Siren,
  Workflow,
  Eye,
  Info,
  type LucideIcon,
} from 'lucide-react';
import type { ComponentType } from 'react';

import AboutPage from './pages/about';
import AgentsPage from './pages/agents';
import AiAssistantPage from './pages/ai-assistant';
import DashboardPage from './pages/dashboard';
import ExposurePage from './pages/exposure';
import FileSafetyPage from './pages/file-safety';
import HistoryPage from './pages/history';
import IncidentsPage from './pages/incidents';
import IntegrationsPage from './pages/integrations';
import LinkInspectorPage from './pages/link-inspector';
import MalwarePage from './pages/malware';
import PhishingPage from './pages/phishing';
import PrivacyPage from './pages/privacy';
import SettingsPage from './pages/settings';
import ActivityPage from './pages/activity';
import ThreatIntelPage from './pages/threat-intel';
import VulnerabilityPage from './pages/vulnerability';
import WebAuditPage from './pages/web-audit';

export type NavSection = 'overview' | 'personal' | 'research' | 'intelligence' | 'system';

export interface AppRoute {
  /** Stable identifier; also the page directory under src/pages/. */
  slug: string;
  /** URL path. The dashboard lives at "/". */
  path: string;
  label: string;
  section: NavSection;
  icon: LucideIcon;
  component: ComponentType;
}

export const SECTION_LABELS: Record<NavSection, string | null> = {
  overview: null,
  personal: 'Seguridad personal',
  research: 'Investigación de seguridad',
  intelligence: 'Inteligencia',
  system: 'Sistema',
};

/** Single source of truth for the router and the sidebar. Add a page here and in its folder. */
export const APP_ROUTES: AppRoute[] = [
  {
    slug: 'dashboard',
    path: '/',
    label: 'Panel',
    section: 'overview',
    icon: LayoutDashboard,
    component: DashboardPage,
  },
  {
    slug: 'link-inspector',
    path: '/link-inspector',
    label: 'Enlaces y QR',
    section: 'personal',
    icon: Link2,
    component: LinkInspectorPage,
  },
  {
    slug: 'phishing',
    path: '/phishing',
    label: 'Estafas y phishing',
    section: 'personal',
    icon: MailWarning,
    component: PhishingPage,
  },
  {
    slug: 'file-safety',
    path: '/file-safety',
    label: 'Seguridad de archivos',
    section: 'personal',
    icon: FileSearch,
    component: FileSafetyPage,
  },
  {
    slug: 'privacy',
    path: '/privacy',
    label: 'Inspector de privacidad',
    section: 'personal',
    icon: Eye,
    component: PrivacyPage,
  },
  {
    slug: 'exposure',
    path: '/exposure',
    label: 'Exposición digital',
    section: 'personal',
    icon: ShieldCheck,
    component: ExposurePage,
  },
  {
    slug: 'threat-intel',
    path: '/threat-intel',
    label: 'Inteligencia de amenazas',
    section: 'research',
    icon: Radar,
    component: ThreatIntelPage,
  },
  {
    slug: 'malware',
    path: '/malware',
    label: 'Análisis de malware',
    section: 'research',
    icon: Bug,
    component: MalwarePage,
  },
  {
    slug: 'web-audit',
    path: '/web-audit',
    label: 'Auditoría web',
    section: 'research',
    icon: Globe,
    component: WebAuditPage,
  },
  {
    slug: 'vulnerability',
    path: '/vulnerability',
    label: 'Vulnerabilidades y dependencias',
    section: 'research',
    icon: Package,
    component: VulnerabilityPage,
  },
  {
    slug: 'incidents',
    path: '/incidents',
    label: 'Investigación de incidentes',
    section: 'research',
    icon: Siren,
    component: IncidentsPage,
  },
  {
    slug: 'ai-assistant',
    path: '/ai-assistant',
    label: 'Asistente IA',
    section: 'intelligence',
    icon: Bot,
    component: AiAssistantPage,
  },
  {
    slug: 'agents',
    path: '/agents',
    label: 'Agentes',
    section: 'intelligence',
    icon: Workflow,
    component: AgentsPage,
  },
  {
    slug: 'history',
    path: '/history',
    label: 'Historial de investigaciones',
    section: 'intelligence',
    icon: History,
    component: HistoryPage,
  },
  {
    slug: 'integrations',
    path: '/integrations',
    label: 'Integraciones',
    section: 'system',
    icon: Cable,
    component: IntegrationsPage,
  },
  {
    slug: 'activity',
    path: '/activity',
    label: 'Actividad',
    section: 'system',
    icon: Activity,
    component: ActivityPage,
  },
  {
    slug: 'about',
    path: '/about',
    label: 'Acerca de',
    section: 'system',
    icon: Info,
    component: AboutPage,
  },
  {
    slug: 'settings',
    path: '/settings',
    label: 'Ajustes',
    section: 'system',
    icon: Settings,
    component: SettingsPage,
  },
];
