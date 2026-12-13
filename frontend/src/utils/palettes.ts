export type PaletteId = string;

export type PaletteGroup = 'basicas' | 'avanzadas' | 'otras';

export interface PaletteTokens {
  canvas: string;
  surface: string;
  panel: string;
  'panel-raised': string;
  line: string;
  'line-strong': string;
  ink: string;
  'ink-soft': string;
  muted: string;
  electric: string;
  'electric-soft': string;
  'electric-strong': string;
  violet: string;
  'violet-soft': string;
  'violet-strong': string;
  fuchsia: string;
  danger: string;
  'danger-soft': string;
  'danger-strong': string;
  warning: string;
  safe: string;
}

export interface PaletteDef {
  id: string;
  name: string;
  swatch: string;
  group: PaletteGroup;
  scheme?: 'light' | 'dark';
  description?: string;
  tokens: PaletteTokens;
}

export const DEFAULT_PALETTE_ID = 'katia-light';

const DANGER = {
  danger: '#f43f5e',
  'danger-soft': '#fb7185',
  'danger-strong': '#e11d48',
  warning: '#f59e0b',
  safe: '#14b8a6',
} satisfies Pick<PaletteTokens, 'danger' | 'danger-soft' | 'danger-strong' | 'warning' | 'safe'>;

export const PALETTES: PaletteDef[] = [
  {
    id: 'katia-light',
    name: 'KATIA',
    swatch: '#d63a26',
    group: 'basicas',
    scheme: 'light',
    description: 'Los rojos cobrizos de Freya sobre una base clara limpia y elegante.',
    tokens: {
      canvas: '#f4f7f8', // Fondo principal claro con un ligero toque azulado/gris frío (como el fondo blanco de tu logo)
      surface: '#ffffff', // Blanco puro para tarjetas y bloques que destaquen
      panel: '#eaf0f2', // Paneles secundarios con sutil matiz frío
      'panel-raised': '#ffffff', // Modales o tarjetas elevadas
      line: '#d6e0e4', // Bordes y líneas sutiles
      'line-strong': '#b8c8cf', // Bordes activos y divisores marcados
      ink: '#101a1e', // Texto principal oscuro (el mismo tono petróleo profundo para máximo contraste)
      'ink-soft': '#3d4d54', // Texto secundario legible
      muted: '#6f8189', // Texto apagado o etiquetas
      electric: '#d63a26', // Rojo cobrizo principal de la "K" (pelo de Freya)
      'electric-soft': '#e85a43', // Variante más brillante para hover o estados activos
      'electric-strong': '#a62312', // Rojo profundo para contraste alto o texto sobre claro
      violet: '#c94a28', // Acento cálido secundario (terracota/cobre)
      'violet-soft': '#ea7654', // Resaltado cálido suave
      'violet-strong': '#962b11', // Terracota oscuro
      fuchsia: '#1f8f84', // Verde azulado / cyan adaptado para que se lea bien sobre fondo blanco
      ...DANGER,
    },
  },
  {
    id: 'violet',
    name: 'Violeta',
    swatch: '#8b5cf6',
    group: 'basicas',
    description: 'Púrpura profundo con acentos lavanda.',
    tokens: {
      canvas: '#0b0a12',
      surface: '#100f18',
      panel: '#12111a',
      'panel-raised': '#1a1824',
      line: '#252233',
      'line-strong': '#363149',
      ink: '#f0ecff',
      'ink-soft': '#cfc6e8',
      muted: '#948aa8',
      electric: '#8b5cf6',
      'electric-soft': '#c4b5fd',
      'electric-strong': '#7c3aed',
      violet: '#a78bfa',
      'violet-soft': '#c4b5fd',
      'violet-strong': '#8b5cf6',
      fuchsia: '#e879f9',
      ...DANGER,
    },
  },
  {
    id: 'ocean',
    name: 'Océano',
    swatch: '#38bdf8',
    group: 'basicas',
    description: 'Azul cielo sobre azul marino profundo.',
    tokens: {
      canvas: '#081018',
      surface: '#0a1420',
      panel: '#0d1722',
      'panel-raised': '#132234',
      line: '#1b2f44',
      'line-strong': '#284760',
      ink: '#e8f6ff',
      'ink-soft': '#b4d5e8',
      muted: '#7b9cb3',
      electric: '#38bdf8',
      'electric-soft': '#7dd3fc',
      'electric-strong': '#0ea5e9',
      violet: '#60a5fa',
      'violet-soft': '#93c5fd',
      'violet-strong': '#3b82f6',
      fuchsia: '#22d3ee',
      ...DANGER,
    },
  },
  {
    id: 'nord',
    name: 'Nord',
    swatch: '#88c0d0',
    group: 'avanzadas',
    description: 'Azul ártico sereno, inspirado en el tema Nord.',
    tokens: {
      canvas: '#222831',
      surface: '#262c36',
      panel: '#2e3440',
      'panel-raised': '#3b4252',
      line: '#434c5e',
      'line-strong': '#4c566a',
      ink: '#eceff4',
      'ink-soft': '#d8dee9',
      muted: '#a3abbc',
      electric: '#88c0d0',
      'electric-soft': '#8fbcbb',
      'electric-strong': '#5e81ac',
      violet: '#81a1c1',
      'violet-soft': '#b48ead',
      'violet-strong': '#5e81ac',
      fuchsia: '#b48ead',
      ...DANGER,
    },
  },
  {
    id: 'dracula',
    name: 'Drácula',
    swatch: '#bd93f9',
    group: 'avanzadas',
    description: 'Púrpura nocturno con acentos cian y rosa.',
    tokens: {
      canvas: '#191a21',
      surface: '#1e1f29',
      panel: '#21222c',
      'panel-raised': '#282a36',
      line: '#343746',
      'line-strong': '#44475a',
      ink: '#f8f8f2',
      'ink-soft': '#d6d6d0',
      muted: '#9aa0b5',
      electric: '#bd93f9',
      'electric-soft': '#caa9fa',
      'electric-strong': '#9d6ff0',
      violet: '#ff79c6',
      'violet-soft': '#ff9ed8',
      'violet-strong': '#e05aa9',
      fuchsia: '#ff79c6',
      ...DANGER,
    },
  },
  {
    id: 'tokyo',
    name: 'Tokyo Night',
    swatch: '#7aa2f7',
    group: 'avanzadas',
    description: 'Noche de neón azul sobre índigo profundo.',
    tokens: {
      canvas: '#16161e',
      surface: '#191a23',
      panel: '#1a1b26',
      'panel-raised': '#24283b',
      line: '#2f3549',
      'line-strong': '#414868',
      ink: '#c0caf5',
      'ink-soft': '#a9b1d6',
      muted: '#787c99',
      electric: '#7aa2f7',
      'electric-soft': '#bb9af7',
      'electric-strong': '#5a7fd6',
      violet: '#bb9af7',
      'violet-soft': '#c7a9ff',
      'violet-strong': '#9d7cd8',
      fuchsia: '#ff007c',
      ...DANGER,
    },
  },
  {
    id: 'catppuccin',
    name: 'Catppuccin',
    swatch: '#cba6f7',
    group: 'avanzadas',
    description: 'Pasteles suaves sobre base mauve (Mocha).',
    tokens: {
      canvas: '#11111b',
      surface: '#16161f',
      panel: '#181825',
      'panel-raised': '#1e1e2e',
      line: '#29293d',
      'line-strong': '#313244',
      ink: '#cdd6f4',
      'ink-soft': '#bac2de',
      muted: '#7f849c',
      electric: '#cba6f7',
      'electric-soft': '#d7b9f9',
      'electric-strong': '#a97ce0',
      violet: '#f5c2e7',
      'violet-soft': '#f7d3ec',
      'violet-strong': '#e6a8d7',
      fuchsia: '#f5c2e7',
      ...DANGER,
    },
  },
  {
    id: 'gruvbox',
    name: 'Gruvbox',
    swatch: '#d79921',
    group: 'avanzadas',
    description: 'Retro cálido: mostaza, tierra y verde oliva.',
    tokens: {
      canvas: '#1d2021',
      surface: '#222527',
      panel: '#282828',
      'panel-raised': '#32302f',
      line: '#3c3836',
      'line-strong': '#504945',
      ink: '#ebdbb2',
      'ink-soft': '#d5c4a1',
      muted: '#a89984',
      electric: '#d79921',
      'electric-soft': '#fabd2f',
      'electric-strong': '#b57614',
      violet: '#b8bb26',
      'violet-soft': '#d5d96a',
      'violet-strong': '#98971a',
      fuchsia: '#d3869b',
      ...DANGER,
    },
  },
  {
    id: 'cyberpunk',
    name: 'Cyberpunk',
    swatch: '#ee4f80',
    group: 'avanzadas',
    description: 'Neón rosa y cian eléctrico sobre índigo nocturno.',
    tokens: {
      canvas: '#0a0912',
      surface: '#0f0e1c',
      panel: '#171733',
      'panel-raised': '#1f1f45',
      line: '#2e2e5e',
      'line-strong': '#45458a',
      ink: '#f2f0ff',
      'ink-soft': '#c3bde8',
      muted: '#8a82b0',
      electric: '#ee4f80',
      'electric-soft': '#ff7aa2',
      'electric-strong': '#d12e63',
      violet: '#48d4f7',
      'violet-soft': '#7ce6ff',
      'violet-strong': '#1eb6da',
      fuchsia: '#b967ff',
      ...DANGER,
    },
  },
  {
    id: 'vicecity',
    name: 'Vice City',
    swatch: '#ff4fa8',
    group: 'otras',
    description: 'Rosa neón de los 80, cian y atardecer de Vice City.',
    tokens: {
      canvas: '#251229',
      surface: '#2b1630',
      panel: '#331a38',
      'panel-raised': '#40234a',
      line: '#52305e',
      'line-strong': '#6d427c',
      ink: '#ffeafd',
      'ink-soft': '#e3bfe2',
      muted: '#a882a7',
      electric: '#ff4fa8',
      'electric-soft': '#ff86c7',
      'electric-strong': '#e02a88',
      violet: '#29d8ff',
      'violet-soft': '#7ae9ff',
      'violet-strong': '#00b8e6',
      fuchsia: '#ff4fa8',
      ...DANGER,
    },
  },
  {
    id: 'blackwall',
    name: 'Blackwall',
    swatch: '#ff0055',
    group: 'otras',
    description: 'Escarlata neón y verde terminal sobre negro profundo.',
    tokens: {
      canvas: '#101116',
      surface: '#15151c',
      panel: '#1d000a',
      'panel-raised': '#2a0010',
      line: '#43001a',
      'line-strong': '#650028',
      ink: '#f7eef1',
      'ink-soft': '#d4b8c2',
      muted: '#9d7d89',
      electric: '#ff0055',
      'electric-soft': '#ff4d88',
      'electric-strong': '#cc0044',
      violet: '#00ffc8',
      'violet-soft': '#66ffdb',
      'violet-strong': '#00cc9f',
      fuchsia: '#ff0055',
      ...DANGER,
    },
  },
  {
    id: 'fiera-deidad',
    name: 'Fiera Deidad',
    swatch: '#3dbfb4',
    group: 'otras',
    description: 'Turquesa, índigo y oro de una armadura plateada.',
    tokens: {
      canvas: '#10141f',
      surface: '#151a28',
      panel: '#1c2336',
      'panel-raised': '#26304a',
      line: '#35405e',
      'line-strong': '#4d5c85',
      ink: '#eef4ff',
      'ink-soft': '#c2cfe6',
      muted: '#8796b3',
      electric: '#3dbfb4',
      'electric-soft': '#72d8cf',
      'electric-strong': '#2a9d94',
      violet: '#d9aa1c',
      'violet-soft': '#f0c84a',
      'violet-strong': '#b88c0f',
      fuchsia: '#e06c75',
      ...DANGER,
    },
  },
];

export const PALETTE_GROUPS: { id: PaletteGroup; label: string }[] = [
  { id: 'basicas', label: 'Básicas' },
  { id: 'avanzadas', label: 'Avanzadas' },
  { id: 'otras', label: 'Otras' },
];

export function isPaletteId(value: string): boolean {
  return PALETTES.some((palette) => palette.id === value);
}

export function findPalette(id: string): PaletteDef {
  return PALETTES.find((palette) => palette.id === id) ?? PALETTES[0];
}
