import type {
  CaseCategory,
  CasePriority,
  CaseStatus,
  EntityKind,
  EvidenceKind,
  ExportFormat,
  RelationKind,
} from '../../types/incidents';

export const STATUS_LABELS: Record<CaseStatus, string> = {
  open: 'Abierto',
  investigating: 'En investigación',
  contained: 'Contenido',
  resolved: 'Resuelto',
  closed: 'Cerrado',
};

export const PRIORITY_LABELS: Record<CasePriority, string> = {
  low: 'Baja',
  medium: 'Media',
  high: 'Alta',
  critical: 'Crítica',
};

export const CATEGORY_LABELS: Record<CaseCategory, string> = {
  phishing: 'Phishing',
  malware: 'Malware',
  account_compromise: 'Compromiso de cuenta',
  data_leak: 'Fuga de datos',
  fraud: 'Fraude',
  intrusion: 'Intrusión',
  vulnerability_exploitation: 'Explotación de vulnerabilidad',
  other: 'Otra',
};

export const EVIDENCE_KIND_LABELS: Record<EvidenceKind, string> = {
  file: 'Archivo',
  screenshot: 'Captura',
  hash: 'Hash',
  domain: 'Dominio',
  url: 'URL',
  ip: 'IP',
  analysis_result: 'Resultado de módulo',
  note: 'Nota técnica',
};

export const ENTITY_KIND_LABELS: Record<EntityKind, string> = {
  domain: 'Dominio',
  ip: 'IP',
  file: 'Archivo',
  hash: 'Hash',
  url: 'URL',
  event: 'Evento',
  case: 'Caso',
};

export const RELATION_LABELS: Record<RelationKind, string> = {
  related_to: 'relacionado con',
  resolves_to: 'resuelve a',
  communicates_with: 'se comunica con',
  downloaded_from: 'descargado desde',
  contains: 'contiene',
  derived_from: 'derivado de',
  same_actor: 'mismo actor',
};

export const EXPORT_LABELS: Record<ExportFormat, string> = {
  json: 'JSON estructurado',
  indicators_csv: 'CSV de indicadores',
  timeline_csv: 'CSV de cronología',
  inventory_csv: 'CSV de inventario de evidencias',
  html_report: 'Informe HTML imprimible',
};

export const CHANGE_ENTITY_LABELS: Record<string, string> = {
  case: 'Caso',
  evidence: 'Evidencia',
  timeline: 'Cronología',
  relation: 'Relación',
};

export const CHANGE_ACTION_LABELS: Record<string, string> = {
  created: 'Creado',
  updated: 'Modificado',
  removed: 'Retirado',
};

export const MANUAL_KIND_OPTIONS: {
  value: 'hash' | 'domain' | 'url' | 'ip' | 'note';
  label: string;
}[] = [
  { value: 'hash', label: 'Hash (MD5, SHA-1 o SHA-256)' },
  { value: 'domain', label: 'Dominio' },
  { value: 'url', label: 'URL' },
  { value: 'ip', label: 'Dirección IP' },
  { value: 'note', label: 'Nota técnica' },
];

export const ENTITY_KIND_OPTIONS: EntityKind[] = [
  'domain',
  'ip',
  'url',
  'hash',
  'file',
  'event',
  'case',
];

/** Note shown above the indicator list. */
export const INDICATOR_NOTE =
  'Un indicador manual lo ha registrado el analista. Los resultados de módulos conservan su veredicto y su nivel de confianza; las heurísticas no se presentan como confirmaciones.';
