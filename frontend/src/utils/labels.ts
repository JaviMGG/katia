import type { Confidence, RiskLevel, SourceState, Verdict } from '../types/result';

/** Spanish labels. Verdicts are never collapsed: each state has its own text. */
export const VERDICT_LABELS: Record<Verdict, string> = {
  malicious_confirmed: 'Malicioso confirmado por fuente',
  suspicious_heuristic: 'Sospechoso por heurística',
  no_known_detections: 'Sin detecciones conocidas',
  not_analyzed: 'No analizado',
  unknown: 'Resultado desconocido',
};

/** Short badge labels. Still five distinct verdicts; the full label is kept in the badge tooltip. */
export const VERDICT_SHORT_LABELS: Record<Verdict, string> = {
  malicious_confirmed: 'Malicioso',
  suspicious_heuristic: 'Sospechoso',
  no_known_detections: 'Sin detecciones',
  not_analyzed: 'No analizado',
  unknown: 'Desconocido',
};

export const VERDICT_EXPLANATIONS: Record<Verdict, string> = {
  malicious_confirmed: 'Una fuente o motor verificable lo ha clasificado como malicioso.',
  suspicious_heuristic: 'Señales deterministas sugieren riesgo. No está confirmado.',
  no_known_detections:
    'No hay detecciones conocidas. Esto no equivale a que sea seguro: la ausencia de indicadores no garantiza legitimidad.',
  not_analyzed: 'La comprobación no se ha ejecutado.',
  unknown: 'No se puede determinar el resultado con los datos disponibles.',
};

export const CONFIDENCE_LABELS: Record<Confidence, string> = {
  confirmed: 'Confirmado',
  heuristic: 'Heurística',
  ai_interpretation: 'Interpretación de IA',
};

export const RISK_LABELS: Record<RiskLevel, string> = {
  unknown: 'Desconocido',
  low: 'Bajo',
  medium: 'Medio',
  high: 'Alto',
  critical: 'Crítico',
};

export const SOURCE_STATE_LABELS: Record<SourceState, string> = {
  connected: 'Conectada',
  disconnected: 'Desconectada',
  error: 'Error del proveedor',
  not_configured: 'No configurada',
  offline: 'Sin conexión',
};
