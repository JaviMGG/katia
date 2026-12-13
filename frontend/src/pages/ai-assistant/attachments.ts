import type { AnalysisResult } from '../../types/result';

export const MAX_ATTACHMENTS = 5;
/** Upper bound for a JSON file chosen in the browser (the backend applies its own limit too). */
export const MAX_ATTACHMENT_FILE_CHARS = 256 * 1024;

const VERDICTS = [
  'malicious_confirmed',
  'suspicious_heuristic',
  'no_known_detections',
  'not_analyzed',
  'unknown',
];
const RISKS = ['unknown', 'low', 'medium', 'high', 'critical'];

export type AttachmentParse = { ok: true; result: AnalysisResult } | { ok: false; error: string };

/**
 * Checks that a JSON text has the shape of an AnalysisResult. This is a UI convenience only;
 * the backend validates the full model before anything is sent.
 */
export function parseAnalysisResult(text: string): AttachmentParse {
  if (text.length > MAX_ATTACHMENT_FILE_CHARS) {
    return { ok: false, error: 'El archivo es demasiado grande para adjuntarlo.' };
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, error: 'El archivo no contiene JSON válido.' };
  }
  if (!isAnalysisResult(value)) {
    return { ok: false, error: 'El JSON no tiene la forma de un resultado de KATIA.' };
  }
  return { ok: true, result: value };
}

function isAnalysisResult(value: unknown): value is AnalysisResult {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.tool === 'string' &&
    typeof v.summary === 'string' &&
    typeof v.analyzed_at === 'string' &&
    typeof v.verdict === 'string' &&
    VERDICTS.includes(v.verdict) &&
    typeof v.risk === 'string' &&
    RISKS.includes(v.risk) &&
    Array.isArray(v.indicators) &&
    Array.isArray(v.evidence) &&
    Array.isArray(v.sources) &&
    Array.isArray(v.limitations) &&
    Array.isArray(v.recommendations)
  );
}
