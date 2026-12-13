import type { Classification, ExportFormat, IndicatorKind, RelationKind } from '../../types/threat';
import { KatiaCommandError } from '../../services/tauri';

export const KIND_LABELS: Record<IndicatorKind, string> = {
  ipv4: 'IPv4',
  ipv6: 'IPv6',
  domain: 'Dominio',
  url: 'URL',
  sha256: 'SHA-256',
  sha1: 'SHA-1',
  md5: 'MD5',
};

export const CLASSIFICATION_LABELS: Record<Classification, string> = {
  unclassified: 'Sin clasificar',
  benign: 'Benigno (manual)',
  suspicious: 'Sospechoso (manual)',
  malicious: 'Malicioso (manual)',
};

export const RELATION_LABELS: Record<RelationKind, string> = {
  resolves_to: 'Resuelve a',
  contains: 'Contiene',
  communicates_with: 'Se comunica con',
  related_to: 'Relacionado con',
};

/**
 * Human age of a timestamp, relative to `now`. Used for cached data so it is never shown
 * as current. Returns a plain phrase; never an empty string.
 */
export function dataAgeLabel(iso: string | null, now: Date): string {
  if (!iso) {
    return 'sin fecha de obtención';
  }
  const then = new Date(iso);
  if (Number.isNaN(then.getTime())) {
    return 'fecha no válida';
  }
  const seconds = Math.round((now.getTime() - then.getTime()) / 1000);
  const formatter = new Intl.RelativeTimeFormat('es', { numeric: 'auto' });
  const abs = Math.abs(seconds);
  if (abs < 60) {
    return 'hace unos segundos';
  }
  const minutes = Math.round(seconds / 60);
  if (Math.abs(minutes) < 60) {
    return formatter.format(-minutes, 'minute');
  }
  const hours = Math.round(seconds / 3600);
  if (Math.abs(hours) < 48) {
    return formatter.format(-hours, 'hour');
  }
  return formatter.format(-Math.round(seconds / 86400), 'day');
}

/** Safe file name built from a base label and the export format. */
export function exportFileName(base: string, format: ExportFormat, now: Date): string {
  const safeBase = base.replace(/[^a-zA-Z0-9_-]+/g, '_').slice(0, 60) || 'katia';
  const stamp = now.toISOString().slice(0, 19).replace(/[:T]/g, '-');
  return `${safeBase}-${stamp}.${format}`;
}

/** Saves text as a local file through a Blob. No URL is opened or navigated. */
export function downloadText(fileName: string, content: string, format: ExportFormat): void {
  const mime = format === 'json' ? 'application/json' : 'text/csv;charset=utf-8';
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

/** Message for a failed command. Never shows raw internal details. */
export function errorMessage(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'Error inesperado al comunicarse con el backend.';
}
