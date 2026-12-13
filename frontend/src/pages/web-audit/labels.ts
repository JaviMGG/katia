import type { BadgeTone } from '../../components/ui/Badge';
import type { CheckStatus } from '../../types/web';

export const CHECK_STATUS_LABELS: Record<CheckStatus, string> = {
  pass: 'Correcto',
  warning: 'Aviso',
  fail: 'Fallo',
  info: 'Informativo',
  error: 'No evaluable',
};

export const CHECK_STATUS_TONES: Record<CheckStatus, BadgeTone> = {
  pass: 'safe',
  warning: 'warning',
  fail: 'danger',
  info: 'blue',
  error: 'neutral',
};

/** Text shown before the first audit of a domain. The user must accept it explicitly. */
export const AUTHORIZATION_STATEMENT =
  'Confirmo que controlo este dominio o que tengo autorización expresa de su titular para auditar su configuración pública de seguridad. Entiendo que KATIA solo realiza comprobaciones pasivas y de bajo impacto.';

/** Trims, lowercases and removes a trailing dot. The backend applies the authoritative rules. */
export function normalizeDomainInput(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

/** Client-side hint only: public DNS name with a alphabetic top-level label, no IP literal. */
export function isPlausibleDomain(value: string): boolean {
  if (value.length === 0 || value.length > 253) {
    return false;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(value)) {
    return false;
  }
  return /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(value);
}
