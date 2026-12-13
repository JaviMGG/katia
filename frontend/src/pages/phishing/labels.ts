import type { AuthState, LinkOrigin, PhishingInputKind } from '../../types/phishing';

export const INPUT_KIND_LABELS: Record<PhishingInputKind, string> = {
  text: 'Texto pegado',
  sms: 'SMS',
  conversation: 'Conversación',
  url: 'URL',
  headers: 'Cabeceras',
  eml: 'Correo EML',
};

/** Spanish text for each authentication state. "Sin información" is never shown as a pass. */
export const AUTH_STATE_LABELS: Record<AuthState, string> = {
  pass: 'Correcto (pass)',
  fail: 'Fallido (fail)',
  other: 'Resultado no concluyente',
  no_information: 'Sin información en el mensaje',
};

export const LINK_ORIGIN_LABELS: Record<LinkOrigin, string> = {
  text: 'Texto',
  bare_domain: 'Dominio sin esquema',
  html_anchor: 'Enlace HTML',
  html_resource: 'Recurso remoto (no cargado)',
};

export const MECHANISM_LABELS: Record<string, string> = {
  spf: 'SPF',
  dkim: 'DKIM',
  dmarc: 'DMARC',
};

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}
