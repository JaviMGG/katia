import type { CheckKind } from '../../types/exposure';

export const KIND_LABELS: Record<CheckKind, string> = {
  email: 'Correo: filtraciones en proveedor autorizado',
  domain_dns: 'Dominio: configuración pública de correo (SPF, DMARC)',
  domain_ownership: 'Dominio: verificar propiedad (registro TXT)',
  domain_breach: 'Dominio: filtraciones en proveedor (requiere propiedad verificada)',
};

export const KIND_SHORT: Record<CheckKind, string> = {
  email: 'Correo',
  domain_dns: 'DNS del dominio',
  domain_ownership: 'Propiedad del dominio',
  domain_breach: 'Filtraciones del dominio',
};

/** Checks that transmit the target to a provider (need a provider selection). */
export const PROVIDER_KINDS: CheckKind[] = ['email', 'domain_breach'];
