import type { FindingGroup, PrivacyFormat } from '../../types/privacy';

export const GROUP_LABELS: Record<FindingGroup, string> = {
  gps: 'Ubicación GPS',
  exif: 'EXIF',
  xmp: 'XMP',
  text_chunk: 'Texto PNG',
  iptc: 'IPTC / Photoshop',
  comment: 'Comentario',
  document: 'Documento',
  path: 'Usuario o ruta local',
  email: 'Correo',
  phone: 'Teléfono',
  personal_id: 'Identificador personal',
};

export const FORMAT_LABELS: Record<PrivacyFormat, string> = {
  jpeg: 'JPEG',
  png: 'PNG',
  tiff: 'TIFF',
  heif: 'HEIF / HEIC / AVIF',
  pdf: 'PDF',
  ooxml: 'Office (docx, xlsx, pptx)',
  unsupported: 'Formato no compatible',
};

/** Human-readable byte count with one decimal above 1 KiB. */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} bytes`;
  }
  const units = ['KiB', 'MiB', 'GiB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(1)} ${units[unit]}`;
}

/** Signed byte delta with an explicit sign. */
export function formatDelta(bytes: number): string {
  if (bytes === 0) {
    return '0 bytes';
  }
  return `${bytes > 0 ? '+' : '−'}${formatBytes(Math.abs(bytes))}`;
}
