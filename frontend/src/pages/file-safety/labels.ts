import type {
  ArchiveFlavor,
  EngineState,
  FileFormat,
  OleFlavor,
  ScriptKind,
} from '../../types/file';

export const FORMAT_LABELS: Record<FileFormat, string> = {
  pe: 'PE (ejecutable de Windows)',
  dos_mz: 'MZ (ejecutable DOS o cabecera PE dañada)',
  elf: 'ELF (ejecutable Linux)',
  mach_o: 'Mach-O (ejecutable macOS)',
  mach_o_fat: 'Mach-O universal (macOS)',
  zip: 'ZIP (incluye DOCX, XLSX, JAR, APK)',
  pdf: 'PDF',
  ole_cfb: 'OLE/CFB (Office antiguo o MSI)',
  lnk: 'Acceso directo de Windows (LNK)',
  png: 'PNG',
  jpeg: 'JPEG',
  gif: 'GIF',
  gzip: 'GZIP',
  seven_zip: '7z',
  rar: 'RAR',
  bzip2: 'BZIP2',
  rtf: 'RTF',
  java_class: 'Clase Java',
  tar: 'TAR',
  text: 'Texto',
  binary: 'Binario sin firma conocida',
  empty: 'Vacío',
};

export const ARCHIVE_FLAVOR_LABELS: Record<ArchiveFlavor, string> = {
  plain: 'ZIP genérico',
  ooxml: 'Documento Office (OOXML)',
  jar: 'Java (JAR)',
  apk: 'Android (APK)',
};

export const OLE_FLAVOR_LABELS: Record<OleFlavor, string> = {
  word: 'Word (antiguo)',
  excel: 'Excel (antiguo)',
  power_point: 'PowerPoint (antiguo)',
  installer: 'Instalador MSI',
  other: 'Otro contenedor OLE',
};

export const SCRIPT_KIND_LABELS: Record<ScriptKind, string> = {
  power_shell: 'PowerShell',
  java_script: 'JavaScript',
  vb_script: 'VBScript',
  batch: 'Lote (cmd)',
  shell: 'Shell',
  python: 'Python',
  hta: 'HTA',
  unknown: 'No identificado',
};

export const ENGINE_STATE_LABELS: Record<EngineState, string> = {
  not_installed: 'No instalado',
  not_configured: 'Instalado, sin configurar',
  clean: 'Sin detecciones',
  infected: 'Detección',
  error: 'Error del motor',
};

/** Spanish labels for the finding kinds produced by the archive analyzer. */
export const FINDING_LABELS: Record<string, string> = {
  encrypted: 'Cifrada',
  unsupported: 'No legible o método no soportado',
  traversal: 'Path traversal',
  symlink: 'Enlace simbólico',
  executable: 'Ejecutable',
  macro: 'Macro VBA',
  high_ratio: 'Relación de compresión excesiva',
  duplicate: 'Nombre duplicado',
};

/** Formats a byte count for display (IEC units). */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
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
