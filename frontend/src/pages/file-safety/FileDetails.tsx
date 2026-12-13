import type { ReactNode } from 'react';

import { Badge } from '../../components/ui/Badge';
import { Card } from '../../components/ui/Card';
import { formatDateTime } from '../../utils/format';
import { RISK_LABELS } from '../../utils/labels';
import type {
  ArchiveReport,
  ElfInfo,
  FileReport,
  MachOInfo,
  OleReport,
  PdfReport,
  PeInfo,
  ScriptReport,
  SectionInfo,
  StringsReport,
  StructureInfo,
} from '../../types/file';
import {
  ARCHIVE_FLAVOR_LABELS,
  FINDING_LABELS,
  FORMAT_LABELS,
  OLE_FLAVOR_LABELS,
  SCRIPT_KIND_LABELS,
  formatBytes,
} from './labels';

/** Entropy at or above this value is highlighted (packed or encrypted content, heuristic). */
const HIGH_ENTROPY = 7.2;

/** Detailed local analysis. Every section is labelled as local analysis. */
export function FileDetails({ report }: { report: FileReport }) {
  return (
    <div className="flex flex-col gap-5">
      <IdentificationCard report={report} />
      <StructureCard structure={report.structure} />
      {report.archive && <ArchiveCard archive={report.archive} />}
      {report.pdf && <PdfCard pdf={report.pdf} />}
      {report.ole && <OleCard ole={report.ole} />}
      {report.script && <ScriptCard script={report.script} />}
      {report.strings && <StringsCard strings={report.strings} />}
    </div>
  );
}

function DefinitionList({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="grid grid-cols-[minmax(10rem,auto)_1fr] gap-x-4 gap-y-2 text-sm">
      {items.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-muted">{label}</dt>
          <dd className="min-w-0 break-all text-ink-soft">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function IdentificationCard({ report }: { report: FileReport }) {
  const { format, hashes, metadata } = report;
  const expected = format.expected.map((item) => FORMAT_LABELS[item]).join(', ');
  return (
    <Card title="Identificación del archivo" headingId="file-identification">
      <DefinitionList
        items={[
          ['Nombre', report.file_name],
          ['Tamaño', `${formatBytes(report.size_bytes)} (${report.size_bytes} bytes)`],
          ['Formato detectado por contenido', FORMAT_LABELS[format.detected]],
          [
            'Extensión declarada',
            format.declared_extension ? `.${format.declared_extension}` : 'Sin extensión',
          ],
          [
            'Extensión frente a contenido',
            format.mismatch ? (
              <Badge tone="danger">No coincide. Esperado: {expected}</Badge>
            ) : expected ? (
              <Badge tone="safe">Coincide</Badge>
            ) : (
              <Badge tone="neutral">Sin formato esperado para esta extensión</Badge>
            ),
          ],
          [
            'Análisis completo del contenido',
            report.fully_analyzed ? 'Sí' : 'No: solo hashes y cabecera',
          ],
          [
            'Entropía global (bits/byte)',
            report.entropy === null ? 'No calculada' : report.entropy.toFixed(3),
          ],
          [
            'SHA-256',
            <code key="sha256" className="font-mono text-xs">
              {hashes.sha256}
            </code>,
          ],
          [
            'SHA-1',
            <code key="sha1" className="font-mono text-xs">
              {hashes.sha1}
            </code>,
          ],
          [
            'MD5',
            <code key="md5" className="font-mono text-xs">
              {hashes.md5}
            </code>,
          ],
          ['Modificado', formatDateTime(metadata.modified_at)],
          ['Creado', formatDateTime(metadata.created_at)],
          ['Solo lectura', metadata.readonly ? 'Sí' : 'No'],
          ['Permisos (octal)', metadata.unix_mode ?? 'No disponible en esta plataforma'],
        ]}
      />
      {report.indicators.length > 0 && (
        <p className="mt-4 text-xs text-muted">
          Los indicadores de estructura y contenido se muestran arriba, en la sección de resultados.
        </p>
      )}
    </Card>
  );
}

function StructureCard({ structure }: { structure: StructureInfo }) {
  return (
    <Card
      title="Estructura binaria"
      headingId="file-structure"
      description="Lectura estática de cabeceras. No se ejecuta el archivo."
    >
      {renderStructure(structure)}
    </Card>
  );
}

function renderStructure(structure: StructureInfo) {
  switch (structure.kind) {
    case 'not_applicable':
      return (
        <p className="text-sm text-muted">
          Este formato no tiene analizador de estructura en esta versión.
        </p>
      );
    case 'skipped':
      return (
        <p className="text-sm text-muted">Análisis de estructura omitido: {structure.reason}.</p>
      );
    case 'failed':
      return (
        <p className="text-sm text-danger">
          El analizador no ha podido leer la cabecera ({FORMAT_LABELS[structure.format]}):{' '}
          {structure.reason}.
        </p>
      );
    case 'pe':
      return <PeDetails pe={structure} />;
    case 'elf':
      return <ElfDetails elf={structure} />;
    case 'mach_o':
      return <MachODetails macho={structure} />;
  }
}

function PeDetails({ pe }: { pe: PeInfo & { kind: 'pe' } }) {
  const signature = pe.signature;
  return (
    <div className="flex flex-col gap-5">
      <DefinitionList
        items={[
          ['Arquitectura', pe.machine],
          ['64 bits', pe.is_64bit ? 'Sí' : 'No'],
          ['Biblioteca (DLL)', pe.is_dll ? 'Sí' : 'No'],
          [
            'Fecha de compilación',
            pe.compile_time
              ? `${formatDateTime(pe.compile_time)} (declarada por el compilador; puede falsificarse)`
              : 'No disponible',
          ],
          [
            'Firma digital',
            signature.present
              ? `Tabla de certificados presente (${signature.size_bytes ?? 0} bytes). Validez NO verificada.`
              : 'Sin tabla de certificados.',
          ],
        ]}
      />
      <p className="text-xs text-muted">{signature.note}</p>
      <SectionsTable sections={pe.sections} />
      <ImportsList
        groups={pe.imports.map((group) => ({ title: group.library, items: group.functions }))}
        truncated={pe.imports_truncated}
      />
    </div>
  );
}

function ElfDetails({ elf }: { elf: ElfInfo & { kind: 'elf' } }) {
  return (
    <div className="flex flex-col gap-5">
      <DefinitionList
        items={[
          ['Clase', `${elf.class} (${elf.little_endian ? 'little endian' : 'big endian'})`],
          ['Tipo de objeto', elf.object_type],
          ['Arquitectura', elf.machine],
          ['Intérprete', elf.interpreter ?? 'No declarado'],
          [
            'Bibliotecas necesarias',
            elf.needed_libraries.length ? elf.needed_libraries.join(', ') : 'Ninguna',
          ],
        ]}
      />
      <SectionsTable sections={elf.sections} />
      <ImportsList
        groups={[{ title: 'Símbolos dinámicos no definidos', items: elf.imported_symbols }]}
        truncated={elf.imports_truncated}
      />
    </div>
  );
}

function MachODetails({ macho }: { macho: MachOInfo & { kind: 'mach_o' } }) {
  return (
    <div className="flex flex-col gap-5">
      <DefinitionList
        items={[
          ['Universal (fat)', macho.is_fat ? 'Sí' : 'No'],
          [
            'Arquitecturas',
            macho.architectures.length
              ? macho.architectures
                  .map((arch) => `${arch.cpu} (${formatBytes(arch.size)})`)
                  .join(', ')
              : macho.cpu,
          ],
          ['64 bits', macho.is_64bit ? 'Sí' : 'No'],
          ['Tipo de fichero', macho.file_type],
          [
            'Firma de código',
            macho.code_signature_present ? 'Presente (validez NO verificada)' : 'Ausente',
          ],
          [
            'Bibliotecas enlazadas',
            macho.linked_libraries.length ? macho.linked_libraries.join(', ') : 'Ninguna',
          ],
        ]}
      />
      <SectionsTable sections={macho.sections} />
      <ImportsList
        groups={[{ title: 'Símbolos importados', items: macho.imported_symbols }]}
        truncated={macho.imports_truncated}
      />
    </div>
  );
}

function SectionsTable({ sections }: { sections: SectionInfo[] }) {
  if (sections.length === 0) {
    return <p className="text-sm text-muted">Sin secciones.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-muted">
          <tr>
            <th className="py-1 pr-3 font-medium">Sección</th>
            <th className="py-1 pr-3 font-medium">Tamaño en disco</th>
            <th className="py-1 pr-3 font-medium">Tamaño en memoria</th>
            <th className="py-1 pr-3 font-medium">Entropía</th>
            <th className="py-1 font-medium">Permisos</th>
          </tr>
        </thead>
        <tbody>
          {sections.map((section, index) => (
            <tr key={`${section.name}-${index}`} className="border-t border-line">
              <td className="py-1 pr-3 font-mono text-ink">{section.name || '(sin nombre)'}</td>
              <td className="py-1 pr-3 text-ink-soft">{formatBytes(section.raw_size)}</td>
              <td className="py-1 pr-3 text-ink-soft">{formatBytes(section.virtual_size)}</td>
              <td
                className={`py-1 pr-3 ${section.entropy >= HIGH_ENTROPY ? 'text-warning' : 'text-ink-soft'}`}
              >
                {section.entropy.toFixed(3)}
              </td>
              <td className="py-1 font-mono text-ink-soft">
                {section.executable ? 'x' : '-'}
                {section.writable ? 'w' : '-'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ImportsList({
  groups,
  truncated,
}: {
  groups: Array<{ title: string; items: string[] }>;
  truncated: boolean;
}) {
  if (groups.length === 0) {
    return <p className="text-sm text-muted">No se han encontrado importaciones.</p>;
  }
  return (
    <div className="flex flex-col gap-2 text-sm">
      {groups.map((group) => (
        <details key={group.title} className="rounded-lg border border-line bg-surface/60 p-3">
          <summary className="cursor-pointer text-ink">
            {group.title} <span className="text-xs text-muted">({group.items.length})</span>
          </summary>
          <p className="mt-2 break-words font-mono text-xs text-ink-soft">
            {group.items.slice(0, 200).join(', ') || 'Ninguna'}
          </p>
        </details>
      ))}
      {truncated && (
        <p className="text-xs text-warning">
          Lista de importaciones truncada por límite de tamaño.
        </p>
      )}
    </div>
  );
}

function ArchiveCard({ archive }: { archive: ArchiveReport }) {
  return (
    <Card
      title="Contenedor comprimido"
      headingId="file-archive"
      description="Inspección sin extraer nada a disco. Las entradas se leen en memoria con presupuesto de tamaño."
    >
      <ArchiveNode archive={archive} />
    </Card>
  );
}

function ArchiveNode({ archive }: { archive: ArchiveReport }) {
  const counts: Array<[string, number]> = [
    ['Cifradas', archive.encrypted_count],
    ['Path traversal', archive.traversal_count],
    ['Enlaces simbólicos', archive.symlink_count],
    ['Ejecutables', archive.executable_count],
    ['Macros VBA', archive.macro_count],
    ['Compresión excesiva', archive.high_ratio_count],
    ['No legibles', archive.unsupported_count],
  ];
  return (
    <div className="flex flex-col gap-4">
      {archive.depth > 0 && (
        <p className="text-sm font-medium text-ink">
          Archivo anidado: {archive.entry_name ?? '(sin nombre)'} (nivel {archive.depth})
        </p>
      )}
      {!archive.readable ? (
        <p className="text-sm text-danger">El directorio ZIP no se ha podido leer.</p>
      ) : (
        <DefinitionList
          items={[
            ['Tipo', ARCHIVE_FLAVOR_LABELS[archive.flavor]],
            ['Entradas', `${archive.entries_total} (inspeccionadas: ${archive.entries_inspected})`],
            ['Tamaño declarado', formatBytes(archive.declared_uncompressed_bytes)],
            ['Tamaño medido al descomprimir', formatBytes(archive.total_uncompressed_bytes)],
            [
              'Relación máxima observada',
              archive.max_observed_ratio === null
                ? 'No medida'
                : archive.max_observed_ratio.toFixed(1),
            ],
            ['Posible bomba de descompresión', archive.bomb_suspected ? 'Sí' : 'No'],
            ['Nombres duplicados', archive.duplicate_names ? 'Sí' : 'No'],
          ]}
        />
      )}
      <div className="flex flex-wrap gap-2">
        {counts
          .filter(([, value]) => value > 0)
          .map(([label, value]) => (
            <Badge key={label} tone="warning">
              {label}: {value}
            </Badge>
          ))}
      </div>
      {archive.limits_hit.length > 0 && (
        <ul className="list-disc pl-5 text-xs text-warning">
          {archive.limits_hit.map((limit) => (
            <li key={limit}>{limit}</li>
          ))}
        </ul>
      )}
      {archive.findings.length > 0 && (
        <ul className="flex flex-col gap-1 text-xs">
          {archive.findings.slice(0, 50).map((finding, index) => (
            <li key={`${finding.kind}-${index}`} className="break-all">
              <span className="text-muted">{FINDING_LABELS[finding.kind] ?? finding.kind}:</span>{' '}
              <span className="font-mono text-ink-soft">{finding.name}</span>
            </li>
          ))}
        </ul>
      )}
      {archive.nested.map((nested, index) => (
        <div
          key={`${nested.entry_name ?? 'nested'}-${index}`}
          className="rounded-lg border border-line bg-surface/60 p-3"
        >
          <ArchiveNode archive={nested} />
        </div>
      ))}
    </div>
  );
}

function PdfCard({ pdf }: { pdf: PdfReport }) {
  return (
    <Card
      title="Documento PDF"
      headingId="file-pdf"
      description="Marcadores heurísticos de contenido activo. Los objetos comprimidos no se descomprimen."
    >
      <DefinitionList
        items={[
          ['Cabecera %PDF', pdf.has_header ? 'Presente' : 'Ausente'],
          ['Objetos comprimidos', 'No inspeccionados: pueden ocultar marcadores'],
        ]}
      />
      {pdf.markers.length === 0 ? (
        <p className="mt-4 text-sm text-muted">
          No se han encontrado marcadores de contenido activo.
        </p>
      ) : (
        <ul className="mt-4 flex flex-wrap gap-2">
          {pdf.markers.map((marker) => (
            <Badge key={marker.name} tone="warning">
              /{marker.name}: {marker.count}
            </Badge>
          ))}
        </ul>
      )}
    </Card>
  );
}

function OleCard({ ole }: { ole: OleReport }) {
  return (
    <Card
      title="Documento OLE/CFB"
      headingId="file-ole"
      description="Lectura del directorio del contenedor. No se decodifica el contenido de los flujos."
    >
      {!ole.readable ? (
        <p className="text-sm text-danger">El contenedor OLE no se ha podido leer.</p>
      ) : (
        <DefinitionList
          items={[
            ['Tipo', OLE_FLAVOR_LABELS[ole.flavor]],
            ['Entradas visitadas', String(ole.entries_visited)],
            ['Macros VBA', ole.macros_present ? 'Presentes' : 'No encontradas'],
            [
              'Almacenamientos de macros',
              ole.macro_entries.length ? ole.macro_entries.join(', ') : 'Ninguno',
            ],
          ]}
        />
      )}
    </Card>
  );
}

function ScriptCard({ script }: { script: ScriptReport }) {
  return (
    <Card
      title="Script"
      headingId="file-script"
      description="Coincidencias de patrones conocidos. Son señales heurísticas, no pruebas de malicia."
    >
      <DefinitionList
        items={[
          ['Lenguaje probable', SCRIPT_KIND_LABELS[script.kind]],
          ['Codificación', script.encoding],
          ['Líneas', String(script.lines)],
          ['Línea más larga (caracteres)', String(script.longest_line)],
          ['Bloque Base64 más largo', String(script.longest_base64_run)],
          ['URL http(s) encontradas', String(script.url_count)],
        ]}
      />
      {script.hits.length === 0 ? (
        <p className="mt-4 text-sm text-muted">Ningún patrón de la lista heurística.</p>
      ) : (
        <ul className="mt-4 flex flex-col gap-2 text-sm">
          {script.hits.map((hit) => (
            <li key={hit.rule} className="flex flex-wrap items-center gap-2">
              <Badge tone="warning">{RISK_LABELS[hit.severity]}</Badge>
              <span className="text-ink-soft">
                {hit.rule} · patrón <code className="font-mono text-xs">{hit.pattern}</code> ·{' '}
                {hit.count} vez/veces
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function StringsCard({ strings }: { strings: StringsReport }) {
  const shown = strings.samples.slice(0, 100);
  return (
    <Card
      title="Cadenas de texto"
      headingId="file-strings"
      description={`ASCII (mínimo ${strings.min_length} caracteres) y UTF-16LE. Se muestran hasta 100 muestras.`}
    >
      <DefinitionList
        items={[
          ['Cadenas ASCII', String(strings.ascii_count)],
          ['Cadenas UTF-16LE', String(strings.utf16le_count)],
          ['Bytes analizados', formatBytes(strings.scanned_bytes)],
          ['Análisis parcial', strings.truncated ? 'Sí (límite de bytes o de tiempo)' : 'No'],
        ]}
      />
      {shown.length === 0 ? (
        <p className="mt-4 text-sm text-muted">No se han encontrado cadenas.</p>
      ) : (
        <ul className="mt-4 flex flex-col gap-1 text-xs">
          {shown.map((sample, index) => (
            <li key={`${sample.offset}-${index}`} className="flex gap-2">
              <span className="shrink-0 font-mono text-muted">0x{sample.offset.toString(16)}</span>
              <span className="shrink-0 text-muted">
                {sample.encoding === 'ascii' ? 'ASCII' : 'UTF-16LE'}
              </span>
              <span className="min-w-0 break-all font-mono text-ink-soft">{sample.value}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
