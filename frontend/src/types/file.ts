// Mirror of crates/katia-file-inspector (report.rs, format.rs, archive.rs, document.rs, script.rs,
// strings.rs, binary.rs, metadata.rs, hash.rs, reputation.rs, engines.rs, store.rs).
// KEEP IN SYNC MANUALLY with those files. Enum values are snake_case, as serialized by serde.

import type { AnalysisResult, Indicator, RiskLevel, SourceState, Verdict } from './result';

export type FileFormat =
  | 'pe'
  | 'dos_mz'
  | 'elf'
  | 'mach_o'
  | 'mach_o_fat'
  | 'zip'
  | 'pdf'
  | 'ole_cfb'
  | 'lnk'
  | 'png'
  | 'jpeg'
  | 'gif'
  | 'gzip'
  | 'seven_zip'
  | 'rar'
  | 'bzip2'
  | 'rtf'
  | 'java_class'
  | 'tar'
  | 'text'
  | 'binary'
  | 'empty';

export interface FormatCheck {
  declared_extension: string | null;
  detected: FileFormat;
  expected: FileFormat[];
  mismatch: boolean;
}

export interface FileMetadata {
  modified_at: string | null;
  created_at: string | null;
  accessed_at: string | null;
  readonly: boolean;
  unix_mode: string | null;
}

export interface FileHashes {
  sha256: string;
  sha1: string;
  md5: string;
  hashed_bytes: number;
}

export interface SectionInfo {
  name: string;
  raw_offset: number;
  raw_size: number;
  virtual_size: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
}

export interface ImportedLibrary {
  library: string;
  functions: string[];
}

/** `verified` is always false: KATIA does not validate signatures. */
export interface SignatureInfo {
  present: boolean;
  size_bytes: number | null;
  verified: boolean;
  note: string;
}

export interface PeInfo {
  machine: string;
  is_64bit: boolean;
  is_dll: boolean;
  compile_time: string | null;
  entry_point_rva: number;
  sections: SectionInfo[];
  imports: ImportedLibrary[];
  imports_truncated: boolean;
  signature: SignatureInfo;
}

export interface ElfInfo {
  class: string;
  little_endian: boolean;
  object_type: string;
  machine: string;
  entry_point: number;
  interpreter: string | null;
  sections: SectionInfo[];
  needed_libraries: string[];
  imported_symbols: string[];
  imports_truncated: boolean;
}

export interface MachOArch {
  cpu: string;
  offset: number;
  size: number;
}

export interface MachOInfo {
  is_fat: boolean;
  architectures: MachOArch[];
  cpu: string;
  is_64bit: boolean;
  file_type: string;
  sections: SectionInfo[];
  linked_libraries: string[];
  imported_symbols: string[];
  imports_truncated: boolean;
  code_signature_present: boolean;
}

/** Internally tagged by `kind`. */
export type StructureInfo =
  | { kind: 'not_applicable' }
  | ({ kind: 'pe' } & PeInfo)
  | ({ kind: 'elf' } & ElfInfo)
  | ({ kind: 'mach_o' } & MachOInfo)
  | { kind: 'failed'; format: FileFormat; reason: string }
  | { kind: 'skipped'; reason: string };

export type ArchiveFlavor = 'plain' | 'ooxml' | 'jar' | 'apk';

export interface EntryFinding {
  kind: string;
  name: string;
}

export interface ArchiveReport {
  depth: number;
  entry_name: string | null;
  readable: boolean;
  flavor: ArchiveFlavor;
  entries_total: number;
  entries_inspected: number;
  total_uncompressed_bytes: number;
  declared_uncompressed_bytes: number;
  max_observed_ratio: number | null;
  encrypted_count: number;
  unsupported_count: number;
  traversal_count: number;
  symlink_count: number;
  executable_count: number;
  macro_count: number;
  high_ratio_count: number;
  duplicate_names: boolean;
  bomb_suspected: boolean;
  limits_hit: string[];
  findings: EntryFinding[];
  nested: ArchiveReport[];
}

export interface PdfMarker {
  name: string;
  count: number;
}

export interface PdfReport {
  has_header: boolean;
  markers: PdfMarker[];
  compressed_streams_not_inspected: boolean;
}

export type OleFlavor = 'word' | 'excel' | 'power_point' | 'installer' | 'other';

export interface OleReport {
  readable: boolean;
  flavor: OleFlavor;
  entries_visited: number;
  macro_entries: string[];
  macros_present: boolean;
}

export type ScriptKind =
  'power_shell' | 'java_script' | 'vb_script' | 'batch' | 'shell' | 'python' | 'hta' | 'unknown';

export interface RuleHit {
  rule: string;
  pattern: string;
  severity: RiskLevel;
  count: number;
}

export interface ScriptReport {
  kind: ScriptKind;
  encoding: string;
  lines: number;
  longest_line: number;
  longest_base64_run: number;
  url_count: number;
  hits: RuleHit[];
}

export type StringEncoding = 'ascii' | 'utf16_le';

export interface ExtractedString {
  encoding: StringEncoding;
  offset: number;
  value: string;
}

export interface StringsReport {
  min_length: number;
  scanned_bytes: number;
  truncated: boolean;
  ascii_count: number;
  utf16le_count: number;
  samples: ExtractedString[];
}

/** Local analysis of one file. Contains no path and no file content. */
export interface FileReport {
  file_name: string;
  size_bytes: number;
  fully_analyzed: boolean;
  metadata: FileMetadata;
  hashes: FileHashes;
  format: FormatCheck;
  entropy: number | null;
  structure: StructureInfo;
  archive: ArchiveReport | null;
  pdf: PdfReport | null;
  ole: OleReport | null;
  script: ScriptReport | null;
  strings: StringsReport | null;
  indicators: Indicator[];
  analysis_incomplete: boolean;
  limitations: string[];
}

/** `{ known: { malicious, detail } }`, `"not_found"`, or null when no lookup ran. */
export type ReputationOutcome = { known: { malicious: boolean; detail: string } } | 'not_found';

export interface ReputationCheck {
  source: string;
  state: SourceState;
  verdict: Verdict;
  detail: string;
  outcome: ReputationOutcome | null;
}

export type EngineState = 'not_installed' | 'not_configured' | 'clean' | 'infected' | 'error';

export interface EngineResult {
  engine: string;
  state: EngineState;
  verdict: Verdict;
  detail: string;
  signature: string | null;
}

/** Output of `file_inspect` and `file_get_analysis`. */
export interface FileInspection {
  result: AnalysisResult;
  report: FileReport;
  reputation: ReputationCheck;
  engines: EngineResult[];
}

/** Row of `file_list_analyses`. */
export interface FileAnalysisSummary {
  id: string;
  file_name: string;
  size_bytes: number;
  sha256: string;
  detected_format: string;
  format_mismatch: boolean;
  verdict: Verdict;
  risk: RiskLevel;
  created_at: string;
}
