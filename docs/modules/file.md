# Seguridad de archivos (File Safety Inspector)

Área `file` · Crate `katia-file-inspector` · Comandos `src-tauri/src/commands/file.rs` · Migración `migrations/0012_file.sql` · Página `frontend/src/pages/file-safety/` · Spec §5.3.

## Qué hace

Examina un archivo que el usuario ha elegido, sin ejecutarlo y sin modificarlo ni borrarlo.

- **Formato real frente a extensión.** Identificación por bytes mágicos (tabla documentada en `crates/katia-file-inspector/src/format.rs`). Una extensión que espera otro formato es una anomalía. Un ejecutable con extensión de documento se marca como riesgo alto.
- **Nombre.** Doble extensión ejecutable (`factura.pdf.exe`) y caracteres de control bidireccionales.
- **Hashes.** SHA-256 siempre. SHA-1 y MD5 como identificadores secundarios (crates `sha2`, `sha1`, `md-5`).
- **Metadatos.** Tamaño, fechas de modificación, creación y último acceso (cuando el sistema las da), solo lectura y permisos Unix en octal.
- **Cadenas.** ASCII y UTF-16LE, longitud mínima 6, con tope de 16 MiB escaneados, 300 muestras y 200 caracteres por muestra.
- **Entropía global** cuando el archivo se analiza completo.
- **PE, ELF y Mach-O** (crate `goblin` 0.10): cabeceras, secciones con entropía y permisos, importaciones por biblioteca, bibliotecas necesarias (ELF), arquitecturas de universales (Mach-O). Heurísticas: sección de alta entropía (≥ 7.2), sección escribible y ejecutable, nombres de empaquetadores conocidos, combinación de APIs de inyección.
- **Firma digital (PE).** Solo se comprueba la presencia de la tabla de certificados. La validez **no** se verifica (`verified` es siempre `false`). Mach-O: presencia de `LC_CODE_SIGNATURE`, sin validar.
- **ZIP, DOCX, XLSX, PPTX, JAR, APK** (crate `zip` 9, solo deflate): sin extracción a disco. Metadatos primero; después descompresión medida en un contador con presupuesto compartido. Detecta path traversal, enlaces simbólicos, entradas cifradas, ejecutables dentro del contenedor, macros `vbaProject.bin`, nombres duplicados, bombas de descompresión (tamaño declarado o real por encima del límite, o relación de compresión > 100 en entradas de más de 1 MiB) y anidamiento (profundidad máxima 2).
- **PDF.** Marcadores de contenido activo por nombre (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/SubmitForm`). Los flujos comprimidos no se descomprimen.
- **OLE/CFB** (Office antiguo, MSI; crate `cfb` 0.17): tipo de documento y presencia de almacenamientos VBA. Solo se lee el directorio.
- **Scripts** (PowerShell, JavaScript/WSH, VBScript, lotes, shell): patrones en texto, sin interpretar ni decodificar recursivamente. Ejemplos: `-EncodedCommand`, `DownloadString(`, `Invoke-Expression`, `eval(unescape(`, `certutil`, `mshta`, `bitsadmin`. Bloques Base64 ≥ 300 caracteres.
- **Motores externos.** ClamAV (`clamscan`) se ejecuta solo si está en `PATH`: argumentos fijos, sin shell, con tiempo máximo de 120 s y salida acotada. Exit 0 = sin detección, 1 = firma encontrada (`MaliciousConfirmed`), otro código = error (`Unknown`). YARA solo se detecta: sin conjunto de reglas configurado no se ejecuta.
- **Reputación por hash.** Trait `HashReputation` en `reputation.rs`. El crate no hace peticiones de red. Hoy se usa `NoReputationSource` (`NotConfigured`). Threat-intel implementará las fuentes reales.
- **Historial.** Cada inspección se guarda en `file_analysis` (hashes, veredicto, riesgo y resultado serializado, sin ruta ni contenido) y en `investigation_history`. Se registra también en `tool_executions` y en la auditoría (`file.inspected`, referencia = SHA-256).

## Veredictos

Se aplican las cinco categorías de `katia-core` sin colapsarlas.

| Veredicto | Cuándo |
|---|---|
| `malicious_confirmed` | Solo con una coincidencia de reputación confirmada por la fuente o una firma de ClamAV. |
| `suspicious_heuristic` | Sin confirmación, pero hay al menos un indicador heurístico de riesgo medio o superior. |
| `unknown` | Sin señales medias, y un analizador aplicable no ha podido leer el formato (cabecera rota, análisis omitido por tamaño). |
| `no_known_detections` | Ninguna fuente ni heurística ha marcado el archivo. **No significa que sea seguro.** |
| `not_analyzed` | Fuente o motor que no se ha ejecutado (por ejemplo, ClamAV no instalado). |

Todos los indicadores locales tienen confianza `heuristic`. Solo reputación o motor pueden dar `confirmed`.

## Límites

| Límite | Valor por defecto |
|---|---|
| Tamaño máximo aceptado | `AppSettings.max_file_size_mb` (100 MiB por defecto) |
| Lectura completa para análisis de contenido | 64 MiB. Por encima solo hashes en streaming y cabecera |
| Tiempo del análisis local | 30 s (timeout total 35 s) |
| Cadenas | 16 MiB escaneados, 300 muestras |
| ZIP | 5000 entradas, 256 MiB descomprimidos en total, ratio 100, profundidad 2, 16 MiB por archivo anidado |
| PE/ELF/Mach-O | 2000 importaciones y 256 secciones como máximo |
| ClamAV | 120 s, 64 KiB de salida |

Los analizadores van dentro de `catch_unwind`. Una entrada malformada produce un resultado con `analysis_incomplete` (veredicto `unknown` si no hay otras señales), nunca un pánico.

## Modo sin conexión

- Este módulo no tiene dependencias de red. Funciona offline.
- Con `offline_mode` activo, la consulta de reputación se marca `offline` y no se intenta. Los motores locales siguen funcionando porque no usan red.
- Cuando existan fuentes de reputación, sus datos cacheados deben mostrar la antigüedad (`CacheEntry.fetched_at`).

## Comandos (Tauri)

Están registrados en `generate_handler!` (`src-tauri/src/lib.rs`).

```rust
pub async fn file_inspect(state: State<'_, AppState>, token: String) -> KatiaResult<FileInspection>
pub async fn file_list_analyses(state: State<'_, AppState>, limit: Option<u32>) -> KatiaResult<Vec<FileAnalysisSummary>>
pub async fn file_get_analysis(state: State<'_, AppState>, id: String) -> KatiaResult<FileInspection>
```

- `file_inspect` acepta un token de `pick_file`, nunca una ruta. Valida y revalida el archivo con `FileGrants::resolve`.
- El descriptor `katia_file_inspector::tool_descriptor()` (nombre `file_inspect`) debe registrarse en `build_registry()`. Declara `ReadGrantedFile`, `RunExternalEngine`, `modifies_data: true` (escribe historial), sin red y sin confirmación. Los agentes necesitan `ModifyData` para usarlo.

## Claves de API

Ninguna. El módulo no usa servicios externos. Las fuentes de reputación futuras declararán sus propias claves a través de `secret_ref`.

## Interfaces públicas reutilizables

Para `katia-malware-analysis`: `format::{detect_format, check_format, FileFormat, expected_formats}`, `binary::{PeInfo, ElfInfo, MachOInfo, SectionInfo, parse_pe, parse_elf, parse_macho}`, `archive::{analyze_zip, ArchiveLimits}`, `document::{analyze_pdf, analyze_ole}`, `script::analyze_script`, `hash::{hash_bytes, FileHashes}`, `strings::extract_strings`.

## Limitaciones

- Análisis estático. No se observa el comportamiento en ejecución. No hay sandbox ni análisis dinámico.
- La validez de firmas digitales (PE y Mach-O) no se verifica. Solo se indica presencia.
- Las heurísticas son señales, no pruebas. Un programa legítimo puede activarlas, y un archivo malicioso puede no activarlas.
- PDF: los objetos dentro de flujos comprimidos no se inspeccionan y pueden ocultar marcadores.
- Archivos mayores de 64 MiB: sin estructura, contenido ni cadenas (solo hashes y cabecera).
- ZIP: solo deflate. Otros métodos (bzip2, lzma, zstd, AES) se reportan como no legibles. Las entradas cifradas no se inspeccionan.
- Formatos sin analizador específico (RAR, 7z, GZIP, imágenes, etc.) solo reciben hashes, cabecera, cadenas y entropía.
- YARA no se ejecuta sin reglas configuradas. Falta la configuración de reglas.
- La reputación de hashes no está conectada: hoy todo resultado `no_known_detections` es local.
