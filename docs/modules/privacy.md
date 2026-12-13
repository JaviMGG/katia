# Módulo: Inspector de privacidad (`privacy`)

Spec §5.4. Crate `katia-privacy`, comandos en `src-tauri/src/commands/privacy.rs`, migración
`migrations/0013_privacy.sql`, página `frontend/src/pages/privacy/`.

## Qué hace

Inspecciona metadatos de archivos que el usuario ha concedido y, para JPEG y PNG, crea una copia
limpia. El original no se modifica nunca.

| Formato | Lectura de metadatos | Copia limpia |
|---|---|---|
| JPEG | EXIF (APP1), XMP (APP1, incluido XMP extendido sin analizar), IPTC/Photoshop (APP13), comentarios COM, datos tras EOI | Sí: elimina APP1 EXIF/XMP, APP13, COM y datos tras EOI. Sin recodificar. |
| PNG | tEXt, zTXt (descomprimido), iTXt (incluido XMP `XML:com.adobe.xmp`), eXIf, datos tras IEND | Sí: elimina chunks de texto y eXIf. Resto de chunks copiados con su CRC. |
| TIFF | EXIF (contenedor) | No |
| HEIF/HEIC/AVIF | EXIF (contenedor) | No |
| PDF | Diccionario Info y XMP del catálogo (lopdf, solo lectura) | No |
| OOXML (docx, xlsx, pptx) | `docProps/core.xml` y `docProps/app.xml` (límites de tamaño y de entradas) | No |

El formato se detecta por firma (magic bytes), nunca por extensión. Un ZIP solo se trata como OOXML
si contiene `[Content_Types].xml`.

## Veredictos y confianza

- **Presencia confirmada**: un campo de una etiqueta o chunk estándar (EXIF, propiedades XMP en
  espacios de nombres estándar, claves del diccionario Info de PDF, propiedades de `docProps`,
  keywords de PNG definidas por la especificación). La presencia se marca como `confirmed`.
- **Heurística**: coincidencias de patrón dentro de cualquier valor, y campos no estándar. Se
  marcan como `heuristic`.
- Veredicto: `not_analyzed` (formato no compatible), `unknown` (estructura no legible sin hallazgos),
  `no_known_detections` (sin hallazgos; **no** significa que el archivo sea seguro),
  `suspicious_heuristic` (hay hallazgos). Nunca se usa `malicious_confirmed`: el módulo no detecta
  malware.
- Severidad: regla fija por tipo de campo (GPS: alta; autoría, copyright, números de serie,
  correos, rutas, DNI/NIE/SSN: media o alta; el resto: baja). No es una puntuación calculada.

## Patrones heurísticos (no identifican a personas)

Todas las coincidencias son heurísticas y se muestran como tales.

- **Usuario y ruta local**: `/home/<usuario>`, `/Users/<usuario>`, `C:\Users\<usuario>`. Se omiten
  cuentas genéricas (`Public`, `Default`, `Default User`, `All Users`, `Shared`, `Guest`).
- **Correo**: `[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`.
- **Teléfono internacional**: `+CC` seguido de 9 a 15 dígitos en grupos separados.
- **Teléfono español**: `[679]dd` con grupos de tres, separados por espacio, punto o guion.
  Sin separadores no se detecta, para evitar coincidencias con números arbitrarios.
- **DNI (España)**: 8 dígitos y letra; la letra de control se valida con la tabla módulo 23.
- **NIE (España)**: X/Y/Z, 7 dígitos y letra; la letra de control se valida igual.
- **SSN (EE. UU.)**: `ddd-dd-dddd` excluyendo áreas 000, 666 y 900-999. Solo validación de formato.

No hay patrones para otros países. Ampliar la lista exige añadir su validación en
`crates/katia-privacy/src/patterns.rs`.

## Enmascarado y persistencia

- La UI muestra valores enmascarados por defecto (`j***@e***.com`, `** (oculto)` para GPS). Un botón
  por fila y un botón global revelan el valor.
- El valor en claro viaja al frontend solo en la respuesta de `privacy_analyze` para permitir la
  revelación local. Vive en el estado de React y no se guarda.
- El `AnalysisResult` persistido (`privacy_analysis.result_json` y `investigation_history`) contiene
  solo valores enmascarados. Tests comprueban que no aparecen valores en claro.
- `privacy_clean_exports` guarda hashes, tamaños y contadores. No guarda rutas ni nombres de origen.

## Copia limpia (flujo)

1. `privacy_analyze` muestra la lista de elementos que se eliminarían (previsualización) y el SHA-256
   del original.
2. `privacy_export_clean(token, expected_sha256)`:
   - vuelve a leer el archivo y comprueba que su SHA-256 coincide con el de la previsualización;
     si no coincide, no escribe nada;
   - el backend abre el diálogo nativo de guardado (`tauri-plugin-dialog`, lado Rust) con un nombre
     sugerido `<nombre>_limpia.<jpg|png>`;
   - se rechaza cualquier destino que sea el original (misma ruta canónica o mismo inodo: enlace
     duro), cualquier symlink y cualquier directorio;
   - escribe la copia, la vuelve a leer del disco y compara su hash con el calculado en memoria;
   - vuelve a inspeccionar la copia y devuelve la comparación: hashes de ambos, tamaños, diferencia,
     número de elementos eliminados y hallazgos en el original y en la copia.
3. La copia se escribe sin sobrescribir el original. Si el usuario elige un archivo existente distinto
   del original, se reemplaza (la confirmación es el diálogo del sistema).

No existe un "grant de guardado" en `FileGrants`: el destino no pasa por el frontend, lo elige el
usuario en el diálogo del backend y la función `output::write_new_copy` aplica las restricciones.

## Modo sin conexión

El módulo es completamente local: no hace peticiones de red ni usa IA. Funciona con
`offline_mode` activado. No requiere claves de API.

Nada se envía a proveedores externos. La explicación de riesgos con IA pertenece al módulo `ai`;
este módulo solo ofrece recomendaciones fijas en `result.recommendations`.

## Límites y limitaciones

- Solo se analizan metadatos y cadenas de metadatos. El contenido visible (píxeles, texto dentro de
  una imagen, cuerpo de un documento) no se analiza, y la copia limpia no lo modifica.
- La limpieza no está disponible para TIFF, HEIF, PDF ni OOXML. El análisis lo indica en
  `plan.reason` y en las recomendaciones.
- JPEG con marcador EOI ausente no se limpia (riesgo de corromper la imagen). Los APP1 desconocidos se
  conservan y se declaran como limitación.
- XMP extendido (`http://ns.adobe.com/xmp/extension/`) se elimina en la copia pero no se analiza.
- `docProps/custom.xml` de OOXML no se lee.
- Los PDF cifrados no se inspeccionan. lopdf carga el documento completo en memoria; el tamaño máximo
  lo fija `AppSettings.max_file_size_mb`. El XMP del catálogo se descomprime con límite de 4 MiB.
- OOXML: cada parte se limita a 4 MiB y el paquete a 2000 entradas.
- PNG: los CRC se verifican y se declaran si fallan; la copia conserva los chunks tal cual.
- Los patrones de texto solo se buscan en valores de metadatos extraídos, no en el archivo completo.
- Un hallazgo de presencia en un campo estándar no implica que el valor sea personal; un patrón
  coincidente no implica que sea un dato personal real.

## Comandos Tauri

Registrar en `generate_handler!` (`src-tauri/src/lib.rs`). Los argumentos se pasan en el mismo nombre
(`token`, `expected_sha256`, `limit`).

```rust
pub async fn privacy_analyze(state: State<'_, AppState>, token: String) -> KatiaResult<PrivacyAnalysis>
pub async fn privacy_export_clean(app: AppHandle, state: State<'_, AppState>, token: String, expected_sha256: String) -> KatiaResult<CleanExportReport>  // rename_all = "snake_case"
pub async fn privacy_list_analyses(state: State<'_, AppState>, limit: Option<u32>) -> KatiaResult<Vec<PrivacyAnalysisSummary>>
```

Herramientas (descriptores en `katia_privacy::tool_descriptors()`, a registrar en `build_registry()`):

- `privacy_inspect`: permiso `ReadGrantedFile`.
- `privacy_clean_copy`: permisos `ReadGrantedFile` y `WriteCopy`. No requiere confirmación adicional:
  el diálogo de guardado la sustituye y nunca escribe sobre el original.

Auditoría: `tool.executed` (inspección), `privacy.clean_copy_created` (copia). Ambas en
`audit_events` sin rutas: solo hashes.

Migración: `privacy_analysis` y `privacy_clean_exports` (ver `migrations/0013_privacy.sql`).

## Verificación

- `cargo test -p katia-privacy`: 39 tests, con fixtures generados en el test (JPEG, PNG, PDF creado
  con lopdf, OOXML creado con zip). Incluyen: lectura de GPS decimal, comprobación de que la copia
  JPEG conserva los datos de entropía byte a byte, CRC de PNG, validación de DNI/NIE/SSN, rechazo de
  escritura sobre el original y sobre un enlace duro, persistencia sin valores en claro.
- `cargo clippy -p katia-privacy --all-targets`: sin avisos.
- Comandos de src-tauri: compilados y probados (2 tests) en un crate auxiliar que incluye por ruta
  `state.rs`, `grants.rs` y `commands/privacy.rs`.
