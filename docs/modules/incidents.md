# Investigación de incidentes (`katia-incidents`)

Espacio de investigación para documentar incidentes de seguridad (spec §6.5). No es un gestor de
notas: cada elemento de evidencia conserva origen, fecha de importación, identificador único,
hash SHA-256 cuando es un archivo, e historial de cambios.

## Qué funciona

- **Casos**: nombre, identificador único generado (`INC-AAAAMMDD-XXXXXX`), descripción, fecha de
  apertura, estado (abierto, en investigación, contenido, resuelto, cerrado), prioridad, categoría,
  observaciones, evidencias, indicadores asociados y cronología.
- **Evidencias**:
  - Archivos y capturas importados desde un token de concesión (`pick_file`). El original se abre en
    solo lectura y nunca se modifica. Se calcula SHA-256, tamaño y fecha de importación.
  - Copia opcional en la bóveda del caso (`<datos>/incident_vault/<identificador>/EV-XXXX.bin`). Se
    crea con `create_new` (nunca sobrescribe), se relee y se compara su hash antes de aceptarla, y
    queda de solo lectura. Si la verificación falla, la copia se elimina.
  - Capturas: solo se aceptan PNG, JPEG, GIF o WEBP, comprobados por firma binaria, no por extensión.
  - Hashes (MD5, SHA-1 o SHA-256, se detecta por longitud), dominios, URLs, IPs y notas técnicas.
  - Resultados de otros módulos: `import_analysis_result(service, case_id, &AnalysisResult)` guarda el
    JSON completo y sus indicadores. El veredicto y la confianza se conservan tal cual; no se
    reinterpretan.
- **Cronología**: fecha del evento (UTC), evento, evidencia vinculada, autor, fuente y descripción.
  Ordenada por fecha. La entrada de una hora local se interpreta en el equipo y se guarda en UTC.
- **Relaciones** entre dominio, IP, archivo, hash, URL, evento y caso. Los extremos se validan y se
  comprueba que existen en el caso (archivos y eventos) o que el identificador de caso existe.
  Vista visual en SVG (disposición circular determinista, sin dependencias nuevas).
- **Integridad**:
  - Los campos de integridad de una evidencia (`sha256`, `value`, `imported_at`, `vault_file`, etc.)
    no pueden modificarse; un trigger SQLite lo impide aunque se use SQL directo.
  - Las evidencias, entradas de cronología y relaciones no se borran: se **retiran** con un motivo
    obligatorio, y siguen visibles y exportables como retiradas.
  - `incident_change_log` es append-only (triggers `UPDATE`/`DELETE` rechazados). Cada cambio guarda
    el valor anterior y el nuevo.
  - Cada operación importante escribe un evento en `audit_events` (sin rutas, sin contenido).
- **Exportación** (el backend abre el diálogo de guardado; el frontend nunca da una ruta):
  - JSON estructurado (`format: katia.incidents/1`), con limitaciones declaradas.
  - CSV de indicadores, de cronología y de inventario de evidencias. Cabecera UTF-8 con BOM.
  - Informe HTML imprimible. Todo el contenido de usuario se escapa; no carga recursos remotos
    (CSP `default-src 'none'`, sin scripts, sin imágenes externas). Las capturas se listan con su
    hash, no se incrustan.

## Sin conexión y sin IA

- Todo el módulo es local. No hace peticiones de red y no necesita claves de API ni IA.
- Funciona con `offline_mode` activo.

## Limitaciones

- Los archivos se leen enteros en memoria, con el límite `max_file_size_mb` de los ajustes.
- La ruta original no se guarda en la base de datos; solo el nombre del archivo. Esto evita exponer
  rutas en exportaciones, pero impide volver a localizar el original desde KATIA.
- No hay deduplicación: importar dos veces el mismo archivo crea dos evidencias con el mismo SHA-256.
- Las zonas horarias se asumen UTC cuando la fecha no lleva desplazamiento.
- Dominios: solo ASCII (los internacionales deben darse en punycode).
- No hay cifrado de la bóveda; depende de los permisos del sistema de archivos del directorio de datos.
- Las fechas de cronología se guardan con precisión de milisegundos.
- El frontend mantiene su propia tabla de comandos (`services/incidents.ts`), porque
  `services/tauri.ts` es compartido.

## Permisos y herramientas

| Herramienta (`ToolDescriptor`) | Permisos | Uso |
|---|---|---|
| `incident_case_edit` | `ModifyData` | Casos, evidencias manuales, cronología, relaciones, retiradas |
| `incident_evidence_import` | `ReadGrantedFile`, `WriteCopy`, `ModifyData` | Importación de archivos y capturas |
| `incident_export` | `WriteCopy` | Exportaciones |

Las tres se registran con `katia_incidents::tool_descriptors()`. Cada comando las autoriza con
`ToolRegistry::authorize_call` antes de ejecutar nada. Ninguna requiere confirmación.

## Comandos Tauri (`src-tauri/src/commands/incidents.rs`)

Argumentos en snake_case. Todos están registrados en `generate_handler!`.

```text
incident_list_cases() -> Vec<CaseSummary>
incident_create_case(input: NewCase) -> IncidentCase
incident_get_case(case_id: String) -> CaseDetail
incident_update_case(case_id: String, patch: CasePatch) -> IncidentCase
incident_add_manual_evidence(case_id: String, input: NewEvidence) -> EvidenceItem
incident_import_evidence(case_id: String, grant_token: String, input: ImportEvidenceInput) -> EvidenceItem
incident_update_evidence(case_id: String, evidence_id: String, patch: EvidencePatch) -> EvidenceItem
incident_remove_evidence(case_id: String, evidence_id: String, reason: String) -> ()
incident_add_timeline_entry(case_id: String, input: NewTimelineEntry) -> TimelineEntry
incident_update_timeline_entry(case_id: String, entry_id: String, patch: TimelinePatch) -> TimelineEntry
incident_remove_timeline_entry(case_id: String, entry_id: String, reason: String) -> ()
incident_add_relation(case_id: String, input: NewRelation) -> Relation
incident_remove_relation(case_id: String, relation_id: String, reason: String) -> ()
incident_export(case_id: String, format: ExportFormat) -> Option<ExportReceipt>
```

`ImportEvidenceInput` = `{ kind: "file" | "screenshot", label?, origin, store_copy }`.
`ExportFormat` = `json | indicators_csv | timeline_csv | inventory_csv | html_report`.

## Integración para otros módulos

```rust
let service = katia_incidents::service::IncidentService::new(pool, audit_sink, vault_root);
katia_incidents::service::import_analysis_result(&service, case_id, &result).await?;
```

## Persistencia

Migración `migrations/0024_incidents.sql`: tablas `incident_cases`, `incident_evidence`,
`incident_timeline`, `incident_relations`, `incident_change_log`. Los repositorios son privados al
crate (`repo.rs`) y usan consultas en tiempo de ejecución.

## Pruebas

- Unitarias: validación (dominios, IPs, URLs, hashes, fechas), bóveda (SHA-256, firmas de imagen, copia
  verificada, nombres seguros), exportación (escape HTML, CSV con guardas de fórmulas).
- Integración (`crates/katia-incidents/tests/incidents.rs`): base SQLite real con migraciones; importación
  con comprobación de que el original no cambia; triggers de integridad; retiradas; cronología;
  relaciones; exportaciones; auditoría.
- Frontend: `pages/incidents/graph.test.ts` (disposición del grafo).
