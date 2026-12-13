# Módulo: Inteligencia de amenazas (`katia-threat-intel`)

Spec: §6.1 "Threat Intelligence Center". Página: `frontend/src/pages/threat-intel/`.

## Qué funciona

- Clasificación local y validación estricta de indicadores: IPv4, IPv6, dominio (ASCII, etiquetas validadas,
  TLD alfabético), URL (solo http/https, sin credenciales) y hashes por longitud exacta y hexadecimal:
  SHA-256 (64), SHA-1 (40), MD5 (32). Los hashes y dominios se normalizan a minúsculas.
- Consulta a las fuentes configuradas mediante `lookup_indicator` (ver API). Cada fuente se consulta por separado;
  un fallo solo afecta a esa fuente.
- Veredictos (nunca "seguro" a partir de la ausencia de datos):
  - `malicious_confirmed`: solo si una fuente declara el registro como malicioso (URLhaus, URL o hash).
  - `suspicious_heuristic`: coincidencias sin confirmar (asociación de host en URLhaus, lista local importada, fuente HTTP configurable).
  - `unknown`: al menos una fuente ha fallado y no hay coincidencias.
  - `no_known_detections`: las fuentes consultadas han respondido que no tienen registros. Se indica explícitamente que no equivale a seguro.
  - `not_analyzed`: no se consultó ninguna fuente (sin conexión sin caché, sin configurar, o sin cobertura del tipo).
- Caché local con TTL de 6 horas (`cache_entries`, espacio `ti:<fuente>`). Cada resultado en caché muestra su fecha de obtención
  y una limitación que indica que puede no reflejar el estado actual.
- Historial de consultas en `investigation_history` (herramienta `threat_lookup`).
- Clasificación manual (sin clasificar, benigno, sospechoso, malicioso), notas de investigación (máx. 10 000 caracteres)
  y relaciones entre indicadores (`resuelve a`, `contiene`, `se comunica con`, `relacionado con`), visibles en ambos sentidos.
  La clasificación manual se etiqueta como manual y nunca se presenta como detección.
- Exportación JSON y CSV del resultado y del registro del indicador. El CSV neutraliza celdas que empiezan por `= + - @`,
  tabulador o retorno de carro (anteponiendo `'`).
- El servidor de una URL se extrae localmente como evidencia (`local:url_parser`).

## Comportamiento sin conexión y en línea

- `AppSettings.offline_mode` impide cualquier petición remota. Las fuentes locales siguen funcionando.
- Sin conexión, las respuestas remotas se muestran desde caché con su antigüedad y estado `offline`.
  Si no hay caché, la fuente figura como "no consultada" y el veredicto no puede ser "sin detecciones".
- En línea, un resultado de caché vigente se reutiliza sin contactar con la fuente. Un resultado caducado se vuelve a consultar.
- Si `confirm_external_transmission` está activo, una consulta que enviaría el indicador a una fuente remota
  requiere `confirmed = true`. Sin confirmación se devuelve `confirmation_required` antes de cualquier petición.

## Limitaciones

- No hay puntuación numérica ni "riesgo" calculado: el nivel de riesgo se deriva solo del veredicto.
- Las URLhaus no publica límites de uso ni términos en la documentación consultada; la app lo indica tal cual.
- Hosts IPv6 e indicadores SHA-1 no se consultan en URLhaus (la API no los documenta como parámetros).
- La integración con el inspector de enlaces no está conectada. Se expone `lookup_indicator` para que el integrador la conecte.
  Este crate no depende de `katia-link-inspector`.
- La exportación devuelve el contenido al frontend, que guarda el archivo mediante Blob. No se escribe en rutas elegidas por el backend.

## API pública (Rust)

```rust
pub async fn lookup_indicator<C: TtlCache>(
    raw: &str,                       // cualquier indicador soportado; se valida aquí
    manager: &SourceManager,         // katia_integrations::SourceManager
    cache: &C,                       // p. ej. katia_database::cache::SqliteCache
    pool: &SqlitePool,               // historial, indicadores
    options: LookupOptions,          // { offline, confirmed, require_confirmation, now }
) -> KatiaResult<AnalysisResult>;
```

Devuelve `Err(ConfirmationRequired)` si hace falta confirmar un envío remoto. Los fallos de fuente aparecen en el resultado, no como error.

## Comandos Tauri (registrados en `generate_handler!`)

Archivo: `src-tauri/src/commands/threat.rs`. Argumentos en camelCase desde JavaScript.

| Comando | Firma Rust |
|---|---|
| `threat_classify` | `(value: String) -> KatiaResult<IndicatorInfo>` |
| `threat_lookup` | `(value: String, confirmed: Option<bool>) -> KatiaResult<AnalysisResult>` |
| `threat_recent_lookups` | `(limit: Option<u32>) -> KatiaResult<Vec<RecentLookup>>` |
| `threat_get_indicator` | `(value: String) -> KatiaResult<IndicatorDetail>` |
| `threat_set_classification` | `(value: String, classification: Classification) -> KatiaResult<IndicatorDetail>` |
| `threat_add_note` | `(value: String, body: String) -> KatiaResult<IndicatorDetail>` |
| `threat_delete_note` | `(note_id: String) -> KatiaResult<()>` |
| `threat_add_relation` | `(source_value: String, target_value: String, relation_kind: RelationKind, note: Option<String>) -> KatiaResult<IndicatorDetail>` |
| `threat_delete_relation` | `(relation_id: String) -> KatiaResult<()>` |
| `threat_export_result` | `(format: ExportFormat, result: AnalysisResult) -> KatiaResult<String>` |
| `threat_export_indicator` | `(value: String, format: ExportFormat) -> KatiaResult<String>` |

`threat_lookup` registra auditoría (`threat.lookup`) con el tipo de indicador, nunca su valor.

## Persistencia

Migración `migrations/0020_threat_intel.sql`: `threat_indicators`, `investigation_notes`, `indicator_relations`,
además de `intelligence_sources` y `local_feed_entries` (usadas por `katia-integrations`).

## Claves de API

Este módulo no maneja claves directamente. Las fuentes que las requieren se configuran en la página de integraciones
(ver `docs/modules/integrations.md`).

## Pruebas

- `cargo test -p katia-threat-intel`: IOC, cadena de consulta con base de datos real, caché sin conexión, confirmación,
  notas, relaciones, exportación y neutralización CSV.
