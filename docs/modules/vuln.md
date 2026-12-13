# Módulo vuln: analizador de vulnerabilidades y dependencias

Crate: `katia-vulnerability`. Comandos: `src-tauri/src/commands/vuln.rs`. Migración: `migrations/0023_vulnerability.sql`.
Página: `frontend/src/pages/vulnerability/`. Servicio y tipos: `services/vuln.ts`, `types/vuln.ts`. Especificación: §6.4.

## Qué funciona

- **Lectura de dependencias** en 11 formatos. Cada formato se lee solo en el subconjunto indicado; lo que
  queda fuera se marca como "no analizado" con el motivo, nunca se omite en silencio.
- **Consulta a OSV.dev** por (ecosistema, paquete, versión exacta): consulta por lotes con paginación,
  recuperación del registro completo por identificador, caché SQLite con TTL de 24 h.
- **Resultado por vulnerabilidad**: identificador y alias, paquete y versión, dependencia directa o transitiva
  (cuando el formato lo indica), rango afectado, versiones corregidas documentadas, gravedad tal como la da la
  fuente, descripción, referencias (texto, no enlaces abiertos) y estado de verificación.
- **Historial** de análisis en `vulnerability_scans` y `vulnerability_findings`, más una entrada en
  `investigation_history`. **Comparación** entre dos análisis: nuevos, resueltos y sin cambios (por
  identidad de hallazgo: id, ecosistema, paquete, versión).
- **Informe** en Markdown de un análisis guardado (texto para mostrar o copiar).
- **Recomendaciones** de actualización como texto. No se modifica ningún archivo ni se actualiza ningún paquete.

## Formatos soportados

| Formato | Subconjunto fiable | Directa / transitiva |
|---|---|---|
| `Cargo.lock` | Versiones 1 a 4. Solo registro crates.io; git y rutas se omiten con aviso. | Sí: dependencias del paquete local (sin `source`). |
| `Cargo.toml` | Solo versiones exactas `=x.y.z`. Los rangos (`"1.0"`) no son analizables sin `Cargo.lock`. | Declaradas = directas. |
| `package-lock.json` | `lockfileVersion` 2 y 3. La versión 1 se rechaza. | Sí: `packages[""]` y `node_modules/<nombre>` de primer nivel. |
| `pnpm-lock.yaml` | `lockfileVersion` 6 o superior (`importers`). Claves con sufijos de peer (`(...)`, `_...`) normalizadas. | Sí: importer `.`. |
| `yarn.lock` | Yarn classic v1 y Yarn Berry (v2+). Entradas de workspace y enlaces se omiten. | No: el lockfile no enlaza con `package.json`. |
| `requirements.txt` | Solo `paquete==versión`. Rangos, URLs, rutas y opciones de pip se omiten con aviso. | Todas se consideran directas (están declaradas). |
| `pyproject.toml` | `[project].dependencies`, `[project.optional-dependencies]`, `[tool.poetry.dependencies]` con versión exacta. | Declaradas = directas. |
| `poetry.lock` | Bloques `[[package]]`. | No: el formato no lo indica. |
| `uv.lock` | Paquetes del registro PyPI. La raíz (`virtual`/`editable`) lista las directas. | Sí, si hay raíz. |
| `go.mod` | Líneas y bloques `require`. Se ignoran `replace`, `exclude` y `retract`. | `// indirect` = transitiva. |
| `go.sum` | Líneas de módulo sin `/go.mod`. | No: el formato no lo indica. |

Los nombres se reconocen por nombre exacto de archivo. Los formatos no listados no se admiten.
El archivo se lee con el límite `max_file_size_mb` de la configuración y debe ser UTF-8.

## Integración con OSV.dev

- Endpoints (API v1, según https://google.github.io/osv.dev/):
  - `POST /v1/querybatch`: cuerpo `{"queries": [{"package": {"name", "ecosystem"}, "version", "page_token"?}]}`.
    Respuesta `{"results": [{"vulns": [{"id", "modified"}], "next_page_token"?}]}`, un resultado por consulta y en
    el mismo orden. La paginación reenvía solo las consultas que devolvieron `next_page_token`.
  - `GET /v1/vulns/{id}`: registro completo (`summary`, `details`, `aliases`, `severity`, `affected`, `references`,
    `withdrawn`).
- Ecosistemas enviados: `crates.io`, `npm`, `PyPI`, `Go`.
- Límites: lotes de hasta 500 consultas (la página de OSV no documenta un máximo; 500 es un valor conservador
  local), hasta 5 páginas por consulta, hasta 2000 detalles por análisis, respuesta máxima de 8 MiB por lote y
  2 MiB por registro, timeout de 15 s por petición (5 s de conexión), 3 intentos solo para fallos transitorios
  (timeout, red, HTTP 429 y 5xx), análisis completo limitado a 180 s.
- Cliente: solo HTTPS, sin seguir redirecciones, solo contra `https://api.osv.dev`. Los identificadores se validan
  (ASCII, sin `/`) antes de construir la URL.
- Fallos parciales: si falla un lote, solo afecta a sus consultas; si falla una consulta sin caché, queda
  "sin datos" y el veredicto es desconocido. Si falla la red al pedir detalles, se dejan de pedir los demás y
  se usa la caché (aunque esté caducada, marcada como tal).

### Caché

- Espacio de nombres `osv` en `cache_entries`, TTL de 24 h. Dos claves: `query|<ecosistema>|<paquete>|<versión>`
  (lista de identificadores) y `vuln|<id>` (registro normalizado).
- Solo se guardan resultados completos; una paginación incompleta no se cachea.

## Modo sin conexión

- Con `AppSettings.offline_mode` activado no se realiza ninguna petición. Se usa solo la caché.
- Cada consulta indica su procedencia: `live` (en vivo), `cached` (caché vigente), `stale` (caché caducada) o
  `unavailable` (sin datos). Las consultas `stale` se marcan con la fecha de sus datos.
- Un análisis con datos caducados nunca presenta el resultado como actual: el veredicto pasa a desconocido, la
  fecha de los datos más antiguos aparece en el resumen y en las fuentes, y la interfaz avisa.

## Veredicto y severidad

- Veredicto del análisis:
  - `not_analyzed`: no hay dependencias con versión exacta.
  - `suspicious_heuristic`: hay al menos un hallazgo activo (no retirado). Es un criterio de este módulo: la
    fuente confirma que la versión figura como afectada, pero el veredicto no es "malicioso confirmado" porque
    eso se reserva a malware. Revisar si se quiere un veredicto propio para "vulnerabilidad confirmada por fuente".
  - `unknown`: sin hallazgos, pero hay consultas sin datos, datos caducados, paginación incompleta o dependencias no analizadas.
  - `no_known_detections`: sin hallazgos y sin huecos. Nunca significa "seguro".
- Gravedad: solo la etiqueta que da la fuente (`CRITICAL`, `HIGH`, `MODERATE`/`MEDIUM`, `LOW`). Sin etiqueta, riesgo
  desconocido. Los vectores CVSS se muestran tal cual; **KATIA no calcula puntuaciones**.
- Los registros retirados (`withdrawn`) aparecen en la lista pero no cuentan para el veredicto ni el riesgo.
- Un hallazgo no demuestra explotabilidad. El texto de la interfaz y del análisis lo repite.

## Persistencia

- `vulnerability_scans`: cabecera del análisis, veredicto, riesgo, contadores y el informe completo en JSON.
  Guarda el nombre del archivo (no la ruta) y su SHA-256.
- `vulnerability_findings`: un registro por hallazgo, con el JSON completo, usado para comparar.
- Borrado en cascada desde el análisis. No se guarda el contenido del archivo de dependencias.

## Comandos

Todos reciben argumentos en snake_case (`rename_all`). Ninguno acepta rutas.

| Comando | Firma (Rust) | Notas |
|---|---|---|
| `vuln_scan_file` | `(state, grant_token: String) -> KatiaResult<VulnScanReport>` | Requiere token de `pick_file`. Guarda análisis, historial y auditoría. |
| `vuln_list_scans` | `(state, limit: Option<u32>) -> KatiaResult<Vec<ScanSummary>>` | Por defecto 50, máximo 200. |
| `vuln_get_scan` | `(state, scan_id: String) -> KatiaResult<VulnScanReport>` | `scan_id` debe ser UUID. |
| `vuln_compare_scans` | `(state, base_scan_id: String, other_scan_id: String) -> KatiaResult<ScanComparison>` | |
| `vuln_scan_markdown` | `(state, scan_id: String) -> KatiaResult<String>` | Informe en Markdown. |

Herramienta para agentes: `katia_vulnerability::tool_descriptor()` (`vulnerability_scan`; permisos
`ReadGrantedFile` y `NetworkRead`; modifica datos porque guarda el historial, por lo que exige `ModifyData`).

## Requisitos de API key

Ninguno. OSV.dev es público y no requiere clave. No hay configuración de integración para este módulo.

## Limitaciones

- La coincidencia de versión la realiza OSV.dev; KATIA no reevalúa rangos.
- Solo se analizan versiones exactas. Los rangos de `Cargo.toml`, `package.json`, `pyproject.toml` (Poetry) y
  `requirements.txt` sin `==` no se consultan.
- `yarn.lock`, `poetry.lock` y `go.sum` no indican qué dependencias son directas: aparecen como "no determinada".
- Las dependencias de `git`, rutas o registros no estándar se omiten con aviso.
- El análisis se limita a 20 000 dependencias distintas por archivo.
- La comparación es por hallazgo; no compara versiones de dependencias entre análisis.
- Solo hay una fuente (OSV.dev). La interfaz `VulnSource` está preparada para añadir otras.
- Las pruebas de red están marcadas `#[ignore]`: `cargo test -p katia-vulnerability --lib -- --ignored osv_live`.
