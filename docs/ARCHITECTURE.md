# Arquitectura de KATIA

Monolito modular. Una aplicación de escritorio local (Tauri 2). Sin servidores externos obligatorios.
Rust es el núcleo; React + TypeScript la interfaz. Toda operación técnica la ejecutan motores
locales y reglas deterministas; la IA solo interpreta y explica.

## Mapa de módulos

```
Cargo.toml                 Workspace raíz (versiones compartidas en [workspace.dependencies])
src-tauri/                 Aplicación Tauri: setup, estado, grants de archivos, comandos registrados
  src/lib.rs               Builder: plugins, setup, generate_handler! (SOLO comandos reales)
  src/state.rs             AppState { database, audit, settings, registry, jobs, grants }
  src/grants.rs            FileGrants: tokens opacos para archivos elegidos por el usuario
  src/commands/            Comandos Tauri. mod.rs = núcleo; un archivo por área (ver tabla)
  capabilities/default.json   Permisos mínimos (core:default)
crates/
  katia-core/              Núcleo compartido: error, resultado, configuración, permisos,
                           herramientas, jobs, caché (trait), secretos, safe_fs, eventos, logs
  katia-audit/             Modelo AuditEvent + trait AuditSink (solo `record`; sin update/delete)
  katia-database/          SQLite (sqlx, runtime queries): pool WAL, migraciones, repositorios
  katia-link-inspector/    ┐
  katia-phishing/          │
  katia-file-inspector/    │
  katia-privacy/           │  Crates de dominio. Cada uno implementa su herramienta y
  katia-exposure/          │  declara sus dependencias explícitas.
  katia-threat-intel/      │
  katia-integrations/      │
  katia-malware-analysis/  │
  katia-web-audit/         │
  katia-vulnerability/     │
  katia-incidents/         │
  katia-ai/                │
  katia-agents/            ┘
migrations/                Migraciones SQL versionadas (embebidas con sqlx::migrate!)
frontend/                  Vite root: React, TypeScript, Tailwind CSS v4
  src/routes.ts            Fuente única de rutas y navegación (sidebar + router)
  src/router.tsx           createHashRouter (ver "Enrutado")
  src/services/tauri.ts    CommandMap tipado + command() para invocar comandos
  src/types/               Espejo manual de los modelos Rust (result.ts, app.ts)
  src/components/          layout/, result/ (ResultLayout, badges), ui/ (primitivas)
  src/pages/<slug>/        Una carpeta por página, export default
docs/                      Esta documentación
```

Los crates de dominio dependen de `katia-core` (y de `katia-audit` si auditan). `katia-database`
depende de `katia-core` y `katia-audit`. Ningún crate de dominio depende de `src-tauri`.

## Propiedad por área

Cada área tiene un único propietario. Solo ese agente modifica sus archivos. Los cambios en
archivos compartidos (`commands/mod.rs`, `lib.rs`, `state.rs`, `routes.ts`, `services/tauri.ts`,
`types/`, `migrations/0001_core.sql`, `Cargo.toml` raíz) se coordinan con el fundacional.

| Área | Crate | Comandos (`src-tauri/src/commands/`) | Migración | Página | Servicio / tipos (frontend) |
|---|---|---|---|---|---|
| link | katia-link-inspector | `link.rs` | `migrations/0010_link.sql` | `frontend/src/pages/link-inspector/` | `services/link.ts`, `types/link.ts` |
| phishing | katia-phishing | `phishing.rs` | `migrations/0011_phishing.sql` | `frontend/src/pages/phishing/` | `services/phishing.ts`, `types/phishing.ts` |
| file | katia-file-inspector | `file.rs` | `migrations/0012_file.sql` | `frontend/src/pages/file-safety/` | `services/file.ts`, `types/file.ts` |
| privacy | katia-privacy | `privacy.rs` | `migrations/0013_privacy.sql` | `frontend/src/pages/privacy/` | `services/privacy.ts`, `types/privacy.ts` |
| exposure | katia-exposure | `exposure.rs` | `migrations/0014_exposure.sql` | `frontend/src/pages/exposure/` | `services/exposure.ts`, `types/exposure.ts` |
| threat | katia-threat-intel + katia-integrations | `threat.rs` | `migrations/0020_threat_intel.sql` | `frontend/src/pages/threat-intel/`, `frontend/src/pages/integrations/`, `frontend/src/pages/settings/IntegrationsSection.tsx` | `services/threat.ts`, `types/threat.ts` |
| malware | katia-malware-analysis | `malware.rs` | `migrations/0021_malware.sql` | `frontend/src/pages/malware/` | `services/malware.ts`, `types/malware.ts` |
| web | katia-web-audit | `web.rs` | `migrations/0022_web_audit.sql` | `frontend/src/pages/web-audit/` | `services/web.ts`, `types/web.ts` |
| vuln | katia-vulnerability | `vuln.rs` | `migrations/0023_vulnerability.sql` | `frontend/src/pages/vulnerability/` | `services/vuln.ts`, `types/vuln.ts` |
| incidents | katia-incidents | `incidents.rs` | `migrations/0024_incidents.sql` | `frontend/src/pages/incidents/` | `services/incidents.ts`, `types/incidents.ts` |
| ai | katia-ai | `ai.rs` | `migrations/0002_ai.sql` | `frontend/src/pages/ai-assistant/`, `frontend/src/pages/settings/AiProvidersSection.tsx` | `services/ai.ts`, `types/ai.ts` |
| agents | katia-agents | `agents.rs` | Sin archivo reservado (coordinar con `ai`) | `frontend/src/pages/agents/` | `services/agents.ts`, `types/agents.ts` |
| core | (katia-core, katia-audit, katia-database) | `commands/mod.rs` | `migrations/0001_core.sql` | `pages/dashboard`, `pages/history`, `pages/settings`, `pages/activity` | `services/tauri.ts`, `types/app.ts`, `types/result.ts` |

Cada área tiene su servicio (`frontend/src/services/<área>.ts`) y sus tipos (`frontend/src/types/<área>.ts`).
La lista de herramientas registradas y sus descriptores está en la sección "Herramientas registradas".

## Registro de comandos

1. Un comando existe solo cuando está en `tauri::generate_handler!` dentro de `src-tauri/src/lib.rs`.
   Los placeholders no se registran.
2. Cada comando nuevo se añade a `CommandMap` en `frontend/src/services/tauri.ts` con sus tipos de
   argumento y resultado. Los nombres de argumentos coinciden con los parámetros Rust.
3. Las herramientas se registran explícitamente en `build_registry()` (`src-tauri/src/state.rs`) con
   un `ToolDescriptor`. El registro es la única puerta de entrada para agentes y la UI.
4. Los errores se devuelven como `KatiaError`, que serializa `{ code, message }`. El frontend lo
   convierte en `KatiaCommandError`.

Comandos núcleo registrados: `get_app_info`, `get_settings`, `update_settings`, `list_tools`,
`list_audit_events`, `get_source_status`, `pick_file`.

## Herramientas registradas

Diez herramientas de seguridad y 20 descriptores (`ToolDescriptor`) registrados en `build_registry()`
(`src-tauri/src/state.rs`). Detalle de cada una en `docs/modules/`.

| Herramienta | Descriptores |
|---|---|
| link (`link.md`) | `link_inspect`, `link_remote_check`, `link_qr_read` |
| file (`file.md`) | `file_inspect` |
| phishing (`phishing.md`) | `phishing_analyze_text`, `phishing_analyze_file` |
| privacy (`privacy.md`) | `privacy_inspect`, `privacy_clean_copy` |
| exposure (`exposure.md`) | `exposure_email_check`, `exposure_domain_dns_check`, `exposure_domain_ownership_check`, `exposure_domain_breach_check` |
| threat (`threat.md`) | `threat_lookup` |
| malware (`malware.md`) | `malware_analyze`, `yara_import_rules` |
| web (`web.md`) | `web_audit` |
| vuln (`vuln.md`) | `vulnerability_scan` |
| incidents (`incidents.md`) | `incident_case_edit`, `incident_evidence_import`, `incident_export` |

Los comandos de cada herramienta están en `generate_handler!` (`src-tauri/src/lib.rs`). La lista de
herramientas que pueden usar los agentes está en `docs/modules/agents.md`.

## Modelo de resultados

Todas las herramientas devuelven `AnalysisResult` (`crates/katia-core/src/result.rs`), espejado en
`frontend/src/types/result.ts`. Cualquier cambio en el modelo se hace en ambos archivos a la vez.

- Veredictos (cinco, nunca colapsados): `malicious_confirmed`, `suspicious_heuristic`,
  `no_known_detections`, `not_analyzed`, `unknown`.
- `no_known_detections` significa "ninguna fuente o heurística lo marcó". **No** significa seguro.
- Confianza: `confirmed`, `heuristic`, `ai_interpretation`. Las interpretaciones de IA nunca se
  presentan como detecciones.
- Fuentes: cada `SourceStatus` distingue conectada, desconectada, error, no configurada y sin conexión.
  Resultado negativo, ausencia de datos y fallo de proveedor son estados distintos.

## Modelo de grants de archivos

Ningún comando acepta rutas del frontend.

1. El frontend llama a `pick_file`. El backend abre el diálogo nativo (`tauri-plugin-dialog`, lado Rust).
2. El backend valida el archivo (`safe_fs::validate_regular_file`: sin symlinks, solo ficheros
   regulares, tamaño máximo) y devuelve un token opaco (UUID v4).
3. Los comandos de herramientas reciben solo el token. `FileGrants::resolve` lo traduce a una ruta
   interna y **revalida** el archivo en cada uso.
4. Los tokens caducan a los 30 minutos y son como máximo 32; el más antiguo se expulsa.
5. Las rutas canónicas nunca llegan al frontend. Los mensajes de error no contienen rutas completas.

## Reglas SSRF (aplican a todo cliente de red)

Pendientes de implementación en el cliente controlado (lo implementará el agente de enlaces; lo
reutilizarán web y fuentes). Son obligatorias:

- Bloquear loopback, redes privadas, link-local y endpoints de metadatos de nube.
- Controlar la resolución DNS y validar la IP resuelta, no solo el nombre.
- Revalidar cada redirección; límite de redirecciones.
- Límites de tamaño y de tiempo en cada petición.
- No abrir URLs automáticamente. La vista previa requiere decisión del usuario.

## Modo sin conexión

- `AppSettings.offline_mode` impide cualquier petición de red de las herramientas.
- Las herramientas locales (archivos, hashes, metadatos, URLs, reglas, mensajes, historial,
  informes, configuración) funcionan sin Internet ni IA.
- Cuando una fuente no está disponible, su `SourceStatus` lo indica y el resultado muestra la
  antigüedad de los datos cacheados (`CacheEntry.fetched_at`). Nunca se presentan como actuales.
- Sin proveedor de IA, `ai_enabled` a falso: KATIA no depende de la IA para ninguna operación.

## Permisos y auditoría

- `Permission` declara lo que una herramienta necesita. `tools::authorize` lo comprueba en Rust
  antes de ejecutar: permisos, acceso de red, modificación de datos y confirmación.
- Toda transmisión externa exige confirmación, aunque el descriptor no lo marque.
- Los agentes tienen por defecto solo `ReadGrantedFile` y `NetworkRead`.
- `audit_events` es append-only: el trait `AuditSink` no tiene update ni delete, y triggers SQLite
  rechazan `UPDATE` y `DELETE` incluso con SQL directo.

## Persistencia

- SQLite en el directorio de datos de la aplicación (`katia.sqlite3`), modo WAL, `foreign_keys=ON`,
  `busy_timeout` de 5 s.
- Consultas en tiempo de ejecución (`sqlx::query*`). No se usan macros `query!`; no hace falta
  `DATABASE_URL` al compilar.
- Migraciones embebidas con `sqlx::migrate!("../../migrations")`, resuelto desde el manifiesto de
  `crates/katia-database`. Cada migración nueva requiere recompilar el crate.
- Marcas temporales en texto UTC de anchura fija (`katia-database::time_text`), ordenables.
- Secretos: nunca en la base de datos. Las claves viven en el almacén nativo del sistema
  (`katia-core::secrets`, keyring-core con Secret Service en Linux, Credential Manager en Windows
  y Keychain en macOS). La base de datos solo guarda el nombre de la entrada (`secret_ref`).

## Enrutado

Se usa `createHashRouter`. La aplicación se sirve desde el protocolo personalizado de Tauri, donde
las rutas basadas en historial devolverían 404 al recargar.

## Decisiones técnicas

- `typescript` fijado a 6.0.3: `typescript-eslint` 8.75 admite `<6.1.0`. TypeScript 7 queda pendiente
  hasta que el linter lo admita.
- `keyring-core` 1.1.0 con `zbus-secret-service-keyring-store` 1.0.1 (`rt-tokio-crypto-rust`) en
  Linux, `windows-native-keyring-store` 1.1.0 en Windows y `apple-native-keyring-store` 1.0.3
  (feature `keychain`) en macOS. `keyring` 4 exige instalar un almacén por defecto; no funciona sin él.
- `tauri` 2.13.1 (línea 2.x). La 3.0 existe solo en alfa.
- CSP: `default-src 'self'`, sin scripts remotos, `connect-src 'self' ipc: http://ipc.localhost`,
  sin fuentes remotas.
- Tailwind CSS v4 mediante `@tailwindcss/vite`; tokens en `frontend/src/index.css`.

## Cómo añadir una herramienta

1. Implementar el crate de dominio con su propio `Cargo.toml` (versiones explícitas en el crate).
2. Crear su migración en `migrations/` con el número reservado en la tabla.
3. Añadir el módulo de comandos en `src-tauri/src/commands/<área>.rs`, registrar el descriptor en
   `build_registry()` y añadir los comandos a `generate_handler!`.
4. Añadir la entrada a `CommandMap` y el servicio/tipos del frontend.
5. Sustituir el placeholder de la página, usando `ResultLayout` para resultados.
