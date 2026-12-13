# Módulo: Integraciones (`katia-integrations`)

Spec: §9 "Integraciones y fuentes externas" y §5.3 (YARA/ClamAV/reputación de hashes: no implementado aquí).
Página: `frontend/src/pages/integrations/` y `frontend/src/pages/settings/IntegrationsSection.tsx` (resumen).

## Arquitectura

- Trait `SourceAdapter`: `meta()` (nombre, tipo, autenticación, límites, términos, disponibilidad), `supports(kind)`,
  `lookup(indicator, ctx)` y `test(ctx)`.
- Resultados del adaptador: `Lookup::Listed { confirmed, … }`, `Lookup::NotListed` (respuesta negativa) o `Err` (fallo del proveedor).
  Una fuente que no cubre un tipo de indicador no devuelve nada: no es negativo ni fallo.
- Estados de fuente: `connected`, `disconnected`, `error`, `not_configured`, `offline`.
- `SourceManager` guarda la configuración en `intelligence_sources`, las claves en el almacén del sistema y gestiona las importaciones.
- Todas las fuentes son opcionales. Ninguna es dependencia del resto de la aplicación.

## Fuentes

### URLhaus (abuse.ch)

- Endpoints documentados usados: `POST /v1/url/`, `POST /v1/host/` (IPv4 o dominio), `POST /v1/payload/` (`sha256_hash` o `md5_hash`),
  y `GET /v1/urls/recent/limit/1/` para la prueba de conexión (no envía datos del usuario).
- Autenticación: cabecera `Auth-Key`, obligatoria en cada llamada. Clave gratuita en https://auth.abuse.ch/.
  Se guarda en el almacén del sistema con el nombre `integration/urlhaus`.
- `query_status = ok` en URL o hash: registro malicioso confirmado por la fuente. En host, asociación con URL
  de distribución de malware (no confirmada). `no_results`: respuesta negativa. Cualquier otro estado: fallo del proveedor.
- Límites y términos: la documentación no los publica. La app lo indica expresamente y enlaza los términos de abuse.ch sin resumirlos.
- No implementado: consultas por IPv6 ni por SHA-1, porque la API no los documenta como parámetros.

### Listas locales (CSV / JSON)

- Importación desde un archivo elegido con el diálogo nativo (token de concesión). Límite de 10 MiB y 50 000 filas.
- CSV: cabecera con `value`; `kind` y `label` opcionales. JSON: lista de objetos `{value, kind?, label?}` o `{"indicators": [...]}`.
- Validación estricta: cada valor debe clasificarse como indicador válido; un `kind` declarado debe coincidir.
  Las filas rechazadas se cuentan y se informan por número de línea, nunca con su contenido.
- Una nueva importación de la misma lista reemplaza la anterior en una transacción.
- Funciona sin conexión. Un acierto se marca como coincidencia no confirmada (heurística).

### HTTP genérico (shell configurable)

- Configuración: URL HTTPS con exactamente un marcador `{value}` (el valor se codifica en la URL), cabecera opcional para la clave
  (la clave va en la cabecera, nunca en la URL), y puntero JSON a un campo booleano: `true` = listado, `false`/`null` = no listado.
- Cualquier otro formato de respuesta es fallo del proveedor.
- La prueba de conexión envía el valor de ejemplo `example.com`, no datos del usuario.

### Fuentes no implementadas

- VirusTotal: no implementado, no es dependencia y no recibe subidas de archivos.
- OSV.dev, CVE, OSINT y proveedores comerciales: no están en este crate. El diseño permite añadirlos como adaptadores.

## Reglas de red (cliente SSRF)

`katia-integrations::net`:

- Solo HTTPS, sin credenciales en la URL, sin proxy del sistema, sin redirecciones.
- Se resuelve el nombre y se rechaza el destino si **alguna** dirección no es pública (loopback, privada, link-local incluido
  metadatos en 169.254.169.254, CGNAT, multicast, reservada, IPv4 mapeada, 6to4, NAT64). La conexión se fija a esas direcciones validadas.
- Timeouts: 8 s para conectar y 15 s total. Respuesta máxima de 1 MiB.
- Los errores nunca contienen la URL, cabeceras ni cuerpos de respuesta.

## Modo sin conexión y datos antiguos

- `offline_mode` bloquea todas las fuentes remotas (prueba y consulta). Las listas locales siguen funcionando.
- El estado de una fuente remota en modo sin conexión es `offline`. Su última sincronización es la última real.
- Los resultados de caché se muestran con su fecha de obtención (ver `docs/modules/threat.md`).

## Claves de API

- Se introducen una vez en la página de integraciones, se envían a Rust y se guardan en el almacén del sistema
  (`integration/<id>`). La base de datos solo guarda el nombre de la entrada (`secret_ref`).
- La UI nunca recibe el valor. La respuesta indica `has_api_key: true/false` y el campo se vacía tras guardarlo.
- Eliminar la clave borra la entrada del almacén.
- Sin almacén del sistema (por ejemplo, Secret Service no disponible), guardar la clave falla con error de secreto y no se almacena nada.
- Auditoría: `integration.key_updated` y `integration.key_removed` sin valor de clave.

## Comandos Tauri (registrados en `generate_handler!`)

Archivo: `src-tauri/src/commands/integrations.rs`.

| Comando | Firma Rust |
|---|---|
| `integrations_list_sources` | `() -> KatiaResult<Vec<SourceInfo>>` |
| `integrations_configure_source` | `(id: String, config: SourceConfigInput) -> KatiaResult<SourceInfo>` |
| `integrations_set_api_key` | `(id: String, api_key: String) -> KatiaResult<SourceInfo>` |
| `integrations_delete_api_key` | `(id: String) -> KatiaResult<SourceInfo>` |
| `integrations_test_source` | `(id: String) -> KatiaResult<SourceInfo>` |
| `integrations_list_local_feeds` | `() -> KatiaResult<Vec<FeedSummary>>` |
| `integrations_import_local_feed` | `(token: String, format: FeedFormat) -> KatiaResult<ImportReport>` |
| `integrations_delete_local_feed` | `(feed_name: String) -> KatiaResult<u64>` |

## Limitaciones

- No hay cola de reintentos ni programación de sincronizaciones: todas las consultas son bajo demanda.
- El adaptador HTTP genérico no conoce los límites ni los términos del servicio que se configure.
- La prueba de conexión de URLhaus depende de que la clave sea válida; un error de clave aparece como `Unavailable`.

## Pruebas

- `cargo test -p katia-integrations`: IOC, cliente SSRF (sin red), interpretación de respuestas, validación de listas y de configuración,
  y pruebas del gestor con SQLite real y un almacén de secretos en memoria que implementa el trait `SecretStore`.
- Prueba en red (ignorada por defecto): `KATIA_URLHAUS_KEY=... cargo test -p katia-integrations -- --ignored`.
