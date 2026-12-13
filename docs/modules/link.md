# Módulo: Enlaces y QR (`katia-link-inspector`)

Spec: §5.1 "Link & QR Inspector". Crate: `crates/katia-link-inspector`. Comandos:
`src-tauri/src/commands/link.rs`. Migración: `migrations/0010_link.sql` (tabla `link_analysis`).
Página: `frontend/src/pages/link-inspector/`. Servicio y tipos: `services/link.ts`, `types/link.ts`.

## Qué funciona

- **Entrada manual.** Acepta URLs escritas o pegadas. Quita espacios y comillas o ángulos envolventes.
  Si falta el esquema, asume `http://` solo para el análisis y lo indica en las evidencias.
- **Normalización.** Parser WHATWG (`url`). Host en minúsculas, IDN a punycode (`idna`) y forma visible
  para mostrar. Se conserva el host tal como se escribió (`raw_host`), porque el parser oculta las
  notaciones IP alternativas y la presencia de `usuario@`.
- **Reglas locales deterministas** (todas son heurísticas; nunca confirman malicia):
  esquemas (`javascript:`, `data:`, `file:` y similares, `http` sin cifrar), `userinfo@` (texto antes de `@`),
  IP como host en notación decimal, abreviada, hexadecimal u octal, y IPv6 (con clase de red),
  host codificado con `%`, nombres internos (`.local`, `.internal`, host de una sola etiqueta),
  IDN y punycode, alfabetos mezclados en una etiqueta (homógrafos), letras no latinas que imitan latinas,
  subdominios excesivos (4 o más), acortadores de enlaces, extensiones poco habituales (señal débil),
  guiones excesivos, puerto no estándar, `%25` (doble codificación), `%2e`/`%2f`/`%5c` en la ruta,
  letras codificadas sin necesidad, parámetros de redirección con otra URL, rutas de acceso sin cifrar,
  caracteres invisibles o de control, barras invertidas, espacios, longitud.
- **Marcas parecidas.** Lista de 30 marcas con sus dominios oficiales. Detecta coincidencia exacta
  fuera de dominio oficial, sustitución de caracteres (`paypa1`, `rnicrosoft`, letras de otro alfabeto),
  marca contenida en el dominio registrable, distancia de edición 1 o 2 y marca en un subdominio.
  Los dominios oficiales y sus subdominios nunca se marcan.
- **Dominio registrable** según la lista de sufijos públicos (`psl`).
- **Sondeo de redirecciones (opcional, solo bajo petición explícita).** Ver "Red" abajo.
- **QR.** Lectura local de imágenes (PNG, JPEG, GIF, BMP, WebP) concedidas mediante token. Detecta varios
  códigos. Las URLs se analizan como texto y se muestran en vista previa; **nunca se abren**. Sin
  sondeo de redirecciones para QR.
- **Reputación.** Contrato `ReputationSource` (ver abajo). Sin fuentes configuradas, la reputación se
  informa como `No configurada`.
- **Historial.** Cada análisis se guarda en `link_analysis` y en `investigation_history` (repositorio
  compartido). Cada llamada queda en `tool_executions`, y las denegadas también. Se registra
  `link.inspected` o `link.qr_read` en la auditoría, con el id del análisis y sin la URL.

## Veredictos

| Veredicto | Cuándo |
|---|---|
| Malicioso confirmado por fuente | Una fuente de reputación lista la URL (o su destino final). |
| Sospechoso por heurística | Al menos una señal de severidad media o superior. |
| Sin detecciones conocidas | Al menos una fuente consultada responde "no listado" y no hay señales relevantes. |
| No analizado | No se ha consultado ninguna fuente de reputación y no hay señales relevantes (o solo débiles). |
| Resultado desconocido | Hay fuentes configuradas, ninguna responde, o un QR no contiene datos legibles. |

Un enlace **nunca** se presenta como seguro. Sin fuentes de reputación, el resultado máximo sin señales
es "No analizado", con el texto "no se puede afirmar que el enlace sea seguro".
El riesgo se deriva de la severidad máxima de los indicadores (sin puntuaciones inventadas).

## Red y SSRF

Solo se hace red si el usuario marca "Seguir las redirecciones" y el modo sin conexión está desactivado.
Requiere el permiso `NetworkRead` (descriptor `link_remote_check`).

- Solo `http` y `https`. Sin proxy (`no_proxy`).
- Se bloquean loopback, privadas (RFC 1918), link-local, CGNAT, no especificadas, multidifusión,
  documentación, reservadas y endpoints de metadatos de nube (169.254.169.254, 169.254.170.2,
  168.63.129.16, 100.100.100.200, fd00:ec2::254). También IPv4 mapeadas y NAT64 en IPv6.
- Nombres bloqueados antes de resolver: `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.lan`,
  `home.arpa`, `metadata`, `instance-data` y etiquetas sin punto.
- Los nombres se resuelven en el módulo; si **cualquier** dirección resultante está bloqueada, el salto
  se rechaza (fallo cerrado). La conexión se fija a las direcciones validadas (`resolve_to_addrs`), así
  que no hay re-resolución DNS entre la comprobación y la conexión.
- Cada `Location` se valida como un salto nuevo. Máximo 5 redirecciones, 5 s por salto y 20 s en total.
- Se usa HEAD; si el servidor rechaza HEAD (405/501) se usa GET, y en ambos casos **no se leen cuerpos**.
- Las cadenas guardadas no contienen credenciales ni query strings.
- Un fallo TLS se informa como indicador heurístico de severidad media, sin afirmar que el certificado sea malo.
- Los destinos finales se analizan con las mismas reglas locales (prefijo `final_`).

Limitaciones de red: no se inspecciona el contenido de la página ni sus scripts; no se leen cabeceras de
seguridad ni la cadena de certificados completa; el tamaño de las cabeceras lo limita el propio cliente HTTP.

## Modo sin conexión

- Con `offline_mode` activo, el sondeo no se ejecuta y el estado `redirect_probe` aparece como "Sin conexión".
- Las reglas locales, el historial y la lectura de QR funcionan sin conexión e IA.
- Las fuentes de reputación, si existen, se marcan como "Sin conexión" y no se consultan.

## Reputación (contrato para `katia-threat-intel`)

`crates/katia-link-inspector/src/reputation.rs`:

- `trait ReputationSource: Send + Sync` con `name()` y `lookup(&url) -> BoxFuture<KatiaResult<ReputationHit>>`.
- `ReputationHit::Listed { category, detail }` produce `malicious_confirmed` con confianza `confirmed`.
  `ReputationHit::NotListed` no equivale a seguro. Un error se registra como fuente en estado `error`.
- Enviar la URL a un tercero es transmisión externa: `AnalyzeOptions.external_confirmed` debe ser
  `true` (confirmación del usuario) o el análisis devuelve `ConfirmationRequired`.
- Hoy no hay fuentes registradas: el comando pasa una lista vacía.

## Comandos

Están registrados en `generate_handler!`.

```rust
pub async fn link_inspect(state: State<'_, AppState>, url: String, remote: Option<bool>) -> KatiaResult<LinkRecord>
pub async fn link_qr_read(state: State<'_, AppState>, token: String) -> KatiaResult<LinkRecord>
pub async fn link_history(state: State<'_, AppState>, limit: Option<u32>) -> KatiaResult<Vec<LinkRecord>>
```

`link_qr_read` recibe el token de `pick_file`, nunca una ruta. Los tres comandos usan
`PermissionSet::interactive_user()`.

Descriptores (para `build_registry()`): `inspect_descriptor()` (`link_inspect`, `ModifyData`),
`remote_descriptor()` (`link_remote_check`, `NetworkRead`), `qr_descriptor()` (`link_qr_read`,
`ReadGrantedFile`, `ModifyData`).

## Claves de API

Ninguna. El módulo no necesita claves. Las fuentes de reputación que las requieran usarán el almacén
de secretos del sistema, a través de su propio módulo.

## Pruebas

- Unitarias (sin red): normalización, IPv4 en todas las notaciones, clasificación de IP, sufijos públicos,
  homógrafos, distancia de edición, marcas, reglas locales, veredictos, bloqueo SSRF por literales y
  nombres, decodificación de QR generados en tiempo de prueba, y round-trip con SQLite y migraciones reales.
- Ignorada (requiere red): `probe_follows_a_live_redirect_chain_headers_only`.
  Ejecutar con `cargo test -p katia-link-inspector -- --ignored`.
