# Auditoría de seguridad web (`katia-web-audit`)

Especificación: `kat.md` §6.3. Crate: `crates/katia-web-audit`. Comandos: `src-tauri/src/commands/web.rs`.
Migración: `migrations/0022_web_audit.sql`. Página: `frontend/src/pages/web-audit/`.

## Qué hace

Revisa la configuración pública de seguridad de un dominio **que el usuario controla o para el que
tiene autorización**. Solo comprobaciones pasivas y de bajo impacto: una petición por recurso, sin
rastreo, sin cargas útiles y sin pruebas intrusivas.

Comprobaciones (identificador → qué observa):

| Grupo | Comprobaciones |
|---|---|
| TLS | `tls_handshake` (verificación de cadena y nombre con raíces de Mozilla), `tls_protocol`, `tls_certificate_validity`, `tls_expiry` (umbrales 30 y 14 días), `tls_chain` (autofirmado, cadena no verificable), `tls_key_signature` (MD5/SHA-1, RSA < 2048, EC < 256) |
| HTTP | `http_redirect` (origen HTTP → HTTPS, una petición), `https_response`, `hsts` (max-age ≥ 180 días), `csp` (`unsafe-inline`, `unsafe-eval`, comodín, Report-Only), `x_content_type_options`, `referrer_policy` (`unsafe-url`), `permissions_policy`, `clickjacking` (X-Frame-Options o `frame-ancestors`) |
| Cookies | `cookies`: Secure (en HTTPS), HttpOnly, SameSite (SameSite=None sin Secure). Solo se muestran nombres y atributos, nunca valores |
| Divulgación | `server_disclosure`: versión en `Server` o cabecera `X-Powered-By` |
| DNS | `dns_records` (direcciones, MX), `dns_caa` (con subida por zonas padre), `dns_spf` (calificador de `all`), `dns_dmarc` (política `p=`) |
| security.txt | `security_txt` (RFC 9116): `/.well-known/security.txt`, campos Contact y Expires, fecha vigente |

Cada comprobación devuelve `pass`, `warning`, `fail`, `info` o `error` (no evaluable). `error` nunca se
muestra como correcta. Cada resultado indica si el dato es **observado** (`confirmed`: handshake,
redirección, registros DNS) o un **juicio heurístico** (`heuristic`: reglas sobre cabeceras y cookies).

## Autorización

1. El usuario añade un dominio y marca la declaración de autorización. Sin marcar, el backend devuelve
   `confirmation_required`.
2. Se guarda en `authorized_domains` con fecha UTC y versión de la declaración
   (`web-audit-authorization-v1`). Revocar la desactiva; volver a autorizar la reactiva.
3. Cada auditoría exige (a) autorización activa para el dominio exacto y (b) confirmación en esa ejecución.
   Los dominios no listados se rechazan con `permission_denied` y se registra `web_audit.denied`.
4. Coincidencia **exacta**: autorizar `example.com` no autoriza `www.example.com`; debe añadirse aparte.

Entrada validada en `domain.rs`: solo nombres DNS públicos (sin protocolo, ruta, puerto, IP ni
`localhost`/`*.local`/`*.internal`/`*.lan`/`*.home.arpa`/`*.arpa`).

## Red: cliente controlado (`egress.rs`, `transport.rs`)

- **Destinos**: se bloquean loopback, privadas, link-local (incluye metadatos 169.254.169.254 y
  fd00:ec2::254), CGNAT, multicast, reservadas y de documentación. IPv4 mapeada en IPv6 se evalúa como
  IPv4. NAT64, 6to4 y Teredo se bloquean por completo (cerrado por defecto).
- **DNS**: todas las direcciones resueltas se validan antes de conectar; si **una** no es pública se
  rechaza el destino. La conexión va a la dirección validada (sin segunda resolución).
- **Puertos**: solo 80 y 443; sin credenciales en la URL.
- **Redirecciones**: máximo 3, solo al mismo host, mismo esquema y puerto por defecto. Un cambio de
  host o un paso de HTTPS a HTTP se detiene y no se sigue.
- **Límites**: conexión 10 s, petición 15 s, presupuesto total de la auditoría 120 s, cabeceras 32 KiB,
  cuerpo 64 KiB (lectura acotada). Sin compresión (`Accept-Encoding: identity`).
- **Handshake**: TLS 1.2 y 1.3 con `rustls` y `ring`; raíces de `webpki-roots` (Mozilla). Si la
  verificación falla, la cadena presentada se registra igualmente para explicar el fallo. Si el
  handshake HTTPS no es verificado, **no se envían peticiones HTTPS** (raíz ni security.txt); cerrado
  por defecto. La petición HTTP al origen en el puerto 80 no depende del handshake.

## Resultado

`WebAuditReport` = `AnalysisResult` compartido + `checks[]`:

- Veredicto: `suspicious_heuristic` si hay fallos o avisos (nunca `malicious_confirmed`: esto es
  configuración, no malware); `no_known_detections` si no hay hallazgos; `unknown` si la conexión
  principal no pudo evaluarse. Nunca se presenta como "seguro".
- Riesgo orientativo: el máximo de severidad de los hallazgos (reglas deterministas, sin puntuación
  numérica inventada).
- Referencias técnicas: texto plano, nunca se abren automáticamente.
- Historial: `website_audits` (informe completo en `result_json`) y `investigation_history` a través de
  `katia-database::history`. Eventos en `audit_events`: `web_audit.authorized`, `web_audit.revoked`,
  `web_audit.denied`, `web_audit.executed` (solo dominio como referencia).

## Modo sin conexión

`AppSettings.offline_mode = true` impide cualquier petición: `run_audit` devuelve `permission_denied`
antes de tocar la red. La gestión de dominios autorizados sigue funcionando sin conexión y el
historial está disponible. No hay caché de auditorías en red: se muestran solo los informes guardados.

## Comandos Tauri (registrados en `generate_handler!`)

```rust
web_list_authorized_domains(state) -> KatiaResult<Vec<AuthorizedDomain>>
web_authorize_domain(state, domain: String, confirmed: bool) -> KatiaResult<AuthorizedDomain>
web_revoke_domain(state, domain: String) -> KatiaResult<bool>
web_run_audit(state, domain: String, confirmed: bool) -> KatiaResult<WebAuditReport>
web_list_audits(state, limit: Option<u32>) -> KatiaResult<Vec<AuditSummary>>   // límite por defecto 50
web_get_audit(state, id: String) -> KatiaResult<WebAuditReport>
```

Descriptor de registro: `katia_web_audit::descriptor()` (nombre `web_audit`, `NetworkRead`,
`requires_confirmation`). Se registra en `build_registry()`.

## API keys

No requiere claves ni servicios externos. Todas las fuentes son el propio sitio y el resolvedor DNS
del sistema.

## Limitaciones

- Solo la raíz y sus redirecciones al mismo host. Otras páginas pueden tener cabeceras o cookies
  distintas; no se rastrea el sitio ni se prueban formularios, rutas ni autenticación.
- Sin revocación (OCSP/CRL), sin validación DNSSEC y sin comprobación de la lista HSTS preload.
- Las raíces de confianza son las de `webpki-roots` incluidas en el binario; un certificado emitido por
  una CA privada se marcará como no verificable (correcto para sitios públicos).
- Las cookies se evalúan de la respuesta final de la raíz.
- El resolvedor DNS es el del sistema (`hickory-resolver` con configuración del sistema).
- Las reglas de cabeceras son juicios heurísticos; la ausencia de hallazgos no equivale a seguridad.
- El crate usa `ring` como proveedor TLS. Ese proveedor está marcado como obsoleto en rustls solo por
  la falta de intercambio poscuántico; el aviso se silencia en un único punto (`egress::crypto_provider`).

## Pruebas

- `cargo test -p katia-web-audit`: 31 pruebas. Incluyen servidores locales con certificados generados
  dentro de la prueba (redirecciones, límite de redirecciones, cadena verificada, certificado caducado
  con datos conservados, cuerpo fragmentado con límite), reglas de cabeceras, TLS, DNS, política de
  destinos y base de datos temporal (autorización, revocación, historial, denegaciones).
- `cargo test -p katia-web-audit -- --ignored`: prueba en vivo contra `KATIA_WEB_AUDIT_TEST_DOMAIN`
  (dominio autorizado del operador). Sin la variable no hace nada.
