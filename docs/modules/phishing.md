# Módulo: Estafas y phishing (`katia-phishing`)

Estado: implementado. Espec: `kat.md` §5.2. Crate: `crates/katia-phishing`. Comandos:
`src-tauri/src/commands/phishing.rs`. Migración: `migrations/0011_phishing.sql`. Página:
`frontend/src/pages/phishing/`. Servicio y tipos: `services/phishing.ts`, `types/phishing.ts`.

## Qué hace

Analiza de forma determinista (sin IA, sin red):

- **Entradas**: texto pegado, SMS, conversación, URLs, cabeceras de correo y correos EML (desde
  un archivo concedido por `pick_file`).
- **URLs y dominios**: extracción de `http(s)://` y `www.`, y de dominios sin esquema validados con la
  Public Suffix List (`psl`). Se calcula el dominio registrable (eTLD+1).
- **HTML como texto**: se parsea con `scraper`, nunca se renderiza ni se carga nada. Se comparan el texto
  visible de cada enlace con su `href` real (`enlace_texto_distinto_destino`). Se detectan recursos remotos
  (no cargados) y formularios de contraseña incrustados.
- **Remitente**: nombre visible frente a dirección real (suplantación de marca o de dirección), `Reply-To`,
  `Return-Path`, dominio de firma DKIM y dominios enlazados distintos del remitente.
- **Autenticación**: SPF, DKIM y DMARC leídos de `Authentication-Results` (RFC 8601) o `Received-SPF`.
  Si no hay información se muestra **"Sin información en el mensaje"**, nunca "correcto".
- **Cabeceras**: cadena `Received` (número de saltos, orden temporal con 5 min de tolerancia).
- **Adjuntos**: nombre, tipo declarado, tamaño y SHA-256. **No se abren ni se ejecutan.** Se marcan
  ejecutables, dobles extensiones, macros de Office, HTML y comprimidos.
- **Léxico** (español e inglés): urgencia, credenciales, pagos, narrativas de estafa, amenazas y llamadas a
  la acción. Coincidencias por palabra completa, sin distinguir mayúsculas ni tildes.
- **Riesgo orientativo y veredicto**: suma de puntos por indicador (bajo 1, medio 3, alto 6, crítico 10).
  Riesgo crítico con 10 o más puntos; alto con cualquier indicador alto o 6 o más; medio con 3 o más;
  bajo en el resto. Veredicto `suspicious_heuristic` con 3 puntos o más o con un indicador alto.
  En otro caso `no_known_detections`.
- **Historial**: cada análisis se guarda en `phishing_analysis` y en `investigation_history`.

## Garantías

- Todo indicador es `confidence: heuristic`. El crate **nunca** produce `malicious_confirmed`: no consulta
  ninguna fuente confirmada.
- "Sin indicadores" **no** se presenta como seguro. El resumen y las recomendaciones lo dicen explícitamente.
- Ningún enlace es clicable en la interfaz. Se muestran como texto.
- Se persiste el SHA-256 y el informe, nunca el texto analizado. Los fragmentos de evidencia (hasta 200
  caracteres) sí quedan en el informe guardado.
- Límites: texto pegado 512 KiB; mensajes (EML o cabeceras) 25 MiB; el léxico escanea los primeros
  256 000 caracteres del cuerpo.

## Modo sin conexión y online

- **Siempre sin conexión.** El análisis no realiza ninguna petición de red, por lo que funciona igual con
  `offline_mode` activado o desactivado.
- No requiere clave de API ni fuente configurada. `sources` del resultado va vacío: no hay consulta externa.
- No depende de IA. `ai_enabled` no afecta a este módulo.

## Comandos Tauri (registrados en `generate_handler!`)

| Comando | Firma (Rust) | Notas |
|---|---|---|
| `analyze_phishing_text` | `(state: State<AppState>, kind: InputKind, content: String) -> KatiaResult<PhishingReport>` | `kind` ∈ `text`, `sms`, `conversation`, `url`, `headers`. `eml` se rechaza. |
| `analyze_phishing_file` | `(state: State<AppState>, token: String) -> KatiaResult<PhishingReport>` | `token` de `pick_file`. Lee con `read_bounded` (límite de ajustes y 25 MiB). |
| `list_phishing_history` | `(state: State<AppState>, limit: Option<u32>) -> KatiaResult<Vec<PhishingHistoryItem>>` | Resúmenes, 50 por defecto, máximo 200. |
| `get_phishing_analysis` | `(state: State<AppState>, id: String) -> KatiaResult<PhishingReport>` | Informe completo guardado. |

Cada análisis registra un evento de auditoría `phishing.analyzed` con el SHA-256 como referencia.

Descriptores de herramienta (`katia_phishing::tool_descriptors()`), para `build_registry()`:
- `phishing_analyze_text`: sin permisos, `modifies_data: true` (guarda historial), sin red.
- `phishing_analyze_file`: permiso `ReadGrantedFile`, `modifies_data: true`, sin red.

## Integración

Hecha: dependencia en `src-tauri/Cargo.toml`, comandos en `generate_handler!` y descriptores en `build_registry()`.
El servicio `services/phishing.ts` invoca directamente y convierte los errores a `KatiaCommandError`.

## Limitaciones

- Léxico y listas cortos (marcas, acortadores, extensiones de riesgo). Son heurísticas y producen falsos
  positivos, por ejemplo con filiales o dominios que contienen un nombre de marca.
- Solo español e inglés en el léxico.
- No se comprueban DNS, WHOIS, existencia ni reputación de dominios; no se sigue ningún enlace.
- SPF, DKIM y DMARC solo se conocen si el mensaje trae resultados de su servidor receptor. KATIA no
  recalcula la autenticación.
- En SMS y conversaciones no se puede verificar el número ni la red de origen.
- Solo se analiza el texto. Los adjuntos no se inspeccionan por contenido (ni macros, ni PDF, ni ZIP).
- Lista de marcas: solo las incluidas en `crates/katia-phishing/src/brands.rs`. "Hacienda" solo se reconoce
  en nombres visibles, no en dominios, para evitar falsos positivos con la palabra común.
- Las interpretaciones de IA no forman parte de este crate.

## Léxico de referencia

Las listas viven en `crates/katia-phishing/src/lexicon.rs`. Se coincide con la forma plana del texto
(sin tildes ni mayúsculas) y por palabra completa. Frases con espacios aceptan cualquier espacio en blanco.

**Urgencia artificial (`urgencia_artificial`)**: `urgente`, `urgentemente`, `inmediatamente`, `de inmediato`, `ahora mismo`, `ultimo aviso`, `aviso final`, `ultima oportunidad`, `en 24 horas`, `24 horas`, `48 horas`, `caducara`, `caduca hoy`, `expira hoy`, `tiempo limitado`, `accion inmediata`, `actua ya`, `actue ya`, `suspendida`, `suspendido`, `bloqueada`, `bloqueado`, `urgent`, `immediately`, `act now`, `last warning`, `final notice`, `final warning`, `expires today`, `expires soon`, `account suspended`, `account locked`, `limited time`, `within 24 hours`, `right away`.

**Solicitud de credenciales (`solicitud_credenciales`)**: `contrasena`, `clave de acceso`, `clave secreta`, `credenciales`, `usuario y contrasena`, `codigo de verificacion`, `codigo de seguridad`, `clave dinamica`, `clave de un solo uso`, `codigo otp`, `datos bancarios`, `numero de tarjeta`, `codigo cvv`, `fecha de caducidad`, `verifica tu cuenta`, `verifique su cuenta`, `confirma tus datos`, `confirme sus datos`, `actualiza tus datos`, `actualice sus datos`, `inicia sesion`, `accede a tu cuenta`, `password`, `credentials`, `verification code`, `one-time code`, `verify your account`, `confirm your identity`, `update your details`, `sign in`, `log in`, `social security number`, `bank details`, `card number`, `security code`.

**Pagos y tarjetas regalo (`pago_o_tarjetas_regalo`)**: `transferencia urgente`, `bizum`, `pague`, `pagar la tasa`, `tasa de aduanas`, `gastos de envio`, `tarifa de envio`, `pago pendiente`, `reembolso`, `tarjeta regalo`, `tarjetas regalo`, `tarjetas de regalo`, `google play`, `itunes`, `apple gift`, `bitcoin`, `criptomoneda`, `monedero`, `western union`, `moneygram`, `paysafecard`, `usdt`, `wire transfer`, `gift card`, `gift cards`, `pay the fee`, `pending payment`, `refund`.

**Narrativas típicas de estafa (`patron_fraude_comun`)**: `has ganado`, `ha sido seleccionado`, `premio`, `loteria`, `herencia`, `te ha tocado`, `inversion garantizada`, `ganancias garantizadas`, `ingresos garantizados`, `dinero facil`, `trabajo desde casa`, `soy tu hijo`, `soy tu madre`, `nuevo numero`, `cambio de numero`, `no puedo hablar`, `no llames`, `es una emergencia`, `envia dinero`, `no se lo digas`, `you have won`, `you won`, `winner`, `lottery`, `inheritance`, `guaranteed returns`, `easy money`, `work from home`, `don't tell anyone`.

**Amenazas y presión legal (`amenaza_o_coaccion`)**: `multa`, `sancion`, `embargo`, `detenido`, `orden de arresto`, `demanda`, `proceso judicial`, `juzgado`, `policia`, `guardia civil`, `fiscalia`, `se cerrara`, `sera cerrada`, `sera bloqueada`, `perdera el acceso`, `legal action`, `arrest`, `lawsuit`, `will be closed`, `will be blocked`, `will be deleted`, `account will be closed`.

**Llamadas a abrir enlaces o adjuntos (`llamada_a_la_accion`)**: `haz clic`, `haga clic`, `pulsa aqui`, `pulse aqui`, `pulsa el enlace`, `accede aqui`, `accede a este enlace`, `descarga`, `descargue`, `abre el adjunto`, `abra el adjunto`, `ver documento`, `ver el documento`, `click here`, `click the link`, `click below`, `open the attachment`, `download`, `follow this link`, `tap here`.

## Pruebas

- Unitarias en cada módulo (`cargo test -p katia-phishing`): extracción, léxico, HTML, cabeceras, EML,
  remitente y marcas.
- Integración (`tests/analysis.rs`): correo de phishing generado en el propio test, correo sin autenticación,
  SMS, URLs, cabeceras, texto limpio, entradas vacías o demasiado grandes.
- Persistencia (`tests/store.rs`): base SQLite real con migraciones, historial global y comprobación de que
  el texto analizado no se guarda.
- Frontend: `pages/phishing/ReportDetails.test.tsx` (enlaces como texto, sin información de autenticación
  tratada como correcta).
