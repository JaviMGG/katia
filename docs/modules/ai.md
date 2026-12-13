# Asistente IA y proveedores (katia-ai)

Spec §8 y §5 (secciones IA), §13 (sin conexión), §7 (solo la capa de proveedores; el orquestador es `katia-agents`).
Crate `crates/katia-ai`, comandos `src-tauri/src/commands/ai.rs`, migración `migrations/0002_ai.sql`,
página `frontend/src/pages/ai-assistant/`, ajustes `frontend/src/pages/settings/AiProvidersSection.tsx`.

## Principios

- La IA es interpretación. Toda respuesta lleva `Confidence::AiInterpretation` y se muestra como tal.
- KATIA funciona sin IA. Con `AppSettings.ai_enabled = false` no se contacta a ningún proveedor.
- Con `AppSettings.offline_mode` activo, los proveedores remotos quedan bloqueados. Ollama en localhost sigue disponible.
- Claves de API solo en el almacén del sistema (`katia_core::secrets`, entrada `ai/<id>`). Nunca en la base de datos,
  en el frontend, en logs ni en respuestas. La UI solo sabe si existe una clave (`has_api_key`).
- No se registran prompts ni respuestas. `ai_usage` guarda tokens, proveedor, modelo, operación, resultado y fecha.

## Proveedores y capacidades verificadas

Capacidades declaradas en `crates/katia-ai/src/provider.rs` (`capabilities_for`). Solo se asume lo que la documentación
oficial confirma; lo no verificado va a `false`.

| Proveedor | Endpoint por defecto | Auth | Streaming | Herramientas (sin streaming) | Herramientas con streaming | Salida JSON | Documentación consultada (dic. 2026) |
|---|---|---|---|---|---|---|---|
| Qwen (DashScope, modo compatible) | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` | `Authorization: Bearer` (clave ligada a región) | Sí | Sí (`type: function`) | No (la API no admite `tools` con `stream=true`) | No documentada (`false`) | https://www.alibabacloud.com/help/en/model-studio/compatibility-of-openai-with-dashscope |
| OpenAI (Chat Completions) | `https://api.openai.com/v1` | `Authorization: Bearer` | Sí (`stream_options.include_usage`) | Sí (`tools`, `tool_choice`) | No implementado (`false`) | Sí (`json_object`, `json_schema`) | https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create |
| Ollama (local) | `http://localhost:11434` | Ninguna | Sí (NDJSON, `/api/chat`) | Sí (`tools`) | No implementado (`false`) | Sí (`format: "json"`) | https://github.com/ollama/ollama/blob/main/docs/api.md |
| Compatible con OpenAI | URL propia | Bearer opcional | Sí (protocolo común, no verificado por endpoint) | No (`false`) | No | No (`false`) | — |

Notas:

- Qwen y OpenAI usan el mismo adaptador (`openai_compat.rs`). El `max_tokens` se envía como `max_completion_tokens` solo
  para OpenAI. Qwen no recibe `response_format`.
- Los endpoints remotos exigen HTTPS. HTTP solo se admite en loopback. Se rechazan credenciales en la URL, consultas,
  fragmentos y IP privadas, de enlace local o de metadatos. Los redirects están desactivados para no reenviar la clave.
- Límites de uso: ningún proveedor expone esta información en la API documentada aquí. La UI muestra
  «no disponible a través de la API del proveedor».
- `tool_calling` existe como capacidad y como campo de la petición, pero la capa de proveedores no ejecuta herramientas.
  Las herramientas las ejecutará `katia-agents` a través del registro (`build_registry`).

## Estados de conexión

`ConnectionState` (cada uno distinto, nunca colapsado):

| Estado | Significado |
|---|---|
| `disabled` | IA desactivada en ajustes |
| `no_provider` | No hay proveedor seleccionado o no existe |
| `disconnected` | Inalcanzable, clave rechazada (401/403) o clave ausente |
| `invalid_response` | Respuesta que no cumple el protocolo (JSON inválido, sin `choices`, argumentos de herramienta no JSON, stream truncado) |
| `timeout` | Superado el tiempo de espera (`RunLimits`) |
| `error` | Error del proveedor: HTTP 404/429/5xx, modelo no instalado en Ollama |
| `connected` | Última comprobación correcta |

Los mensajes nunca incluyen la clave ni el cuerpo de la respuesta HTTP.

## Límites y control (tipos para `katia-agents`)

- `RunLimits { timeout_secs, max_iterations, max_output_tokens }`: validados (5–300 s, 1–32 iteraciones).
- `runner::{chat_with_limits, stream_with_limits, ping_with_limits}`: `tokio::select!` entre cancelación y timeout.
  Cancelar aborta la petición HTTP (se suelta el future).
- `TokenBudget`: presupuesto por sesión (`AiPolicy.session_token_budget`, por defecto 200 000). El consumo se suma desde
  `ai_usage` por `conversation_id`. Se comprueba antes de enviar con la estimación del payload.
- `IterationBudget`: cuenta iteraciones de un bucle de agente y falla con `IterationLimit`.
- `estimate_tokens`: estimación aproximada (≈4 caracteres por token). Solo para presupuesto y vista previa.

## Redacción y vista previa de envío

- `redaction::redact` (token a token, conserva delimitadores y forma JSON). Categorías: correos, IP (IPv4, IPv6 y
  IPv4:puerto), rutas (`/…`, `~/…`, `C:\…`) y hashes MD5/SHA-1/SHA-256 (opcional, desactivado por defecto). Las claves
  con formato `sk-…` se redactan siempre que la redacción general esté activa.
- `request::prepare` construye el payload exacto. La vista previa (`ai_preview_request`) y el envío usan la misma función:
  lo que el usuario confirma es lo que sale.
- Regla de confirmación: proveedor remoto ⇒ aviso siempre. Confirmación obligatoria si
  `confirm_external_transmission` está activo **o** si hay resultados adjuntos (archivos o contenido privado).
  Proveedor local ⇒ sin confirmación.
- Adjuntos: solo se aceptan objetos que deserializan como `AnalysisResult`; se reenvía su forma serializada (nunca el JSON
  crudo), máximo 5 por petición y 64 KiB cada uno. El system prompt marca el contenido como datos no confiables.

Limitación: la redacción es un filtro por patrones. No detecta nombres, direcciones postales ni datos personales en
texto libre. La vista previa existe para que el usuario lo revise antes de enviar.

## Persistencia (`0002_ai.sql`)

- `provider_configs` (ya existe en `0001_core.sql`): id, tipo, nombre, URL base, modelo, habilitado y `secret_ref`.
- `ai_conversations`: id de sesión, proveedor, modelo, contadores de mensajes y adjuntos, fechas. **Sin contenido.**
- `ai_usage`: id, fecha, sesión, proveedor, tipo, modelo, operación (`chat`/`stream`/`test`), resultado,
  remoto, tokens de entrada/salida (nulos si el proveedor no los devuelve) y total.
- Política (`AiPolicy`): clave `ai_policy` en la tabla `settings` existente, sin tabla nueva.

Decisión: no se persiste el contenido de prompts ni respuestas. No hay cifrado de contenido porque no se guarda.
La conversación vive solo en memoria de la página; al recargarla se pierde.

## Comandos (Tauri)

Todos devuelven `KatiaResult<…>` (error `{ code, message }`). Los argumentos del frontend van en camelCase.

| Comando | Argumentos | Resultado |
|---|---|---|
| `ai_list_providers` | — | `ProviderView[]` (sin clave) |
| `ai_save_provider` | `provider: ProviderInput` | `ProviderView` (clave: escritura única) |
| `ai_delete_provider` | `id: string` | `()` (borra también la clave y el predeterminado) |
| `ai_set_default_provider` | `id: string \| null` | `()` |
| `ai_test_provider` | `id: string` | `ConnectionStatus` (envía un mensaje fijo de prueba) |
| `ai_get_policy` | — | `AiPolicy` |
| `ai_save_policy` | `policy: AiPolicy` | `AiPolicy` |
| `ai_preview_request` | `input: AiRequestInput` | `TransmissionPreview` (no envía nada) |
| `ai_send_message` | `input`, `confirmed: boolean`, `onEvent: Channel<AiStreamEvent>` | `AiAnswer` |
| `ai_cancel_request` | `requestId: string` | `boolean` |
| `ai_list_usage` | `limit?: number` | `UsageEntry[]` |
| `ai_list_conversations` | `limit?: number` | `ConversationMeta[]` |

`ai_send_message` emite `started` (con el id de petición, para cancelar) y `delta` (texto parcial) por el canal.
Los proveedores sin streaming devuelven la respuesta completa en un único `delta`.

Las peticiones en curso se guardan en un mapa estático dentro de `commands/ai.rs` (no en `AppState`).

## Pruebas

`cargo test -p katia-ai` (46 pruebas). Cubren:

- Mapeo de petición y respuesta de OpenAI-compatible (Qwen, OpenAI) y Ollama, contra un servidor HTTP local de prueba.
  Es un doble de pruebas, no una funcionalidad del producto.
- Respuestas inválidas, errores HTTP (sin eco del cuerpo ni de la clave), timeouts, cancelación, streaming SSE y NDJSON,
  stream truncado, herramientas en streaming rechazadas antes de enviar.
- Ausencia de proveedor y clave, IA desactivada, validación de URL base (SSRF), redacción, vista previa y confirmación,
  presupuesto e iteraciones.
- Persistencia real sobre SQLite con las migraciones embebidas (usuarios, uso, sesiones, política).

Frontend: `npx vitest run` (pruebas de `attachments.ts`), `npx tsc --noEmit`, `npm run build`, `npx eslint` en los archivos del módulo.

## Pendiente o limitado

- Sin Responses API de OpenAI (solo Chat Completions). Sin listado de modelos.
- Sin herramientas en streaming (ningún proveedor lo implementa aquí). Los agentes deben usar la ruta no streaming para herramientas.
- Sin límites de uso del proveedor (no expuestos por la API documentada).
- Sin cifrado de conversaciones: no se guardan.
- Requisitos de compilación de la app Tauri: ver la lista de cambios en archivos compartidos en el informe de la entrega.
