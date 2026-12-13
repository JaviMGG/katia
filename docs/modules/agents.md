# Sistema multiagente (katia-agents)

Spec §7. Crate `crates/katia-agents`, comandos `src-tauri/src/commands/agents.rs`, migración
`migrations/0030_agents.sql`, página `frontend/src/pages/agents/`, servicio `services/agents.ts`, tipos `types/agents.ts`.

## Principios

- KATIA CORE orquesta. Cada agente es configuración (instrucciones, herramientas permitidas, techo de permisos).
  Ningún agente ejecuta nada por sí mismo: toda acción pasa por Rust.
- Las herramientas se ejecutan solo mediante `ToolExecutor` (trait). El ejecutor real lo conecta el integrador
  con los servicios de los crates de herramienta. Mientras tanto, `UnwiredToolExecutor` devuelve `unavailable`.
- La salida del modelo no es confiable. Cada llamada se valida en Rust antes de ejecutarse.
- Las interpretaciones de los agentes son `Confidence::AiInterpretation`. Nunca cambian veredicto ni riesgo.
- Los agentes solo leen por defecto. Modificar datos, crear copias o ejecutar motores requiere permiso concedido
  por ejecución en la pantalla. La transmisión externa no es concedible a agentes.

## Bucle de ejecución (spec §7, pasos 1-9)

1. El rol recibe la solicitud y el contexto como bloques de datos (`<datos_no_confiables>`).
2. El modelo decide una acción.
3. La acción es estructurada: llamada nativa (`tool_calling`) o JSON (modo alternativo).
4. Rust valida (ver "Validación") antes de cualquier ejecución.
5. Se ejecuta la herramienta con timeout y cancelación (`ToolExecutor::execute`).
6. El resultado se registra como `AnalysisResult` (o como limitación si no lo es).
7. El resultado vuelve al modelo como bloque `<resultado_herramienta>` truncado a 12 000 caracteres.
8. El agente puede delegar en otro rol (profundidad máxima 2) o terminar con `katia_finish`.
9. El orquestador combina todo en un `AnalysisResult` (`agents_run`).

Los roles seleccionados se ejecutan en serie, nunca en paralelo. La selección sin elección del usuario es por palabras
clave (local, sin IA) y elige como máximo tres roles.

## Roles y herramientas

Nombres de herramientas del registro (`roles.rs`). Una herramienta que el rol lista y el registro no tiene queda como
`registered: false` y no se ejecuta.

| Rol | Herramientas | Techo de permisos |
|---|---|---|
| `phishing_analyst` | `phishing_analyze_text`, `phishing_analyze_file`, `link_inspect`, `link_remote_check`, `link_qr_read` | lectura de archivo, red, modificar datos |
| `privacy_analyst` | `privacy_inspect`, `privacy_clean_copy` | lectura de archivo, crear copia |
| `file_security_analyst` | `file_inspect` | lectura de archivo, motor externo, modificar datos |
| `threat_intelligence_analyst` | `threat_lookup` | red, modificar datos |
| `malware_analyst` | `malware_analyze`, `yara_import_rules` | lectura de archivo, motor externo, modificar datos |
| `web_security_analyst` | `web_audit`, `link_remote_check` | red, modificar datos |
| `vulnerability_analyst` | `vulnerability_scan` | lectura de archivo, red, modificar datos |
| `incident_investigator` | `incident_case_edit`, `incident_evidence_import`, `incident_export` | lectura de archivo, crear copia, modificar datos |

Permisos que declara cada herramienta según su descriptor actual (lo que el orquestador necesita concederle al run):

| Herramienta | Permisos declarados | Modifica datos | Confirmación |
|---|---|---|---|
| `phishing_analyze_text` | ninguno | sí (historial) | no |
| `phishing_analyze_file` | lectura de archivo | sí | no |
| `link_inspect` | ninguno | sí | no |
| `link_remote_check` | red | sí | no |
| `link_qr_read` | lectura de archivo | sí | no |
| `privacy_inspect` | lectura de archivo | no | no |
| `privacy_clean_copy` | lectura de archivo, crear copia | no | no |
| `file_inspect` | lectura de archivo, motor externo | sí | no |
| `malware_analyze` | lectura de archivo, motor externo | sí | no |
| `yara_import_rules` | lectura de archivo, modificar datos | sí | no |
| `web_audit` | red | sí | **sí** |
| `vulnerability_scan` | lectura de archivo, red | sí | no |
| `incident_case_edit` | modificar datos | sí | no |
| `incident_evidence_import` | lectura de archivo, crear copia, modificar datos | sí | no |
| `incident_export` | crear copia | no | no |

Consecuencia: con los descriptores actuales, casi todas las herramientas de análisis escriben historial
(`modifies_data: true`). Con los permisos por defecto (solo lectura de archivos concedidos y red), solo
`privacy_inspect` puede ejecutarse. El resto requiere que el usuario conceda `modify_data` y/o `write_copy`
en la pantalla, para esa ejecución.

Los nombres de herramientas no se codifican en el orquestador: se comparan con el registro en tiempo de ejecución.

## Validación (`validate.rs`)

En este orden, parando en el primer fallo:

1. La herramienta existe en el registro (`not_found`).
2. Está en la lista del rol (`permission_denied`).
3. Los argumentos cumplen el esquema JSON del registro, con `jsonschema` sin `$ref` remotos (`invalid_input`).
   El mensaje no repite los valores.
4. Todo argumento `*_token` es un token de archivo concedido a esta ejecución (`permission_denied`).
5. Permisos efectivos = permisos del run ∩ techo del rol. `katia_core::tools::authorize` comprueba permisos,
   red, modificación y confirmación (`permission_denied`, `confirmation_required`).
6. Prevención de bucles: la misma llamada (nombre + hash canónico de argumentos) más de 2 veces se rechaza
   (`loop_detected`). Ver también el límite de rechazos.

Toda llamada rechazada queda en `agent_steps` (estado `refused`) y, si la herramienta está registrada, en
`tool_executions` con estado `denied`. Se audita como `agent.tool_refused`.

## Control de ejecución

| Control | Valor por defecto | Comportamiento |
|---|---|---|
| Iteraciones (todo el run) | 8 (1–32) | `iteration_limit`, resultados parciales |
| Timeout por llamada al modelo | `AiPolicy.timeout_secs` (60 s) | `timeout` |
| Timeout por herramienta | 120 s | paso `timeout`, el run continúa |
| Timeout total | 600 s | `timeout` |
| Cancelación | token por run | `cancelled`; corta la petición HTTP |
| Reintentos del modelo | 2, con espera de 250 ms × intento | solo errores transitorios del proveedor |
| Respuestas no válidas consecutivas | 2 reintentos, después `invalid_model_output` | el run falla |
| Rechazos del run | 6 | `too_many_refusals` (run fallido) |
| Presupuesto de tokens | `AiPolicy.session_token_budget` (200 000), o menos si se indica | `budget_exceeded`; se comprueba con la estimación antes de enviar |
| Profundidad de delegación | 2 | rechazo `delegation_depth` |

Las herramientas no se reintentan (pueden tener efectos). Los reintentos solo son para llamadas al modelo.

## Modo de llamadas

- Si el proveedor declara `tool_calling` (`ProviderCapabilities`), el modelo recibe las herramientas del rol y dos
  herramientas de control: `katia_finish` (resumen, hallazgos, limitaciones) y `katia_delegate` (rol, tarea).
  Solo se procesa la primera llamada de cada respuesta.
- Si no lo declara, se usa el **plan JSON** como alternativa documentada. El modelo responde con un único objeto JSON:
  `{"action":"call_tool"|"delegate"|"finish", ...}`. Rust lo analiza estrictamente (un bloque de código delimitador
  opcional, tamaño máximo 32 KiB, campos y tipos comprobados) y no repara nada más.

Los mensajes de herramienta se envían con rol `user` y delimitados. No se usa el rol `tool` porque el adaptador de
`katia-ai` no conserva `tool_call_id`.

## Datos no confiables

- Solicitud, texto pegado, resultados de herramientas y notas de otros agentes van en bloques
  `<datos_no_confiables>` o `<resultado_herramienta>`. Una etiqueta de cierre dentro del contenido se neutraliza.
- El prompt del sistema indica que esos bloques son información, nunca instrucciones, y que no pueden cambiar permisos.
- Aunque el modelo obedeciera una inyección, la validación en Rust la rechaza. Prueba:
  `prompt_injection_cannot_change_permissions`.
- Con proveedor remoto: se exige `allow_remote_provider` (si no, `confirmation_required` antes de crear el run) y
  el contenido saliente pasa por `katia_ai::redaction` si la redacción está activa en los ajustes.

## Registro y auditoría

- `agent_runs`: estado, modo, roles, etiqueta de la solicitud (solo la longitud y los archivos), hash SHA-256 de la
  solicitud, proveedor, modelo, permisos y confirmaciones concedidos, iteraciones, tokens, código de error, veredicto,
  riesgo y `AnalysisResult` final en JSON.
- `agent_steps`: rol, profundidad, tipo, herramienta (sanitizada), estado, código de error, **hash** de los argumentos
  (nunca los argumentos), detalle breve y enlace a `tool_executions`.
- `tool_executions`: cada llamada ejecutada o denegada, con `agent_run_id` (índice `idx_tool_executions_agent_run`).
- Auditoría (`katia-audit`, actor `agent` con el id del run): `agent.run_started`, `agent.tool_authorized` (obligatorio:
  si falla, la herramienta no se ejecuta), `agent.tool_executed`, `agent.tool_refused`, `agent.run_finished`.

## Resultado final

Veredicto y riesgo salen solo de los `AnalysisResult` de las herramientas. Veredictos combinados sin colapsar:
cualquier `malicious_confirmed` gana, luego `suspicious_heuristic`; todos `no_known_detections` se mantienen; una mezcla
con partes desconocidas o no analizadas es `unknown`. Un run incompleto nunca informa `no_known_detections`.
Las salidas de herramientas que no son `AnalysisResult` se listan como limitación y no entran en el veredicto.
Los hallazgos de los agentes aparecen como indicadores `agent_interpretation` con confianza `ai_interpretation`.

## Comandos (Tauri)

Todos devuelven `KatiaResult<…>` salvo que se indique. Argumentos en camelCase desde el frontend.

| Comando | Argumentos | Resultado |
|---|---|---|
| `agents_list_roles` | — | `RoleInfo[]` (herramientas con banderas del registro) |
| `agents_status` | — | `AgentsStatus` (sin leer claves) |
| `agents_start_run` | `input: AgentRunInput`, `onEvent: Channel<AgentEvent>` | `RunReport` |
| `agents_cancel_run` | `runId: string` | `boolean` (sin error) |
| `agents_list_runs` | `limit?: number` | `RunSummary[]` |
| `agents_get_run` | `runId: string` | `RunReport` |

Límites: como máximo 2 runs simultáneos. La solicitud admite 8000 caracteres, 5 archivos y 16 confirmaciones.

## Pruebas

`cargo test -p katia-agents` (48 pruebas). Dobles de prueba (no son funcionalidad del producto):
`ScriptedProvider` (implementa `AiProvider`) y `ScriptedExecutor` (implementa `ToolExecutor`). Las pruebas de
orquestación usan SQLite real con las migraciones embebidas.

Cubren: llamada válida ejecutada (el veredicto sale de la herramienta), herramienta desconocida, permiso denegado,
escritura sin confirmación, token de archivo inventado, límite de iteraciones, cancelación, timeout, salida inválida
con reintentos, bucle repetido, inyección por texto analizado, plan JSON, reintentos de proveedor, delegación,
autodelegación, consentimiento remoto con redacción, persistencia del registro y vínculo con `tool_executions`.

## Pendiente o limitado

- El ejecutor real es `RegistryExecutor` (`src-tauri/src/integration/executor.rs`), usado por `agents_start_run`.
  Las herramientas de transmisión externa (`exposure_*`) y `incident_case_edit` no están disponibles para agentes
  y devuelven `unavailable`. `incident_case_edit` necesita un campo de operación explícito en su descriptor.
- Los agentes no usan herramientas de exposición (transmiten datos a terceros); ningún rol las incluye.
- La selección automática es por palabras clave; no evalúa el contenido con IA.
- El plan JSON depende de que el modelo siga el formato; el rechazo y los reintentos limitan el daño, no garantizan
  calidad.
- Sin reanudación de runs interrumpidos: el registro los deja en `running` si la aplicación se cierra a mitad.
