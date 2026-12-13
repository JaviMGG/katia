# Exposición digital (katia-exposure)

Spec §5.5. Crate `crates/katia-exposure`, comandos `src-tauri/src/commands/exposure.rs`,
migración `migrations/0014_exposure.sql`, página `frontend/src/pages/exposure/`.

## Qué funciona

| Comprobación | Qué hace | Necesita | Sin conexión |
|---|---|---|---|
| `email` | Busca listados de filtraciones de un correo en un proveedor autorizado | Proveedor habilitado y autorizado; clave de API si el proveedor la exige | Caché con antigüedad, o `NotAnalyzed` |
| `domain_dns` | Lee SPF, DMARC y MX públicos; reglas deterministas | Nada (resolutores DNS del sistema) | `NotAnalyzed` |
| `domain_ownership` | Verifica un registro TXT con un token aleatorio | Desafío generado (`exposure_domain_ownership_start`) | `NotAnalyzed` |
| `domain_breach` | Listados de filtraciones de un dominio | Propiedad verificada (válida 30 días) y proveedor autorizado | Caché o `NotAnalyzed` |

Proveedores:

- **Have I Been Pwned API v3** (`hibp.rs`). Endpoint fijo `GET /api/v3/breachedaccount/{email}?truncateResponse=false`,
  cabecera `hibp-api-key`, User-Agent de la aplicación. 404 = sin listados; 401/403 = clave rechazada; 429 = límite.
  Verificado en la documentación oficial (diciembre 2026). La búsqueda por dominio de HIBP no está implementada
  (requiere verificación del dominio en HIBP). Pwned Passwords no se usa.
- **HTTPS genérico** (`generic.rs`). El usuario define URL base, ruta con `{value}`, cabecera de la clave,
  puntero JSON a la lista y campo con el nombre. Requiere confirmar autorización antes de habilitarlo.

## Flujo con consentimiento

1. `exposure_prepare_check`: valida, muestra destino y campos exactos (el correo completo, solo al propio usuario).
   No transmite nada. El valor en bruto queda solo en memoria (TTL 10 min).
2. `exposure_run_check` (confirmación): registra el consentimiento en `user_consents`
   (`external_transmission:exposure:<tipo>:<proveedor|dns>`, solo nombres de campos y destino) y después consulta.
3. `exposure_cancel_check`: descarta la vista previa y registra la negativa.

Sin conexión (`AppSettings.offline_mode`): no hay peticiones de red ni consentimiento; solo se muestra caché.

## Veredictos

- `malicious_confirmed`: listado **verificado** por un proveedor. Vale solo para ese proveedor.
  La etiqueta compartida de este veredicto dice "Malicioso confirmado por fuente"; para exposición el texto
  del resumen aclara qué se confirma.
- `suspicious_heuristic`: listado no verificado, o señal DNS (SPF/DMARC débil).
- `no_known_detections`: el proveedor no tiene listados, o DNS sin debilidades. **No significa seguro.**
- `not_analyzed`: no ejecutado (offline sin caché, sin clave, propiedad no verificada).
- `unknown`: fallo del proveedor o de DNS sin datos previos.

Riesgo: listado = medio; listado con clases sensibles (contraseñas, tarjetas, identificadores oficiales) = alto;
sin listados = bajo; sin datos = desconocido.

## Caché, antigüedad y alertas

- Los listados de proveedor se guardan en la caché común (`cache_entries`, espacio `exposure`, 24 h), clave = id
  del proveedor + hash del objetivo. Un resultado con caché indica `from_cache` y `data_fetched_at`.
- Si el proveedor falla y hay caché, se muestra la caché con su antigüedad y el estado de la fuente en error.
- Alertas (`exposure_alerts`): al comparar con la comprobación comparable anterior (mismo objetivo, tipo y proveedor,
  con datos), cada indicador nuevo genera una alerta. La primera comprobación no genera alertas.

## Recomendaciones

Texto determinista según los indicadores presentes (cambio de contraseñas y verificación en dos pasos ante
listados; SPF, DMARC según la debilidad). Nunca se añade una recomendación sin hallazgo correspondiente.

## Privacidad y secretos

- Historial y auditoría guardan hash SHA-256 del objetivo y valor enmascarado (`j***@dominio`). Nunca el correo completo.
- Claves de API: solo en el almacén del sistema (`exposure/<id-proveedor>`). La base de datos guarda el nombre.
  La API nunca devuelve la clave, solo `has_api_key`.
- Nunca se piden contraseñas. Nunca se consultan credenciales robadas ni fuentes ilícitas. No hay scraping.
- Peticiones: solo HTTPS, sin redirecciones, sin proxy, validación de IP (bloquea loopback, privadas, link-local,
  metadatos), IPs validadas fijadas en el cliente, límite de 1 MiB y de tiempo.

## Procedimiento de propiedad de dominio

1. `exposure_domain_ownership_start(domain)` genera un token de 256 bits y lo guarda con caducidad de 7 días.
2. El usuario publica `_katia-verification.<dominio>` TXT con valor `katia-verification=<token>`.
3. `exposure_prepare_check` con `domain_ownership` muestra la consulta y `exposure_run_check` la ejecuta.
   Si el valor coincide, la propiedad queda verificada 30 días. Las comprobaciones restringidas se re-validan al confirmar.

## Limitaciones

- No se consultan "fuentes públicas de exposición" distintas de DNS y de los proveedores configurados. No se implementa
  búsqueda en web ni en redes sociales.
- DNS: solo SPF, DMARC y MX. No DKIM, reputación ni contenido. Usa los resolutores del sistema, que ven el dominio consultado.
- Cobertura: solo lo que el proveedor conozca. Otras filtraciones no listadas no aparecen.
- Un proveedor genérico no tiene términos conocidos por KATIA; el usuario asume la autorización.
- Editar un proveedor no permite cambiar su configuración HTTP: hay que eliminarlo y crearlo de nuevo.
- Las vistas previas pendientes viven en memoria: se pierden al cerrar la aplicación.
- Términos de HIBP: la documentación consultada indica CC BY 4.0 (citar a HIBP) y que el uso depende de la
  suscripción; no se verificó en detalle la cláusula de uso comercial.

## Comandos Tauri (registrados en `generate_handler!`)

```
exposure_list_providers()                                  -> Vec<ProviderView>
exposure_save_provider(provider: ProviderInput)            -> ProviderView
exposure_delete_provider(id: String)                       -> ()
exposure_domain_ownership_start(domain: String)            -> OwnershipChallenge
exposure_prepare_check(input: CheckInput)                  -> CheckPreview
exposure_cancel_check(preview_id: String)                  -> ()
exposure_run_check(preview_id: String)                     -> ExposureReport
exposure_list_checks(limit: Option<u32>)                   -> Vec<CheckSummary>
exposure_get_check(id: String)                             -> ExposureReport
exposure_list_alerts(only_open: Option<bool>, limit: Option<u32>) -> Vec<ExposureAlert>
exposure_acknowledge_alert(id: String)                     -> ()
```

Descriptores registrados en `build_registry()` con `katia_exposure::tool_descriptors()` (cuatro herramientas,
todas con `ExternalTransmission` y confirmación obligatoria): `exposure_email_check`, `exposure_domain_dns_check`,
`exposure_domain_ownership_check`, `exposure_domain_breach_check`.

## Requisitos de la aplicación

- `src-tauri/Cargo.toml`: `katia-exposure = { path = "../crates/katia-exposure" }`.
- `lib.rs`: añadir los comandos a `generate_handler!`; `state.rs`: registrar `tool_descriptors()`.
- `services/tauri.ts` no necesita cambios: el servicio `services/exposure.ts` invoca los comandos directamente.

## Pruebas

- `cargo test -p katia-exposure`: unidades (normalización, DNS, HIBP, genérico, SSRF, análisis, alertas) e
  integración con SQLite real (`tests/service_flow.rs`). El almacén de secretos de prueba es un doble en memoria
  del trait `SecretStore`; no hay red en las pruebas.
- Prueba en vivo de HIBP, ignorada: `KATIA_TEST_HIBP_KEY=... cargo test -p katia-exposure -- --ignored hibp_live`.
