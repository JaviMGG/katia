# Limitaciones conocidas

Estado de la verificación: 2026-12-13. Cada entrada indica el módulo afectado y un siguiente paso sugerido.
Las limitaciones de cada módulo están detalladas en `docs/modules/*.md`.

## Pendientes abiertos

| # | Módulo | Limitación | Siguiente paso sugerido |
|---|---|---|---|
| 1 | link / threat | La reputación de enlaces no está conectada a threat-intel. `link_inspect` no hace consulta de reputación; `threat_lookup` se expone para integrarla (`docs/modules/threat.md`). | Cambiar el contrato de confirmación de `link_inspect` para que declare la transmisión del dominio/URL a la fuente; después conectar `lookup_indicator`. |
| 2 | incidents / agents | `incident_case_edit` no tiene un campo `operation` explícito en su esquema. Los agentes lo rechazan (`src-tauri/src/integration/executor.rs`, `unavailable`). | Añadir `operation` (enum de acciones) al esquema y al descriptor; validar en el servicio; reactivarlo para agentes. |
| 3 | core (`get_source_status`) | Devuelve fuentes de marcador: `urlhaus`, `osv` y `virustotal` siempre como `NotConfigured` (`src-tauri/src/commands/mod.rs`). No refleja el estado real de las integraciones. | Leer el estado desde `katia-integrations` (configuración y última sincronización) en vez de la lista fija. |
| 4 | core (dashboard / IA) | El estado de la IA del tablero es de configuración (`disabled`, `no_provider`, `provider_disabled`, `configured`). No comprueba conectividad: no hace ninguna petición al proveedor. | Ofrecer una acción explícita de prueba (`ai_test_provider`) desde el tablero, sin llamarla automáticamente. |
| 5 | core (historial) | `history_list` tiene `limit` (por defecto 50, máximo 200) pero no paginación: no hay cursor ni desplazamiento. | Añadir un cursor (`before_id` o fecha) al comando y a `services/tauri.ts`. |
| 6 | build | El empaquetado Linux está verificado (`.deb`, `.rpm`, `.AppImage` y pacman), pero Windows y macOS solo se generan en CI y aún no se han probado en un equipo real. Los instaladores no están firmados. | Ejecutar `.github/workflows/release.yml`, descargar los artefactos de Windows/macOS y probar la instalación. Añadir firma/notarización antes de una distribución estable. |
| 7 | malware | La ruta con el binario real de YARA no está probada en este entorno: `yara::tests::real_yara_matches_generated_sample` está `#[ignore]` porque requiere `yara` en el `PATH`. | Instalar `yara` y ejecutar `cargo test -p katia-malware-analysis -- --ignored real_yara` en CI o localmente. |
| 8 | todos (UI) | No hay verificación visual de la interfaz: no se han hecho capturas ni pruebas de interacción en la aplicación en marcha. | Añadir pruebas end-to-end (por ejemplo, WebDriver de Tauri) con capturas de las páginas principales. |

## Por módulo

### Link inspector (`docs/modules/link.md`)

- No se inspecciona el contenido de la página ni sus scripts; no se leen cabeceras HTTP completas.
- Sin reputación de enlaces (ver pendiente 1).

### Phishing (`docs/modules/phishing.md`)

- Léxico y listas cortos (marcas, acortadores, extensiones). Producen falsos positivos, por ejemplo con filiales o dominios que contienen una marca.
- Solo español e inglés en el léxico.
- No se comprueban DNS, WHOIS, existencia ni reputación de dominios; no se sigue ningún enlace.
- SPF, DKIM y DMARC solo se conocen si el mensaje trae resultados del servidor receptor.
- En SMS y conversaciones no se puede verificar el número ni la red de origen.
- Los adjuntos no se inspeccionan por contenido (macros, PDF, ZIP).
- Siguiente paso: ampliar el léxico con pruebas de falsos positivos por idioma y marca.

### File inspector (`docs/modules/file.md`)

- Análisis estático: no hay sandbox ni análisis dinámico.
- Las firmas digitales (PE y Mach-O) solo se detectan por presencia; su validez no se verifica.
- Las heurísticas son señales, no pruebas.
- PDF: los objetos dentro de flujos comprimidos no se inspeccionan.
- Archivos mayores de 64 MiB: solo hashes y cabecera.
- ZIP: solo deflate; otros métodos y entradas cifradas se reportan como no legibles.
- Formatos sin analizador específico (RAR, 7z, GZIP, imágenes) solo reciben hashes, cabecera, cadenas y entropía.
- La reputación de hashes no está conectada: todo `no_known_detections` es local.
- Siguiente paso: conectar una fuente de reputación de hashes con el mismo contrato de confirmación que el pendiente 1.

### Privacy inspector (`docs/modules/privacy.md`)

- Solo metadatos y cadenas de metadatos. El contenido visible (píxeles, texto de imagen, cuerpo de documento) no se analiza.
- La limpieza no está disponible para TIFF, HEIF, PDF ni OOXML.
- JPEG sin marcador EOI no se limpia. Los APP1 desconocidos se conservan y se declaran.
- XMP extendido se elimina en la copia pero no se analiza. `docProps/custom.xml` no se lee.
- PDF cifrados no se inspeccionan; el documento se carga completo en memoria.
- Los patrones de texto solo se buscan en valores de metadatos extraídos.

### Exposure (`docs/modules/exposure.md`)

- Solo DNS (SPF, DMARC, MX) y los proveedores configurados. No hay búsqueda en web ni redes sociales.
- DNS usa los resolutores del sistema, que ven el dominio consultado. Sin DKIM, reputación ni contenido.
- La cobertura depende de lo que conozca cada proveedor.
- Un proveedor genérico no tiene términos conocidos por KATIA; el usuario asume la autorización.
- Editar un proveedor no permite cambiar su configuración HTTP: hay que eliminarlo y crearlo de nuevo.
- Las vistas previas pendientes viven en memoria y se pierden al cerrar la aplicación.
- HIBP: la cláusula de uso comercial no se ha verificado en detalle.
- Los agentes no pueden usar estas herramientas (transmiten datos a terceros).

### Threat intelligence (`docs/modules/threat.md`)

- Sin puntuación numérica: el nivel de riesgo se deriva solo del veredicto.
- URLhaus no publica límites de uso en la documentación consultada.
- Hosts IPv6 e indicadores SHA-1 no se consultan en URLhaus.
- Sin integración con el inspector de enlaces (pendiente 1).

### Malware lab (`docs/modules/malware.md`)

- Análisis estático: no hay sandbox ni ejecución dinámica.
- Firmas digitales: solo presencia.
- La huella de importaciones no es imphash.
- YARA depende del binario instalado y de reglas cuyo origen no se verifica. Sin binario no se ejecuta (pendiente 7).
- Las reglas con `include` se rechazan aunque aparezca en un comentario (criterio conservador).
- ClamAV no forma parte del laboratorio (sí está en `file_inspect`).

### Web security auditor (`docs/modules/web.md`)

- Solo la raíz y sus redirecciones al mismo host. No se rastrea el sitio ni se prueban formularios, rutas o autenticación.
- Sin revocación (OCSP/CRL), sin DNSSEC y sin comprobación de HSTS preload.
- Raíces de confianza: `webpki-roots` incluidas en el binario.
- Las reglas de cabeceras son heurísticas; la ausencia de hallazgos no equivale a seguridad.
- `ring` como proveedor TLS; el aviso de obsolescencia por falta de criptografía poscuántica se silencia en un punto (`egress::crypto_provider`).
- Solo se ejecuta sobre dominios autorizados; las pruebas en vivo requieren `KATIA_WEB_AUDIT_TEST_DOMAIN`.

### Vulnerability analyzer (`docs/modules/vuln.md`)

- La coincidencia de versión la hace OSV.dev; KATIA no reevalúa rangos.
- Solo versiones exactas. Rangos sin `==` en `requirements.txt`, `pyproject.toml` y `package.json` no se consultan.
- `yarn.lock`, `poetry.lock` y `go.sum` no indican dependencias directas ("no determinada").
- Dependencias de `git`, rutas o registros no estándar se omiten con aviso.
- Límite de 20 000 dependencias distintas por archivo.
- Solo una fuente (OSV.dev); la interfaz `VulnSource` permite añadir otras.

### Incidents (`docs/modules/incidents.md`)

- Los archivos se leen enteros en memoria, con el límite `max_file_size_mb`.
- La ruta original no se guarda; solo el nombre. Impide volver a localizar el original desde KATIA.
- Sin deduplicación: importar dos veces el mismo archivo crea dos evidencias con el mismo SHA-256.
- Zonas horarias sin desplazamiento se asumen UTC. Dominios solo ASCII (punycode).
- La bóveda no está cifrada; depende de los permisos del sistema de archivos.
- Pendiente 2 (`incident_case_edit`) para agentes.

### Integrations (`docs/modules/integrations.md`)

- Sin cola de reintentos ni sincronización programada: todas las consultas son bajo demanda.
- El adaptador HTTP genérico no conoce los límites ni términos del servicio configurado.
- Un error de clave de URLhaus aparece como `Unavailable`.

### AI engine (`docs/modules/ai.md`, `docs/modules/agents.md`)

- Sin Responses API de OpenAI (solo Chat Completions) y sin listado de modelos.
- Sin herramientas en streaming; los agentes usan la ruta sin streaming.
- Sin límites de uso del proveedor (no expuestos por la API documentada).
- La redacción de datos enviados a la IA es un filtro por patrones; no detecta nombres, direcciones ni datos personales en texto libre.
- El presupuesto de tokens es una estimación (aprox. 4 caracteres por token).
- Agentes: selección automática de roles por palabras clave (sin IA); el plan JSON depende de que el modelo siga el formato.
- Sin reanudación de runs interrumpidos: quedan en `running` si la aplicación se cierra a mitad.

### Núcleo (`docs/ARCHITECTURE.md`)

- `audit_events` es append-only y no se purga por retención. Es una decisión de diseño, pero crece sin límite.
- Las vistas previas y los tokens de archivo caducan (30 minutos para `FileGrants`); tras caducar hay que volver a seleccionar el archivo.
