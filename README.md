# KATIA

Plataforma de inteligencia de ciberseguridad en una aplicación de escritorio local. Combina herramientas de
seguridad personal (comprobar enlaces, mensajes, archivos y privacidad) con investigación defensiva
(indicadores de amenaza, muestras, auditoría web, dependencias, exposición e incidentes).

Stack: Tauri 2, Rust, React, TypeScript, SQLite. Todo se ejecuta en el equipo: no hay servidores propios.
Las operaciones técnicas las hacen motores y reglas deterministas; la IA solo interpreta y explica.

## Herramientas

Diez herramientas, cada una con su descriptor de permisos registrado en `build_registry()`:

| Herramienta | Qué hace | Documentación |
|---|---|---|
| Inspector de enlaces | Reglas sobre la URL, redirecciones opcionales, lectura de QR | `docs/modules/link.md` |
| Detector de phishing | Análisis de texto, SMS, conversaciones, cabeceras y archivos | `docs/modules/phishing.md` |
| Seguridad de archivos | Hashes, identificación, análisis estático y ClamAV opcional | `docs/modules/file.md` |
| Privacidad | Inspección de metadatos y copia limpia | `docs/modules/privacy.md` |
| Exposición digital | Filtraciones por correo o dominio, DNS, propiedad de dominio | `docs/modules/exposure.md` |
| Inteligencia de amenazas | Consulta de indicadores (IOC) y clasificación | `docs/modules/threat.md` |
| Laboratorio de malware | Análisis estático de muestras y reglas YARA | `docs/modules/malware.md` |
| Auditoría web | Cabeceras, TLS y cookies de un dominio autorizado | `docs/modules/web.md` |
| Vulnerabilidades | Dependencias de lockfiles y consulta a OSV.dev | `docs/modules/vuln.md` |
| Investigación de incidentes | Casos, evidencias, cronología, relaciones y exportación | `docs/modules/incidents.md` |

Tres funciones de inteligencia:

- **Centro de inteligencia de amenazas**: consulta de indicadores contra fuentes configuradas, con caché y
  antigüedad visibles.
- **Asistente de IA**: proveedores OpenAI (Chat Completions), Qwen (DashScope, modo compatible), Ollama local y
  endpoints compatibles con OpenAI. Opcional; sin proveedor la aplicación funciona igual.
- **Sistema multiagente**: roles que usan las herramientas anteriores bajo el control de Rust. Los agentes solo
  leen por defecto y cada permiso adicional se concede por ejecución.

## Modos de funcionamiento

| Función | Sin conexión | En línea | Clave de API |
|---|---|---|---|
| Inspector de enlaces | Reglas, historial y QR | Sondeo de redirecciones (opcional) | No |
| Phishing | Todo | No usa red | No |
| Seguridad de archivos | Todo (ClamAV local si está instalado) | No usa red | No |
| Privacidad | Todo | No usa red | No |
| Exposición digital | Solo caché con antigüedad | DNS y proveedores configurados | HIBP y proveedores genéricos, si lo exigen |
| Inteligencia de amenazas | Listas locales y caché | URLhaus y fuentes configuradas | URLhaus (`Auth-Key`) |
| Laboratorio de malware | Todo (YARA si el binario está instalado) | No usa red | No |
| Auditoría web | No (bloqueada) | Solo dominios autorizados | No |
| Vulnerabilidades | Lectura de lockfiles | Consulta a OSV.dev | No, según el módulo |
| Investigación de incidentes | Todo | No usa red | No |
| Asistente de IA | Desactivado; Ollama en localhost sigue disponible | Proveedores remotos | Sí, salvo Ollama |
| Sistema multiagente | Herramientas locales sin IA | Según las herramientas usadas | Solo si usa IA |

`offline_mode` en los ajustes bloquea todas las peticiones de red. Las claves de API se guardan solo en el
almacén nativo del sistema (Secret Service en Linux, Credential Manager en Windows, Keychain en macOS),
nunca en la base de datos ni en archivos.

## Requisitos

- Rust estable, edición 2024, `rust-version` 1.94 o superior.
- Node.js 24 o superior y npm.
- Linux: librerías de Tauri 2. En este equipo se han verificado con `pkg-config`:
  `webkit2gtk-4.1`, `javascriptcoregtk-4.1` y `libsoup-3.0`.
- Linux, Arch Linux: paquetes `webkit2gtk-4.1` (incluye `javascriptcoregtk-4.1`) y `libsoup3` (proporciona `libsoup-3.0`).
  Los nombres de paquetes para Debian y Ubuntu no se han verificado; consulta la guía de Tauri para tu distribución.
- Secretos: almacén nativo del sistema. En Linux, un proveedor de Secret Service activo (GNOME Keyring o
  KWallet con `org.freedesktop.secrets`); en Windows, Credential Manager; en macOS, Keychain.
- Opcional: `yara` en el `PATH` (laboratorio de malware) y ClamAV (análisis de archivos).

## Descarga e instalación

La primera versión se publica en [GitHub Releases](https://github.com/JaviMGG/katia/releases):

- **Linux**: `.AppImage` (portable), `.deb` y `.rpm`.
- **Windows**: instalador NSIS (`.exe`) y paquete `.msi`.
- **macOS**: `.dmg` para Apple Silicon y para Intel.

Los instaladores de esta primera versión no están firmados. En macOS, abre la aplicación con clic derecho →
«Abrir» la primera vez; en Windows, SmartScreen puede pedir confirmación. Los datos y la base de datos se
guardan en el directorio de datos de la aplicación; no se envían a servidores propios.

## Desarrollo

```bash
cd frontend && npm install && cd ..
npm --prefix frontend run dev        # servidor Vite en 127.0.0.1:1420 (terminal 1)
cargo run -p katia-app               # aplicación de escritorio (terminal 2)
```

## Pruebas y comprobaciones

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cd frontend && npm run typecheck && npm test && npm run lint && npm run format:check
```

Los comandos, los resultados de la última ejecución y las pruebas marcadas `#[ignore]` (que requieren red,
claves o binarios externos) están en [docs/TESTING.md](docs/TESTING.md).

## Compilación

```bash
npm ci                                         # CLI de Tauri para la raíz
npm ci --prefix frontend                       # dependencias del frontend
cargo build -p katia-app                       # binario de depuración: target/debug/katia
```

Compilación de producción e instaladores (desde la raíz):

```bash
npm run tauri build                           # binario release + instaladores en target/release/bundle
npm run tauri build -- --no-bundle            # solo binario release: target/release/katia
```

El hook `beforeBuildCommand` de `src-tauri/tauri.conf.json` ejecuta `npm run build` en `frontend/`. Para
instalar en Linux sin empaquetar también está `scripts/install-local.sh`.

## Configuración

Las variables de entorno están listadas por nombre en `.env.example`. La aplicación no carga ningún archivo
`.env`: si necesitas `RUST_LOG`, expórtalo en el shell antes de ejecutar.

## Documentación

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): módulos, propiedad por área, permisos, SSRF, modo sin conexión,
  registro de comandos y herramientas registradas.
- [docs/TESTING.md](docs/TESTING.md): comandos de prueba, lint y compilación, con resultados y fecha.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): limitaciones conocidas y siguientes pasos.
- [docs/modules/](docs/modules/): detalle de cada módulo.
- Especificación funcional: `kat.md` (fuera de este repositorio).
