# Pruebas, lint y compilación

Resultados registrados el 2026-12-13 en Linux (CachyOS, rustc 1.100.1, Node 24.22.3), sobre el árbol de trabajo
sin commit. Los comandos se ejecutan desde la raíz del repositorio salvo que se indique `frontend/`.

## Resumen de la ejecución del 2026-12-13

| Comprobación | Comando | Resultado |
|---|---|---|
| Formato Rust | `cargo fmt --all -- --check` | Exit 0, sin diferencias |
| Lint Rust | `cargo clippy --workspace --all-targets` | Exit 0, 0 avisos (Cargo reutilizó la caché: "Finished ... in 0.21s"; sin avisos reproducidos) |
| Pruebas Rust | `cargo test --workspace` | Exit 0: 49 suites, 489 pruebas pasadas, 0 fallidas, 7 ignoradas |
| Compilación de desarrollo | `cargo build -p katia-app` | Exit 0, perfil `dev`, 12.42 s |
| Arranque de la aplicación | `timeout 20 ./target/debug/katia` | Exit 124 (sigue en marcha a los 20 s; `timeout` la detiene). stderr vacío |
| Tipos TypeScript | `cd frontend && npx tsc --noEmit` | Exit 0 |
| Pruebas frontend | `cd frontend && npx vitest run` | Exit 0: 17 ficheros, 54 pruebas pasadas |
| Lint frontend | `cd frontend && npm run lint` | Exit 0 (`eslint .`) |
| Formato frontend | `cd frontend && npm run format:check` | Exit 0 (Prettier) |
| Compilación frontend | `cd frontend && npm run build` | Exit 0 (`tsc --noEmit && vite build`); también ejecutada dentro del build de release |
| Compilación de producción y empaquetado | `npm run tauri build` | Exit 0, 3 min 47 s; `.deb`, `.rpm`, `.AppImage` y paquete pacman |

Detalles:

- `cargo test --workspace`: sin pruebas fallidas. Las 489 pruebas cubren el workspace completo (núcleo,
  base de datos, auditoría, crates de dominio, orquestador y `katia-app`).
- Arranque: stdout con una línea `INFO base de datos lista`; stderr sin líneas. La ventana gráfica no se ha
  verificado visualmente (ver `docs/LIMITATIONS.md`, pendiente 8).

## Comandos

### Formato, lint y compilación de Rust

```bash
cargo fmt --all -- --check                    # formato; exit 0 si no hay cambios pendientes
cargo clippy --workspace --all-targets        # lint de todo el workspace, incluidas pruebas
cargo check --workspace                       # comprobación rápida sin generar binarios
cargo build -p katia-app                      # binario de depuración: target/debug/katia
```

### Pruebas de Rust

```bash
cargo test --workspace                        # todas las pruebas no ignoradas
cargo test -p katia-core -p katia-database -p katia-audit   # núcleo, base de datos y auditoría
cargo test -p katia-agents                    # orquestador (pruebas con SQLite real y dobles de prueba)
```

Pruebas marcadas `#[ignore]` (no se ejecutan por defecto). Cada una necesita algo que no hay en un entorno
aislado:

| Prueba | Crate | Requisito | Comando |
|---|---|---|---|
| `secrets::tests::os_keyring_round_trip` | katia-core | Secret Service activo en el bus de sesión | `cargo test -p katia-core -- --ignored os_keyring_round_trip` |
| `hibp::tests::hibp_live` | katia-exposure | Red y `KATIA_TEST_HIBP_KEY` | `cargo test -p katia-exposure -- --ignored hibp_live` |
| `urlhaus_connection_test_with_real_key` | katia-integrations (`tests/live.rs`) | Red y `KATIA_URLHAUS_KEY` | `cargo test -p katia-integrations --test live -- --ignored` |
| `remote::tests::probe_follows_a_live_redirect_chain_headers_only` | katia-link-inspector | Red | `cargo test -p katia-link-inspector -- --ignored probe_follows` |
| `yara::tests::real_yara_matches_generated_sample` | katia-malware-analysis | Binario `yara` en el `PATH` | `cargo test -p katia-malware-analysis -- --ignored real_yara` |
| `osv::tests::osv_live_lookup_returns_records_for_known_old_version` | katia-vulnerability | Red (api.osv.dev) | `cargo test -p katia-vulnerability -- --ignored osv_live` |
| `service::live_audit_of_authorized_domain` | katia-web-audit | Red y `KATIA_WEB_AUDIT_TEST_DOMAIN` (dominio propio autorizado) | `cargo test -p katia-web-audit -- --ignored live_audit` |

Ninguna de las 7 se ha ejecutado en esta sesión. Las claves no se guardan en el repositorio; se pasan como
variables de entorno de la sesión (ver `.env.example`, solo nombres).

### Frontend (desde `frontend/`)

```bash
cd frontend
npm install                 # instalación de dependencias (solo la primera vez)
npm run typecheck           # tsc --noEmit
npm test                    # vitest run
npm run lint                # eslint .
npm run format:check        # prettier --check .
npm run build               # tsc --noEmit && vite build -> frontend/dist
```

### Aplicación

```bash
npm --prefix frontend run dev            # servidor Vite en 127.0.0.1:1420
cargo run -p katia-app                   # aplicación en modo desarrollo (usa el servidor Vite)
timeout 20 ./target/debug/katia          # arranque de 20 s para comprobar que no falla al iniciar
```

### Compilación de producción y empaquetado

La raíz del repositorio tiene un `package.json` con la CLI de Tauri y `beforeBuildCommand` usa un `cwd` explícito
hacia `frontend/`, así que el build funciona desde la raíz sin overrides.

```bash
npm ci
npm ci --prefix frontend
npm run tauri build
```

Resultado del 2026-12-13:

- `npm run tauri build`: **Exit 0**, 3 min 47 s.
- `target/release/katia`: 43 MB.
- `target/release/bundle/deb/KATIA_0.1.0_amd64.deb`: 15.93 MiB.
- `target/release/bundle/rpm/KATIA-0.1.0-1.x86_64.rpm`: 15.94 MiB.
- `target/release/bundle/appimage/KATIA_0.1.0_amd64.AppImage`: 121.46 MiB.
- `target/release/bundle/pacman/KATIA_0.1.0_x86_64.tar.gz`: 15.93 MiB.

`timeout 15 ./target/release/katia` y el AppImage con `--appimage-extract-and-run` arrancaron y registraron
`base de datos lista`; `timeout` los detuvo a los 15 s. Los instaladores de Windows y macOS se generan en el
workflow `.github/workflows/release.yml` y aún no se han ejecutado en este equipo.

## Dependencias del sistema (Linux)

Verificadas con `pkg-config` y `pacman -Qo`: `webkit2gtk-4.1` 2.54.4 (incluye `javascriptcoregtk-4.1`) y
`libsoup-3.0` 3.8.1 (paquete `libsoup3`). Ver `README.md`.

## Qué no cubre esta ejecución

- Pruebas de integración con red, claves reales o binarios externos (las 7 ignoradas).
- Verificación visual de la interfaz y capturas.
- Instaladores de Windows y macOS: se generan en CI y no se han probado localmente.
- Instaladores sin firma de código: macOS y Windows mostrarán avisos de Gatekeeper/SmartScreen.
