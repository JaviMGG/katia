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
| Pruebas frontend | `cd frontend && npx vitest run` | Exit 0: 14 ficheros, 43 pruebas pasadas |
| Lint frontend | `cd frontend && npm run lint` | Exit 0 (`eslint .`) |
| Formato frontend | `cd frontend && npm run format:check` | Exit 0 (Prettier) |
| Compilación frontend | `cd frontend && npm run build` | Exit 0 (`tsc --noEmit && vite build`); también ejecutada dentro del build de release |
| Compilación de producción sin empaquetar | ver abajo | Exit 0, 6 min 03 s, `target/release/katia` (44 MB) |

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

### Compilación de producción sin empaquetar

El comando `tauri build --no-bundle` existe en la CLI (`frontend/node_modules/.bin/tauri build --help`). Desde la
raíz del repositorio no hay `package.json`, así que `npx tauri` no encuentra la CLI local y intentaría descargarla.

Resultado del 2026-12-13:

- `frontend/node_modules/.bin/tauri build --no-bundle`: **Exit 1**. La CLI ejecuta `beforeBuildCommand`
  (`npm run build --prefix frontend`, definido en `src-tauri/tauri.conf.json`) desde `frontend/`, así que npm busca
  `frontend/frontend/package.json` (`ENOENT`).
- Con el mismo comando y un override de configuración: **Exit 0**.

```bash
frontend/node_modules/.bin/tauri build --no-bundle --config '{"build":{"beforeBuildCommand":"npm run build"}}'
```

Produce `target/release/katia` (44 MB, 6 min 03 s en este equipo). No se ha ejecutado empaquetado: no se han
descargado herramientas de empaquetado ni se ha generado ningún instalador. Para corregir el fallo sin override,
ajustar `beforeBuildCommand` en `src-tauri/tauri.conf.json`; no se ha hecho porque ese archivo pertenece a `src-tauri/`.

## Dependencias del sistema (Linux)

Verificadas con `pkg-config` y `pacman -Qo`: `webkit2gtk-4.1` 2.54.4 (incluye `javascriptcoregtk-4.1`) y
`libsoup-3.0` 3.8.1 (paquete `libsoup3`). Ver `README.md`.

## Qué no cubre esta ejecución

- Pruebas de integración con red, claves reales o binarios externos (las 7 ignoradas).
- Verificación visual de la interfaz y capturas.
- Instalador empaquetado.
