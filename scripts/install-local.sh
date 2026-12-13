#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# KATIA · instalador local (sin sudo salvo que aceptes instalar dependencias)
# Uso: scripts/install-local.sh                 → compila en release e instala
#      scripts/install-local.sh --skip-build    → instala el binario ya compilado
#      scripts/install-local.sh --check         → solo comprueba requisitos
#      scripts/install-local.sh --uninstall     → elimina binario, icono y lanzador
#                                                 (tus datos NO se borran)
# Log de arranque: ~/.local/share/dev.katia.desktop/launch.log
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$HOME/.local/bin"
APPS_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/512x512/apps"
DATA_DIR="$HOME/.local/share/dev.katia.desktop"
BIN_PATH="$BIN_DIR/katia"
ICON_PATH="$ICON_DIR/katia.png"
DESKTOP_PATH="$APPS_DIR/katia.desktop"
BUILT_BIN="$ROOT/target/release/katia"
SOURCE_ICON="$ROOT/src-tauri/icons/icon.png"
LAUNCH_LOG="$DATA_DIR/launch.log"

BOLD=$'\033[1m'; DIM=$'\033[2m'; ACCENT=$'\033[35m'; OK=$'\033[32m'; WARN=$'\033[33m'; ERR=$'\033[31m'; RESET=$'\033[0m'
info()  { echo "${ACCENT}▸${RESET} $*"; }
ok()    { echo "${OK}✔${RESET} $*"; }
warn()  { echo "${WARN}!${RESET} $*"; }
die()   { echo "${ERR}✘${RESET} $*" >&2; exit 1; }
ask()   { local r; read -rp "$1 [s/N] " r || true; [[ "$r" =~ ^[sSyY] ]]; }

echo
echo "${BOLD}  KATIA${RESET} ${DIM}· plataforma de ciberseguridad${RESET}"
echo

# ── desinstalación ───────────────────────────────────────────────────────────
if [[ "${1:-}" == "--uninstall" ]]; then
    info "Desinstalando KATIA (tus datos NO se borran)…"
    pkill -x katia 2>/dev/null || true
    rm -f "$BIN_PATH" "$ICON_PATH" "$DESKTOP_PATH"
    command -v update-desktop-database >/dev/null && update-desktop-database "$APPS_DIR" 2>/dev/null || true
    ok "KATIA desinstalado. Datos conservados en: $DATA_DIR"
    exit 0
fi

# ── requisitos ───────────────────────────────────────────────────────────────
check_requirements() {
    command -v cargo >/dev/null || die "Falta Rust/cargo. Instálalo: https://rustup.rs"
    command -v node  >/dev/null || die "Falta Node.js 20+. Instálalo desde https://nodejs.org o con tu gestor de paquetes."
    command -v npm   >/dev/null || die "Falta npm (suele venir con Node.js)."
    ok "Rust $(cargo --version | cut -d' ' -f2) · Node $(node --version)"
}

# Librerías que necesita la app en tiempo de ejecución y de compilación (Tauri 2 en Linux).
install_native_deps() {
    local missing=()
    for lib in webkit2gtk-4.1 javascriptcoregtk-4.1 gtk+-3.0 libsoup-3.0 librsvg-2.0; do
        pkg-config --exists "$lib" 2>/dev/null || missing+=("$lib")
    done
    [[ ${#missing[@]} -eq 0 ]] && { ok "Dependencias de escritorio presentes"; return 0; }

    warn "Faltan librerías del sistema: ${missing[*]}"
    local cmd=""
    if command -v pacman >/dev/null; then
        cmd="sudo pacman -S --needed webkit2gtk-4.1 gtk3 libsoup3 librsvg"
    elif command -v apt-get >/dev/null; then
        cmd="sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev librsvg2-dev build-essential curl wget file libssl-dev"
    elif command -v dnf >/dev/null; then
        cmd="sudo dnf install -y webkit2gtk4.1-devel gtk3-devel libsoup3-devel librsvg2-devel"
    fi
    if [[ -n "$cmd" ]] && ask "¿Instalarlas ahora? ($cmd)"; then
        eval "$cmd"
    else
        die "Instala las dependencias manualmente (${cmd:-ver README.md}) y vuelve a ejecutar el script."
    fi
}

build_app() {
    info "Compilando frontend…"
    if [[ ! -d "$ROOT/frontend/node_modules" ]]; then
        (cd "$ROOT/frontend" && npm ci --no-audit --no-fund)
    fi
    info "Compilando app nativa (release, puede tardar varios minutos)…"
    (cd "$ROOT" && frontend/node_modules/.bin/tauri build --no-bundle)
    ok "Compilación terminada"
}

install_app() {
    [[ -x "$BUILT_BIN" ]] || die "No existe $BUILT_BIN; ejecuta el script sin --skip-build."
    [[ -f "$SOURCE_ICON" ]] || die "No existe $SOURCE_ICON."

    mkdir -p "$BIN_DIR" "$APPS_DIR" "$ICON_DIR" "$DATA_DIR"
    cp "$BUILT_BIN" "$BIN_DIR/katia.new"
    mv -f "$BIN_DIR/katia.new" "$BIN_PATH"
    cp "$SOURCE_ICON" "$ICON_PATH"

    cat > "$DESKTOP_PATH" <<EOF
[Desktop Entry]
Type=Application
Name=KATIA
GenericName=Plataforma de ciberseguridad
Comment=Ciberseguridad personal y análisis defensivo
Exec=$BIN_PATH
Icon=katia
Terminal=false
Categories=Security;Utility;
Keywords=seguridad;phishing;malware;privacidad;
StartupWMClass=katia
StartupNotify=true
EOF
    chmod 644 "$DESKTOP_PATH"
    command -v update-desktop-database >/dev/null && update-desktop-database "$APPS_DIR" 2>/dev/null || true
    ok "KATIA instalado: $BIN_PATH"
    ok "Ya aparece en tu lanzador de aplicaciones (busca «KATIA»)"
    echo "   ${DIM}Datos: $DATA_DIR · Log de arranque: $LAUNCH_LOG${RESET}"
    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *) warn "$BIN_DIR no está en PATH; el lanzador del menú funciona igual." ;;
    esac

    if ask "¿Abrir KATIA ahora?"; then
        # La salida del proceso se guarda para poder diagnosticar fallos de arranque.
        (setsid nohup "$BIN_PATH" > "$LAUNCH_LOG" 2>&1 < /dev/null &)
        sleep 3
        if pgrep -x katia >/dev/null; then
            ok "KATIA abierto (log: $LAUNCH_LOG)"
        else
            warn "KATIA se cerró al arrancar. Revisa $LAUNCH_LOG"
            [[ -s "$LAUNCH_LOG" ]] && tail -n 15 "$LAUNCH_LOG" | sed 's/^/   /'
        fi
    fi
}

# ── flujo ────────────────────────────────────────────────────────────────────
mode="${1:-install}"
case "$mode" in
    --check)
        check_requirements
        install_native_deps
        ok "Requisitos correctos"
        exit 0
        ;;
    --skip-build|install|"")
        check_requirements
        install_native_deps
        [[ "$mode" == "--skip-build" ]] || build_app
        install_app
        ;;
    *)
        die "Opción no válida: $mode (usa --check, --skip-build o --uninstall)"
        ;;
esac

echo
ok "¡Listo!"
