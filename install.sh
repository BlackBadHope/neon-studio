#!/bin/sh
# Neon Studio v0.3.0 — 1-Click macOS / Linux Installer (Gemini Harness Pack)
# Usage: curl -fsSL https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.sh | sh
set -eu

MODE="${NEON_STUDIO_MODE:-api}"
DRY_RUN="${NEON_STUDIO_INSTALL_DRY_RUN:-0}"
NO_LAUNCH="${NEON_STUDIO_NO_LAUNCH:-0}"
PKG_SOURCE="${NEON_STUDIO_SOURCE:-}"
PKG_REF="${NEON_STUDIO_REF:-main}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --no-launch) NO_LAUNCH=1 ;;
        --mode=*) MODE="${1#*=}" ;;
        --mode)
            shift
            if [ "$#" -eq 0 ]; then
                printf 'ERROR: --mode requires a value (core, api, web, pack).\n' >&2
                exit 1
            fi
            MODE="$1"
            ;;
        --source=*) PKG_SOURCE="${1#*=}" ;;
        --source)
            shift
            if [ "$#" -eq 0 ]; then
                printf 'ERROR: --source requires a value.\n' >&2
                exit 1
            fi
            PKG_SOURCE="$1"
            ;;
        --ref=*) PKG_REF="${1#*=}" ;;
        --ref)
            shift
            if [ "$#" -eq 0 ]; then
                printf 'ERROR: --ref requires a value.\n' >&2
                exit 1
            fi
            PKG_REF="$1"
            ;;
    esac
    shift
done

case "$MODE" in
    core|api|web|pack) ;;
    *)
        printf 'ERROR: Invalid --mode value "%s". Expected one of: core, api, web, pack.\n' "$MODE" >&2
        exit 1
        ;;
esac

step() {
    printf '[Neon Studio] %s\n' "$1"
}

find_python() {
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1; then
            if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
                command -v "$cand"
                return 0
            fi
        fi
    done
    return 1
}

check_python_venv() {
    "$1" -c 'import venv, ensurepip' >/dev/null 2>&1
}

find_system_chromium() {
    if [ "$(uname -s)" = "Darwin" ]; then
        for app in \
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
            "/Applications/Chromium.app/Contents/MacOS/Chromium" \
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
            "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
            if [ -x "$app" ]; then
                printf '%s\n' "$app"
                return 0
            fi
        done
    fi
    for bin in google-chrome google-chrome-stable chromium chromium-browser microsoft-edge; do
        if command -v "$bin" >/dev/null 2>&1; then
            command -v "$bin"
            return 0
        fi
    done
    return 1
}

NEON_HOME="${NEON_STUDIO_HOME:-$HOME/.neon-studio}"
WORKSPACE_DIR="$HOME/NeonStudioWorkspace"
VENV_DIR="$NEON_HOME/venv"
LOCAL_BIN="$HOME/.local/bin"

if [ -z "$PKG_SOURCE" ]; then
    if command -v git >/dev/null 2>&1; then
        PKG_SOURCE="git+https://github.com/BlackBadHope/neon-studio.git@$PKG_REF"
    else
        PKG_SOURCE="https://github.com/BlackBadHope/neon-studio/archive/$PKG_REF.zip"
    fi
fi

if [ "$MODE" = "core" ]; then
    INSTALL_SPEC="$PKG_SOURCE"
else
    case "$PKG_SOURCE" in
        git+*|http://*|https://*)
            INSTALL_SPEC="neon-studio[$MODE] @ $PKG_SOURCE"
            ;;
        *)
            INSTALL_SPEC="${PKG_SOURCE}[$MODE]"
            ;;
    esac
fi

step "Checking Python >= 3.10..."
if ! PY_BIN="$(find_python)"; then
    printf 'ERROR: Python 3.10+ is required. Install python3 (brew install python / apt install python3 python3-venv) and retry.\n' >&2
    exit 1
fi
step "Found Python: $PY_BIN"

VENV_OK=1
if ! check_python_venv "$PY_BIN"; then
    VENV_OK=0
fi

SYS_BROWSER=""
if SYS_BROWSER="$(find_system_chromium)"; then
    :
fi

if [ "$DRY_RUN" = "1" ]; then
    step "Dry-run passed: mode=$MODE, home=$NEON_HOME, ref=$PKG_REF, source=$PKG_SOURCE, spec=$INSTALL_SPEC, workspace=$WORKSPACE_DIR, venv_ok=$VENV_OK, system_browser=${SYS_BROWSER:-none}"
    exit 0
fi

if [ "$VENV_OK" != "1" ]; then
    printf 'ERROR: Python venv/ensurepip module is missing. On Debian/Ubuntu run: sudo apt-get install -y python3-venv\n' >&2
    exit 1
fi

mkdir -p "$NEON_HOME" "$LOCAL_BIN" "$WORKSPACE_DIR"

if [ ! -x "$VENV_DIR/bin/python" ]; then
    step "Creating isolated virtual environment at $VENV_DIR..."
    "$PY_BIN" -m venv "$VENV_DIR"
fi

step "Installing Neon Studio ($MODE mode: $INSTALL_SPEC)..."
"$VENV_DIR/bin/python" -m pip install --upgrade pip --quiet
"$VENV_DIR/bin/python" -m pip install --upgrade "$INSTALL_SPEC"

OS_NAME="$(uname -s)"
if [ "$MODE" = "web" ] || [ "$MODE" = "pack" ]; then
    if [ -n "$SYS_BROWSER" ]; then
        step "Detected system Chromium browser ($SYS_BROWSER) — zero extra browser download needed!"
    else
        step "No system Chrome/Chromium detected — installing Playwright Chromium..."
        "$VENV_DIR/bin/python" -m playwright install chromium
        if [ "$OS_NAME" = "Linux" ]; then
            if [ "$(id -u)" = "0" ]; then
                step "Installing Chromium Linux shared libraries (playwright install-deps chromium)..."
                "$VENV_DIR/bin/python" -m playwright install-deps chromium || true
            else
                step "Note (Linux): If Chromium fails to launch due to missing shared libraries, run:"
                step "  sudo \"$VENV_DIR/bin/python\" -m playwright install-deps chromium"
            fi
        fi
    fi
else
    step "Mode '$MODE' requires zero browser downloads (skipping Playwright Chromium)."
fi

ln -sf "$VENV_DIR/bin/neon-studio" "$LOCAL_BIN/neon-studio"
step "Linked CLI to $LOCAL_BIN/neon-studio"

case ":${PATH:-}:" in
    *":$LOCAL_BIN:"*) ;;
    *) step "Tip: ensure $LOCAL_BIN is on your PATH (export PATH=\"\$HOME/.local/bin:\$PATH\")." ;;
esac

if [ "$OS_NAME" = "Darwin" ] && [ -d "$HOME/Desktop" ]; then
    LAUNCHER="$HOME/Desktop/Neon Studio.command"
    cat >"$LAUNCHER" <<EOF
#!/bin/sh
mkdir -p "\$HOME/NeonStudioWorkspace"
exec "$VENV_DIR/bin/neon-studio" --root "\$HOME/NeonStudioWorkspace"
EOF
    chmod +x "$LAUNCHER"
    step "Created Desktop launcher: $LAUNCHER (workspace: $WORKSPACE_DIR)"
elif [ "$OS_NAME" = "Linux" ] && { [ -d "$HOME/.local/share/applications" ] || [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; }; then
    APP_DIR="$HOME/.local/share/applications"
    mkdir -p "$APP_DIR"
    DESKTOP_FILE="$APP_DIR/neon-studio.desktop"
    cat >"$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Neon Studio
Comment=Unified Local-First Gemini Harness Pack
Exec="$VENV_DIR/bin/neon-studio" --root "$WORKSPACE_DIR"
Terminal=false
Categories=Development;IDE;
EOF
    chmod +x "$DESKTOP_FILE"
    step "Created desktop entry: $DESKTOP_FILE (workspace: $WORKSPACE_DIR)"
fi

if [ "$NO_LAUNCH" != "1" ]; then
    CUR_DIR="$(pwd)"
    if [ "$CUR_DIR" = "$HOME" ] || [ "$CUR_DIR" = "/" ]; then
        WORK_ROOT="$WORKSPACE_DIR"
    else
        WORK_ROOT="$CUR_DIR"
    fi
    step "Starting Neon Studio for $WORK_ROOT..."
    nohup "$VENV_DIR/bin/neon-studio" --root "$WORK_ROOT" >"$NEON_HOME/daemon.log" 2>&1 &
    printf '\nNeon Studio v0.3.0 (%s mode) is starting! Opening your browser (default http://127.0.0.1:18955, or next free port; see %s/daemon.log)...\n' "$MODE" "$NEON_HOME"
    printf '  Official Gemini API (default): export GEMINI_API_KEY=... or use "gemini" CLI.\n'
    printf '  Optional Web Ultra Ghost Chrome: re-run with --mode web (or --mode pack).\n'
    printf '  Run "neon-studio" inside any repository anytime.\n'
else
    step "Installation complete (v0.3.0, $MODE mode)! Set GEMINI_API_KEY (or use 'gemini' CLI), or re-run with --mode web for Ghost Chrome. Run '$LOCAL_BIN/neon-studio' in any repository to start."
fi
