#!/bin/sh
# Neon Studio v0.2.0 — 1-Click macOS / Linux Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.sh | sh
set -eu

DRY_RUN="${NEON_STUDIO_INSTALL_DRY_RUN:-0}"
NO_LAUNCH="${NEON_STUDIO_NO_LAUNCH:-0}"
PKG_SOURCE="${NEON_STUDIO_SOURCE:-}"

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --no-launch) NO_LAUNCH=1 ;;
        --source=*) PKG_SOURCE="${arg#*=}" ;;
    esac
done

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
VENV_DIR="$NEON_HOME/venv"
LOCAL_BIN="$HOME/.local/bin"

if [ -z "$PKG_SOURCE" ]; then
    if command -v git >/dev/null 2>&1; then
        PKG_SOURCE="git+https://github.com/BlackBadHope/neon-studio.git"
    else
        PKG_SOURCE="https://github.com/BlackBadHope/neon-studio/archive/refs/heads/main.zip"
    fi
fi

step "Checking Python >= 3.10..."
if ! PY_BIN="$(find_python)"; then
    printf 'ERROR: Python 3.10+ is required. Install python3 (brew install python / apt install python3 python3-venv) and retry.\n' >&2
    exit 1
fi
step "Found Python: $PY_BIN"

SYS_BROWSER=""
if SYS_BROWSER="$(find_system_chromium)"; then
    :
fi

if [ "$DRY_RUN" = "1" ]; then
    step "Dry-run passed: home=$NEON_HOME, source=$PKG_SOURCE, system_browser=${SYS_BROWSER:-none}"
    exit 0
fi

mkdir -p "$NEON_HOME" "$LOCAL_BIN"

if [ ! -x "$VENV_DIR/bin/python" ]; then
    step "Creating isolated virtual environment at $VENV_DIR..."
    "$PY_BIN" -m venv "$VENV_DIR"
fi

step "Installing Neon Studio ($PKG_SOURCE)..."
"$VENV_DIR/bin/python" -m pip install --upgrade pip --quiet
"$VENV_DIR/bin/python" -m pip install --upgrade "$PKG_SOURCE"

if [ -n "$SYS_BROWSER" ]; then
    step "Detected system Chromium browser ($SYS_BROWSER) — zero extra browser download needed!"
else
    step "No system Chrome/Chromium detected — installing Playwright Chromium..."
    "$VENV_DIR/bin/python" -m playwright install chromium
fi

ln -sf "$VENV_DIR/bin/neon-studio" "$LOCAL_BIN/neon-studio"
step "Linked CLI to $LOCAL_BIN/neon-studio"

case ":${PATH:-}:" in
    *":$LOCAL_BIN:"*) ;;
    *) step "Tip: ensure $LOCAL_BIN is on your PATH (export PATH=\"\$HOME/.local/bin:\$PATH\")." ;;
esac

OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Darwin" ] && [ -d "$HOME/Desktop" ]; then
    LAUNCHER="$HOME/Desktop/Neon Studio.command"
    cat >"$LAUNCHER" <<EOF
#!/bin/sh
exec "$VENV_DIR/bin/neon-studio" --root "\$HOME"
EOF
    chmod +x "$LAUNCHER"
    step "Created Desktop launcher: $LAUNCHER"
elif [ "$OS_NAME" = "Linux" ] && { [ -d "$HOME/.local/share/applications" ] || [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; }; then
    APP_DIR="$HOME/.local/share/applications"
    mkdir -p "$APP_DIR"
    DESKTOP_FILE="$APP_DIR/neon-studio.desktop"
    cat >"$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Neon Studio
Comment=Local Fail-Closed AI Coding Studio for Web Gemini
Exec=$VENV_DIR/bin/neon-studio --root $HOME
Terminal=false
Categories=Development;IDE;
EOF
    chmod +x "$DESKTOP_FILE"
    step "Created desktop entry: $DESKTOP_FILE"
fi

if [ "$NO_LAUNCH" != "1" ]; then
    WORK_ROOT="$(pwd)"
    step "Starting Neon Studio for $WORK_ROOT..."
    nohup "$VENV_DIR/bin/neon-studio" --root "$WORK_ROOT" >"$NEON_HOME/daemon.log" 2>&1 &
    printf '\nNeon Studio v0.2.0 is starting! Opening http://127.0.0.1:18955 in your browser...\n'
    printf '  Run "neon-studio" inside any repository anytime.\n'
else
    step "Installation complete! Run '$LOCAL_BIN/neon-studio' in any repository to start."
fi
