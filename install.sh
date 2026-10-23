#!/usr/bin/env bash
#
# install.sh — Installs the SynthHires Bridge daemon from the rolling `edge`
# release (or a pinned tag) without a browser.
#
#   curl -fsSL https://raw.githubusercontent.com/planobinario/synth-hires-bridge/main/install.sh | bash
#   curl -fsSL .../install.sh | bash -s -- --backend https://app.example.com --systemd
#
# Flags:
#   --tag TAG        Release tag (default: edge). Pin e.g. --tag v0.1.20.
#   --backend URL    Backend origin shown in `pair` hints (default: https://synthhires.com).
#   --dir DIR        Install directory (default: ~/.local/bin).
#   --systemd        Also install+start a systemd user service (Linux only).
#   --no-doctor      Skip the post-install `doctor` check.
#   --uninstall      Remove the binary (+ user service if present) and exit.
#   -h, --help       This help.
#
# Security note: `edge` is a rolling release with no signed manifest yet
# (signed updates are tracked in the web repo's docs/bridge-design.md §8).
# Downloads run over HTTPS from github.com; pin --tag for reproducible hosts.
# Binary naming: Cargo builds `synth-hires-bridge` (with hyphen); releases,
# install.sh and Docker rename it to `synthhires-bridge` (no hyphen).
set -euo pipefail

REPO="planobinario/synth-hires-bridge"
TAG="edge"
BACKEND="https://synthhires.com"
DIR="${HOME}/.local/bin"
SYSTEMD=0
DOCTOR=1
UNINSTALL=0

usage() { sed -n '2,/^set /p' "$0" | sed 's/^#\{0,1\} //'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="${2:?}"; shift 2 ;;
    --backend) BACKEND="${2:?}"; shift 2 ;;
    --dir) DIR="${2:?}"; shift 2 ;;
    --systemd) SYSTEMD=1; shift ;;
    --no-doctor) DOCTOR=0; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1 (see --help)" >&2; exit 1 ;;
  esac
done

BIN="synth-hires-bridge"
TARGET="${DIR}/${BIN}"

if [ "$UNINSTALL" -eq 1 ]; then
  systemctl --user disable --now synth-hires-bridge.service 2>/dev/null || true
  rm -f "$TARGET" "${HOME}/.config/systemd/user/synth-hires-bridge.service" \
        "${HOME}/.local/share/applications/synth-hires-bridge.desktop" \
        "${HOME}/.local/share/icons/hicolor/256x256/apps/synth-hires-bridge.png" \
        "${HOME}/.local/share/pixmaps/synth-hires-bridge.png"
  systemctl --user daemon-reload 2>/dev/null || true
  echo "Uninstalled ${TARGET}."
  exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}-${ARCH}" in
  Linux-x86_64)       ASSET="synthhires-bridge-linux-x64" ;;
  Linux-aarch64|Linux-arm64) ASSET="synthhires-bridge-linux-arm64" ;;
  Darwin-x86_64|Darwin-arm64) ASSET="synthhires-bridge-macos" ;;
  *) echo "Unsupported platform: ${OS}-${ARCH}." >&2
     echo "Windows: download the .exe from https://github.com/${REPO}/releases/tag/${TAG}." >&2
     exit 1 ;;
esac

need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing required tool: $1" >&2; exit 1; }; }
need curl
mkdir -p "$DIR"

if [ -f /etc/os-release ] && grep -qi '^ID=nixos' /etc/os-release; then
  echo "NixOS detected: packaging prebuilt release binary hermetically with autoPatchelfHook (zero compilation)..."
  need nix-build
  TMP_BIN=$(mktemp)
  URL="https://github.com/${REPO}/releases/download/${TAG}/${ASSET}"
  echo "Downloading ${ASSET} (${TAG})..."
  curl -fsSL --retry 3 -o "$TMP_BIN" "$URL"
  chmod +x "$TMP_BIN"

  NIX_STORE_PATH=$(nix-build --no-out-link --builders "" --argstr tag "$TAG" --argstr srcPath "$TMP_BIN" -E '{ tag, srcPath }: with import <nixpkgs> {}; let libxdoCompat = runCommand "libxdo-compat" {} "mkdir -p $out/lib; ln -s ${xdotool}/lib/libxdo.so.4 $out/lib/libxdo.so.3"; in stdenv.mkDerivation { pname = "synth-hires-bridge"; version = tag; src = /. + srcPath; dontUnpack = true; nativeBuildInputs = [ autoPatchelfHook wrapGAppsHook3 ]; buildInputs = [ openssl glib gtk3 dbus libayatana-appindicator xdotool libxdoCompat libxkbcommon libxcb libX11 libXcursor libXrandr libXi stdenv.cc.cc.lib ]; installPhase = "mkdir -p $out/bin; cp $src $out/bin/synth-hires-bridge; chmod +x $out/bin/synth-hires-bridge"; }')
  rm -f "$TMP_BIN"
  ln -sf "${NIX_STORE_PATH}/bin/synth-hires-bridge" "$TARGET"
  ln -sf "${NIX_STORE_PATH}/bin/synth-hires-bridge" "${DIR}/synth-hires-bridge"
  echo "Installed hermetically to ${TARGET} via Nix store (${NIX_STORE_PATH})."
else
  URL="https://github.com/${REPO}/releases/download/${TAG}/${ASSET}"
  echo "Downloading ${ASSET} (${TAG})..."
  curl -fsSL --retry 3 -o "$TARGET" "$URL"
  chmod +x "$TARGET"
fi

if [ "$OS" = "Linux" ]; then
  # Desktop launcher & high-resolution application icon
  ICON_DIR="${HOME}/.local/share/icons/hicolor/256x256/apps"
  PIXMAP_DIR="${HOME}/.local/share/pixmaps"
  APP_DIR="${HOME}/.local/share/applications"
  mkdir -p "$ICON_DIR" "$PIXMAP_DIR" "$APP_DIR"

  ICON_URL="https://raw.githubusercontent.com/${REPO}/main/apps/desktop-daemon/assets/icon.png"
  curl -fsSL --retry 3 -o "${ICON_DIR}/synth-hires-bridge.png" "$ICON_URL" 2>/dev/null || true
  cp -f "${ICON_DIR}/synth-hires-bridge.png" "${PIXMAP_DIR}/synth-hires-bridge.png" 2>/dev/null || true

  cat > "${APP_DIR}/synth-hires-bridge.desktop" <<EOF
[Desktop Entry]
Name=SynthHires Bridge
GenericName=Desktop Bridge Daemon
Comment=Bridges AI agents to your local filesystem, terminal and browser
Exec=${TARGET} run
Icon=synth-hires-bridge
Terminal=false
Type=Application
Categories=Development;Utility;
StartupWMClass=synth-hires-bridge
Keywords=synth;hires;bridge;agent;ai;
Actions=Status;Logs;

[Desktop Action Status]
Name=Ver Estado
Exec=${TARGET} status

[Desktop Action Logs]
Name=Ver Registros
Exec=${TARGET} logs
EOF
  update-desktop-database "$APP_DIR" 2>/dev/null || true
fi

case ":${PATH}:" in
  *":${DIR}:"*) ;;
  *) echo "NOTE: ${DIR} is not on your PATH. Add: export PATH=\"${DIR}:\$PATH\"" ;;
esac

if [ "$SYSTEMD" -eq 1 ]; then
  if [ "$OS" != "Linux" ]; then echo "--systemd is Linux-only; skipped." >&2
  elif ! command -v systemctl >/dev/null 2>&1; then echo "No systemctl; skipped user service." >&2
  else
    UNIT="${HOME}/.config/systemd/user/synth-hires-bridge.service"
    mkdir -p "$(dirname "$UNIT")"
    cat > "$UNIT" <<EOF
[Unit]
Description=SynthHires Bridge Daemon
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${TARGET} --headless --backend-url "${BACKEND}" run
Restart=always
RestartSec=5s

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now synth-hires-bridge.service
    echo "Systemd user service installed and started."
  fi
fi

if [ "$DOCTOR" -eq 1 ]; then
  echo "--- doctor ---"
  "$TARGET" doctor || echo "(doctor reported issues — see above; pairing still possible)"
fi

cat <<EOF

Installed: ${TARGET}
Next (after logging in on the web):
  1. Open Connections → "Conectar equipo" and copy the code (it shows the backend: ${BACKEND}).
  2. Pair this machine:
       ${BIN} pair "${BACKEND}" <CODE>
     (non-interactive alternative: SYNTHHIRES_BACKEND_URL="${BACKEND}" ${BIN} pair ... )
  3. Run the daemon:  ${BIN} run   (foreground)  — or it is already running via --systemd.
  4. Health:  ${BIN} status   ·   ${BIN} logs
EOF
