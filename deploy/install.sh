#!/usr/bin/env bash
#
# ft-cot-gateway reference installer.
#
# Installs the FrostTak Meshtastic-to-CoT gateway on a Linux host (Raspberry Pi
# or amd64). This is the STANDALONE reference copy. In normal use the FrostTak
# server serves its own templated version of this script with your API key and
# gateway id already baked into the environment below.
#
# Usage:
#   FTTAK_SERVER=https://tak.example.com \
#   FTTAK_API_KEY=ftk_xxxxxxxxxxxxxxxx \
#   FTTAK_GATEWAY_ID=pi-meshgw-01 \
#   sudo -E bash install.sh
#
# Required environment variables:
#   FTTAK_SERVER      Base URL of the FrostTak server (https://host[:port])
#   FTTAK_API_KEY     Gateway API key (ftk_...)
#   FTTAK_GATEWAY_ID  Stable identifier for this gateway
#
# Optional:
#   FTTAK_VERSION     Release tag to install (default: latest)
#   REPO              GitHub repo slug (default: mattronix/ft-cot-gateway)
#
set -euo pipefail

REPO="${REPO:-mattronix/ft-cot-gateway}"
VERSION="${FTTAK_VERSION:-latest}"
# Service-user-owned so the daemon can self-update (download + atomic rename)
# under ProtectSystem=strict, which keeps /usr read-only.
BIN_DIR="/opt/ft-cot-gateway"
CONF_DIR="/etc/ft-cot-gateway"
SERVICE="ft-cot-gateway"
SVC_USER="ft-cot-gateway"

die() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root (use sudo -E)"
: "${FTTAK_SERVER:?set FTTAK_SERVER}"
: "${FTTAK_API_KEY:?set FTTAK_API_KEY}"
: "${FTTAK_GATEWAY_ID:?set FTTAK_GATEWAY_ID}"

# --- detect architecture ---
case "$(uname -m)" in
  aarch64|arm64)  ASSET="ft-cot-gateway-linux-arm64" ;;
  armv7l|armv6l)  ASSET="ft-cot-gateway-linux-armv7" ;;
  x86_64|amd64)   ASSET="ft-cot-gateway-linux-amd64" ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
echo "==> architecture $(uname -m) -> ${ASSET}"

# --- resolve download URL ---
if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
fi

# --- dedicated service user (created before install so it can own the bin dir) ---
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
  echo "==> created service user ${SVC_USER}"
fi

# --- download binary ---
# Stage in BIN_DIR then atomically rename over the target: a plain in-place
# write (install/copy over the live path) fails with ETXTBSY when the service
# is already running that binary (reinstall/upgrade over a live gateway).
mkdir -p "$BIN_DIR"
TMP="$(mktemp "${BIN_DIR}/.ft-cot-gateway.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
echo "==> downloading ${URL}"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$URL" -o "$TMP"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMP" "$URL"
else
  die "need curl or wget"
fi
chmod 0755 "$TMP"
mv -f "$TMP" "${BIN_DIR}/${SERVICE}"
chown -R "$SVC_USER":"$SVC_USER" "$BIN_DIR"
echo "==> installed ${BIN_DIR}/${SERVICE}"
# Allow serial device access.
if getent group dialout >/dev/null 2>&1; then
  usermod -aG dialout "$SVC_USER" || true
fi

# --- config.yaml ---
mkdir -p "$CONF_DIR"
cat > "${CONF_DIR}/config.yaml" <<EOF
server: "${FTTAK_SERVER}"
apiKey: "${FTTAK_API_KEY}"
gatewayId: "${FTTAK_GATEWAY_ID}"
EOF
chown -R "$SVC_USER":"$SVC_USER" "$CONF_DIR"
chmod 0750 "$CONF_DIR"
chmod 0640 "${CONF_DIR}/config.yaml"
echo "==> wrote ${CONF_DIR}/config.yaml"

# --- systemd unit ---
cat > "/etc/systemd/system/${SERVICE}.service" <<'EOF'
[Unit]
Description=FrostTak Meshtastic-to-CoT Gateway
Documentation=https://github.com/mattronix/ft-cot-gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ft-cot-gateway
Group=ft-cot-gateway
SupplementaryGroups=dialout
ExecStart=/opt/ft-cot-gateway/ft-cot-gateway --config /etc/ft-cot-gateway/config.yaml
Restart=always
RestartSec=5
StartLimitIntervalSec=0
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/etc/ft-cot-gateway /opt/ft-cot-gateway
DeviceAllow=char-ttyUSB rw
DeviceAllow=char-ttyACM rw

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE"
systemctl restart "$SERVICE"
echo "==> ${SERVICE} enabled and started"
echo
echo "Check status: systemctl status ${SERVICE}"
echo "Follow logs:  journalctl -u ${SERVICE} -f"
