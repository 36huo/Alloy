#!/usr/bin/env bash
# Install base data-plane packages for Alloy on Ubuntu (amd64/arm64):
#   haproxy, xray, shadow-tls, systemd units, placeholder configs.
# Does not install alloy-agent / controller.
#
# Usage: sudo bash ubuntu-install-base.sh
# Optional env overrides:
#   XRAY_VERSION=v26.11.9
#   SHADOWTLS_VERSION=v0.2.25
#   XRAY_URL=...        # full zip URL override
#   SHADOWTLS_URL=...   # full binary URL override
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root: sudo bash $0" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
SHADOWTLS_VERSION="${SHADOWTLS_VERSION:-v0.2.25}"

case "$(uname -m)" in
  x86_64|amd64)
    XRAY_ASSET="Xray-linux-64.zip"
    ST_ASSET="shadow-tls-x86_64-unknown-linux-musl"
    ;;
  aarch64|arm64)
    XRAY_ASSET="Xray-linux-arm64-v8a.zip"
    ST_ASSET="shadow-tls-aarch64-unknown-linux-musl"
    ;;
  *)
    echo "Unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

XRAY_URL="${XRAY_URL:-https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}}"
SHADOWTLS_URL="${SHADOWTLS_URL:-https://github.com/ihciah/shadow-tls/releases/download/${SHADOWTLS_VERSION}/${ST_ASSET}}"

echo "[1/6] Installing base packages (haproxy, curl, unzip, ca-certificates)..."
apt-get update
apt-get install -y --no-install-recommends \
  -o Dpkg::Options::="--force-confold" \
  haproxy curl unzip ca-certificates

echo "[2/6] Installing Xray ${XRAY_VERSION} from ${XRAY_URL} ..."
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fL --retry 3 --retry-delay 2 -o "$tmpdir/xray.zip" "$XRAY_URL"
unzip -q -o "$tmpdir/xray.zip" -d "$tmpdir/xray"
install -m 0755 "$tmpdir/xray/xray" /usr/local/bin/xray
install -d -m 0755 /usr/local/share/xray
for f in geoip.dat geosite.dat; do
  if [[ -f "$tmpdir/xray/$f" ]]; then
    install -m 0644 "$tmpdir/xray/$f" "/usr/local/share/xray/$f"
  fi
done

echo "[3/6] Installing shadow-tls ${SHADOWTLS_VERSION} from ${SHADOWTLS_URL} ..."
curl -fL --retry 3 --retry-delay 2 -o "$tmpdir/shadow-tls" "$SHADOWTLS_URL"
install -m 0755 "$tmpdir/shadow-tls" /usr/local/bin/shadow-tls

echo "[4/6] Creating directories, wrapper, unit files and placeholder configs..."
install -d -m 0755 /etc/alloy /usr/local/etc/xray

cat > /usr/local/bin/alloy-shadowtls-run <<'RUNNER'
#!/bin/sh
set -e
if [ ! -s /etc/alloy/shadowtls.args ]; then
  echo "missing /etc/alloy/shadowtls.args" >&2
  exit 1
fi
exec /usr/local/bin/shadow-tls $(cat /etc/alloy/shadowtls.args)
RUNNER
chmod 0755 /usr/local/bin/alloy-shadowtls-run

if [[ ! -f /usr/local/etc/xray/config.json ]]; then
  cat > /usr/local/etc/xray/config.json <<'XRAYCFG'
{
  "log": { "loglevel": "warning" },
  "api": { "tag": "api", "services": ["HandlerService", "StatsService"] },
  "stats": {},
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": { "address": "127.0.0.1" }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom", "settings": {} }
  ],
  "routing": {
    "rules": [
      { "type": "field", "inboundTag": ["api"], "outboundTag": "api" }
    ]
  }
}
XRAYCFG
  chmod 0600 /usr/local/etc/xray/config.json
fi

if [[ ! -s /etc/alloy/shadowtls.args ]]; then
  cat > /etc/alloy/shadowtls.args <<'STARGS'
--v3
--strict
server
--listen
127.0.0.1:10444
--server
127.0.0.1:10001
--tls
www.cloudflare.com:443
--password
placeholder-change-me
STARGS
  chmod 0600 /etc/alloy/shadowtls.args
fi

cat > /etc/systemd/system/xray.service <<'XRAYSVC'
[Unit]
Description=Xray Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/config.json
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576
LimitNPROC=1000000

[Install]
WantedBy=multi-user.target
XRAYSVC

cat > /etc/systemd/system/shadowtls.service <<'STSVC'
[Unit]
Description=ShadowTLS v3 front (static config rendered by Alloy)
After=network-online.target xray.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/alloy-shadowtls-run
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
STSVC

# Verify the placeholder config before starting.
/usr/local/bin/xray run -test -c /usr/local/etc/xray/config.json >/dev/null

echo "[5/6] Enabling and starting services..."
systemctl daemon-reload
systemctl enable --now haproxy
systemctl enable --now xray
systemctl enable --now shadowtls
sleep 1

echo "[6/6] Status:"
systemctl --no-pager --lines=0 status haproxy xray shadowtls || true
echo
/usr/local/bin/xray version | sed -n '1p'
/usr/local/bin/shadow-tls --version
haproxy -v | sed -n '1p'
echo
echo "Listening ports:"
ss -lntp | grep -E ':(443|10085|10444|10001|10443)\b' || true
echo
echo "Base installation complete."
echo "Next: install alloy-agent and let the controller push real configs."
