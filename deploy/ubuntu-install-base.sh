#!/usr/bin/env bash
# Install base data-plane packages for Alloy on Ubuntu (amd64/arm64):
#   haproxy, xray, shadow-tls, caddy, systemd units, placeholder configs.
# Does not install alloy-agent / controller.
#
# Usage: sudo bash ubuntu-install-base.sh
# Optional env overrides:
#   XRAY_VERSION=v26.11.9
#   SHADOWTLS_VERSION=v0.2.25
#   CADDY_VERSION=v2.11.9
#   XRAY_URL=...        # full zip URL override
#   SHADOWTLS_URL=...   # full binary URL override
#   CADDY_URL=...       # full tarball URL override
#   ALLOY_CONTROL_DOMAIN=45.x.x.x.nip.io  # pre-seed HAProxy SNI route to Caddy
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root: sudo bash $0" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
SHADOWTLS_VERSION="${SHADOWTLS_VERSION:-v0.2.25}"
CADDY_VERSION="${CADDY_VERSION:-v2.11.9}"
CADDY_NUM="${CADDY_VERSION#v}"
ALLOY_CONTROL_DOMAIN="${ALLOY_CONTROL_DOMAIN:-}"

if [[ -n "$ALLOY_CONTROL_DOMAIN" ]] && [[ ! "$ALLOY_CONTROL_DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; then
  echo "Invalid ALLOY_CONTROL_DOMAIN: $ALLOY_CONTROL_DOMAIN" >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64|amd64)
    XRAY_ASSET="Xray-linux-64.zip"
    ST_ASSET="shadow-tls-x86_64-unknown-linux-musl"
    CADDY_ASSET="caddy_${CADDY_NUM}_linux_amd64.tar.gz"
    ;;
  aarch64|arm64)
    XRAY_ASSET="Xray-linux-arm64-v8a.zip"
    ST_ASSET="shadow-tls-aarch64-unknown-linux-musl"
    CADDY_ASSET="caddy_${CADDY_NUM}_linux_arm64.tar.gz"
    ;;
  *)
    echo "Unsupported architecture: $(uname -m)" >&2
    exit 1
    ;;
esac

XRAY_URL="${XRAY_URL:-https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}}"
SHADOWTLS_URL="${SHADOWTLS_URL:-https://github.com/ihciah/shadow-tls/releases/download/${SHADOWTLS_VERSION}/${ST_ASSET}}"
CADDY_URL="${CADDY_URL:-https://github.com/caddyserver/caddy/releases/download/${CADDY_VERSION}/${CADDY_ASSET}}"

echo "[1/7] Installing base packages (haproxy, curl, unzip, ca-certificates, python3)..."
apt-get update
apt-get install -y --no-install-recommends \
  -o Dpkg::Options::="--force-confold" \
  haproxy curl unzip ca-certificates python3

echo "[2/7] Installing Xray ${XRAY_VERSION} from ${XRAY_URL} ..."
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

echo "[3/7] Installing shadow-tls ${SHADOWTLS_VERSION} from ${SHADOWTLS_URL} ..."
curl -fL --retry 3 --retry-delay 2 -o "$tmpdir/shadow-tls" "$SHADOWTLS_URL"
install -m 0755 "$tmpdir/shadow-tls" /usr/local/bin/shadow-tls

echo "[4/7] Installing Caddy ${CADDY_VERSION} from ${CADDY_URL} ..."
curl -fL --retry 3 --retry-delay 2 -o "$tmpdir/caddy.tar.gz" "$CADDY_URL"
mkdir -p "$tmpdir/caddy"
tar -xzf "$tmpdir/caddy.tar.gz" -C "$tmpdir/caddy" caddy
install -m 0755 "$tmpdir/caddy/caddy" /usr/local/bin/caddy

echo "[5/7] Creating directories, wrapper, unit files and placeholder configs..."
install -d -m 0755 /etc/alloy /usr/local/etc/xray /etc/caddy
install -d -m 0700 /var/lib/caddy /var/lib/caddy/data /var/lib/caddy/config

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

if [[ ! -s /etc/caddy/Caddyfile ]]; then
  cat > /etc/caddy/Caddyfile <<'CADDYFILE'
{
    auto_https off
}

:8443 {
    respond "alloy-caddy-placeholder"
}
CADDYFILE
fi

# Static HAProxy control-plane files live outside the controller-managed
# haproxy.cfg: conf.d/alloy-control.cfg owns frontend alloy_in, the control SNI
# rule and backend alloy_control; alloy-control-sni.list holds the control domain.
install -d -m 0755 /etc/haproxy/conf.d
cat > /etc/haproxy/conf.d/alloy-control.cfg <<'HACONTROL'
frontend alloy_in
    bind *:443
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
    use_backend alloy_control if { req_ssl_sni -i -f /etc/haproxy/alloy-control-sni.list }
    use_backend %[req_ssl_sni,lower,map(/etc/haproxy/alloy-routes.map,alloy_unmatched)]

backend alloy_control
    mode tcp
    server caddy 127.0.0.1:8443
HACONTROL
chmod 0644 /etc/haproxy/conf.d/alloy-control.cfg
if [[ -n "$ALLOY_CONTROL_DOMAIN" ]]; then
  printf '%s\n' "$ALLOY_CONTROL_DOMAIN" > /etc/haproxy/alloy-control-sni.list
elif [[ ! -f /etc/haproxy/alloy-control-sni.list ]]; then
  : > /etc/haproxy/alloy-control-sni.list
fi
chmod 0644 /etc/haproxy/alloy-control-sni.list
if [[ ! -f /etc/haproxy/alloy-routes.map ]]; then
  : > /etc/haproxy/alloy-routes.map
fi
chmod 0644 /etc/haproxy/alloy-routes.map

# Controller-managed haproxy.cfg only contains backends + alloy-routes.map;
# migrate older configs by removing inline frontend alloy_in / backend alloy_control.
python3 - /etc/haproxy/haproxy.cfg <<'PY'
import re
import sys

path = sys.argv[1]
try:
    lines = open(path).read().splitlines()
except FileNotFoundError:
    lines = []
is_alloy = any(
    not l.startswith((" ", "\t"))
    and (l.strip().startswith("frontend alloy_in") or l.strip().startswith("backend alloy_"))
    for l in lines
)
if not is_alloy:
    lines = """global
    maxconn 4096

defaults
    mode tcp
    timeout connect 5s
    timeout client 60s
    timeout server 60s
    timeout tunnel 1h

backend alloy_unmatched
    mode tcp
""".splitlines()
else:
    out = []
    i = 0
    while i < len(lines):
        l = lines[i]
        top = not l.startswith((" ", "\t"))
        # frontend alloy_in now lives in conf.d/alloy-control.cfg
        if top and l.strip().startswith("frontend alloy_in"):
            i += 1
            while i < len(lines) and (lines[i].strip() == "" or lines[i].startswith((" ", "\t"))):
                i += 1
            continue
        # backend alloy_control now lives in conf.d/alloy-control.cfg
        if re.match(r"^\s*backend\s+alloy_control\s*$", l):
            i += 1
            while i < len(lines):
                nl = lines[i]
                if nl.strip() == "":
                    j = i + 1
                    while j < len(lines) and lines[j].strip() == "":
                        j += 1
                    if j >= len(lines) or not lines[j].startswith((" ", "\t")):
                        i = j
                        break
                    i += 1
                    continue
                if nl.startswith((" ", "\t")):
                    i += 1
                    continue
                break
            continue
        out.append(l)
        i += 1
    lines = out
    while lines and lines[-1].strip() == "":
        lines.pop()
    has_unmatched = any(
        not l.startswith((" ", "\t")) and re.match(r"^backend\s+alloy_unmatched\s*$", l.strip())
        for l in lines
    )
    if not has_unmatched:
        lines.append("")
        lines.append("backend alloy_unmatched")
        lines.append("    mode tcp")
open(path, "w").write("\n".join(lines) + "\n")
PY

install -d -m 0755 /etc/systemd/system/haproxy.service.d
cat > /etc/systemd/system/haproxy.service.d/alloy.conf <<'HADROP'
[Service]
ExecStart=
ExecStart=/usr/sbin/haproxy -Ws -f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d/ -p $PIDFILE $EXTRAOPTS
ExecReload=
ExecReload=/usr/sbin/haproxy -Ws -f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d/ -c $EXTRAOPTS
ExecReload=/bin/kill -USR2 $MAINPID
HADROP
if ! haproxy -c -f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d/ >/dev/null; then
  echo "HAProxy config validation failed" >&2
  exit 1
fi

cat > /etc/systemd/system/caddy.service <<'CADDYSVC'
[Unit]
Description=Caddy (Alloy control-plane TLS)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
Environment=XDG_DATA_HOME=/var/lib/caddy/data
Environment=XDG_CONFIG_HOME=/var/lib/caddy/config
Environment=GOMEMLIMIT=64MiB
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
CADDYSVC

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

echo "[6/7] Enabling and starting services..."
systemctl daemon-reload
systemctl enable xray shadowtls caddy haproxy >/dev/null
systemctl enable --now xray shadowtls
# haproxy may already be running with Ubuntu's default config; restart so the
# placeholder/control-route config takes effect.
systemctl restart haproxy
systemctl restart caddy
sleep 1

echo "[7/7] Status:"
systemctl --no-pager --lines=0 status haproxy xray shadowtls caddy || true
echo
/usr/local/bin/xray version | sed -n '1p'
/usr/local/bin/shadow-tls --version
/usr/local/bin/caddy version | sed -n '1p'
haproxy -v | sed -n '1p'
echo
echo "Listening ports:"
ss -lntp | grep -E ':(443|8443|10085|10444|10001|10443)\b' || true
echo
echo "Base installation complete."
echo "Next: install alloy-agent and let the controller push real configs."
