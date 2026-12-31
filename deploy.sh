#!/usr/bin/env bash
# Alloy 新 VPS 一句话部署脚本（Ubuntu / root）。
# 不需要任何预共享密钥：
#   - 自动安装 haproxy / Xray / shadow-tls / Caddy / alloy-agent；
#   - 自动检测公网 IPv4，使用 <ip>.nip.io 作为管理域名；
#   - Caddy 在 8443 终止 TLS，HAProxy 按控制域名 SNI 转发到 Caddy；
#   - alloy-agent 只监听 127.0.0.1:8848（HTTPS 模式）；
#   - 在节点本地生成该 VPS 专属 api_token；
#   - 输出面板添加节点所需的 API URL 和 api_token。
#
# 如果 alloy-agent 已经在运行，重复执行只会升级 alloy-agent 客户端，
# 不会重新安装或重启 haproxy / Xray / shadow-tls / Caddy（可用
# --reinstall-base 强制刷新基础组件与 HAProxy/Caddy 配置）。
#
# 示例：
#   curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy.sh | sudo bash -s --
#
# 局域网 / 无公网入口测试节点可加 --no-tls，回退为 HTTP 直连 0.0.0.0:8848。
set -euo pipefail

REPO_RAW_BASE="${ALLOY_RAW_BASE:-https://raw.githubusercontent.com/36huo/Alloy/main}"
RELEASE_BASE="${ALLOY_RELEASE_BASE:-https://github.com/36huo/Alloy/releases/latest/download}"

CLUSTER_SECRET="${ALLOY_CLUSTER_SECRET:-}"
PUBLIC_IP="${ALLOY_PUBLIC_IP:-}"
CONTROL_DOMAIN="${ALLOY_CONTROL_DOMAIN:-}"
ACME_EMAIL="${ALLOY_ACME_EMAIL:-}"
LISTEN=""
LISTEN_SET=0
USE_TLS=1
AGENT_URL=""
BASE_SCRIPT_URL=""
SKIP_BASE=0
REINSTALL_BASE=0
FORCE=0

usage() {
  cat <<'USAGE'
Alloy node deploy (wait mode)

Options / environment:
  --cluster-secret SECRET   Deprecated / ignored (no longer needed for node deployment)
  --control-domain DOMAIN   Control-plane TLS domain (or ALLOY_CONTROL_DOMAIN);
                            default: <public-ip>.nip.io
  --public-ip IP            Public IPv4 override for <public-ip>.nip.io
                            (or ALLOY_PUBLIC_IP)
  --acme-email EMAIL        ACME account email (or ALLOY_ACME_EMAIL)
  --listen ADDR             Agent API listen address
                            (default: 127.0.0.1:8848 with HTTPS, 0.0.0.0:8848 with --no-tls)
  --no-tls                  Disable Caddy/HTTPS and use plain HTTP + listen directly
  --agent-url URL           Override alloy-agent download URL
  --base-script-url URL     Override ubuntu-install-base.sh URL
  --skip-base               Skip base stack install
  --reinstall-base          Re-run base stack install even if alloy-agent is running
  --force                   Rewrite /etc/alloy/agent.json even if it exists
  -h, --help                Show this help

Examples:
  curl -fsSL .../deploy.sh | sudo bash -s --
  sudo bash deploy.sh --cluster-secret xxxx --no-tls   # LAN/test node
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }

valid_ipv4() {
  [[ "$1" =~ ^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$ ]]
}

detect_public_ip() {
  local url ip
  for url in \
    https://api.ipify.org \
    https://ifconfig.me/ip \
    https://ipinfo.io/ip \
    https://ip.sb; do
    ip="$(curl -4 -fsS --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if valid_ipv4 "$ip"; then
      echo "$ip"
      return 0
    fi
  done
  return 1
}

ensure_haproxy_layout() {
  local domain="$1"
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
  if [[ -n "$domain" ]]; then
    printf '%s\n' "$domain" > /etc/haproxy/alloy-control-sni.list
  elif [[ ! -f /etc/haproxy/alloy-control-sni.list ]]; then
    : > /etc/haproxy/alloy-control-sni.list
  fi
  chmod 0644 /etc/haproxy/alloy-control-sni.list
  if [[ ! -f /etc/haproxy/alloy-routes.map ]]; then
    : > /etc/haproxy/alloy-routes.map
  fi
  chmod 0644 /etc/haproxy/alloy-routes.map

  # Controller-managed haproxy.cfg only contains backends; migrate older configs
  # by removing the inline frontend alloy_in and backend alloy_control blocks.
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
  systemctl daemon-reload
  if ! haproxy -c -f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d/ >/dev/null; then
    die "HAProxy config validation failed"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster-secret) CLUSTER_SECRET="${2:-}"; shift 2 ;;
    --control-domain) CONTROL_DOMAIN="${2:-}"; shift 2 ;;
    --public-ip) PUBLIC_IP="${2:-}"; shift 2 ;;
    --acme-email) ACME_EMAIL="${2:-}"; shift 2 ;;
    --listen) LISTEN="${2:-}"; LISTEN_SET=1; shift 2 ;;
    --no-tls) USE_TLS=0; shift ;;
    --agent-url) AGENT_URL="${2:-}"; shift 2 ;;
    --base-script-url) BASE_SCRIPT_URL="${2:-}"; shift 2 ;;
    --skip-base) SKIP_BASE=1; shift ;;
    --reinstall-base) REINSTALL_BASE=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "please run as root (sudo)"


export DEBIAN_FRONTEND=noninteractive
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  apt-get update
  apt-get install -y --no-install-recommends curl python3 ca-certificates
fi

if [[ "$USE_TLS" -eq 1 ]]; then
  if [[ -z "$CONTROL_DOMAIN" ]]; then
    if [[ -z "$PUBLIC_IP" ]]; then
      PUBLIC_IP="$(detect_public_ip || true)"
      [[ -n "$PUBLIC_IP" ]] || die "could not detect public IPv4; use --public-ip/--control-domain, or --no-tls for LAN testing"
    fi
    valid_ipv4 "$PUBLIC_IP" || die "invalid public IPv4: $PUBLIC_IP"
    CONTROL_DOMAIN="${PUBLIC_IP}.nip.io"
  fi
  CONTROL_DOMAIN="$(printf '%s' "$CONTROL_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
  if [[ ! "$CONTROL_DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
    die "invalid control domain: $CONTROL_DOMAIN"
  fi
  if [[ "$LISTEN_SET" -eq 0 ]]; then
    LISTEN="127.0.0.1:8848"
  fi
else
  if [[ "$LISTEN_SET" -eq 0 ]]; then
    LISTEN="0.0.0.0:8848"
  fi
fi
if [[ ! "$LISTEN" =~ :([0-9]+)$ ]]; then
  die "listen must be ADDR:PORT, got: $LISTEN"
fi
LISTEN_PORT="${BASH_REMATCH[1]}"
if (( LISTEN_PORT < 1 || LISTEN_PORT > 65535 )); then
  die "invalid listen port: $LISTEN_PORT"
fi

AGENT_RUNNING=0
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet alloy-agent 2>/dev/null; then
  AGENT_RUNNING=1
fi

if [[ "$AGENT_RUNNING" -eq 1 && "$REINSTALL_BASE" -eq 0 ]]; then
  echo "[deploy] alloy-agent is already running; skipping base stack install, upgrading agent client only"
elif [[ "$SKIP_BASE" -eq 0 ]]; then
  if ! command -v xray >/dev/null 2>&1 || ! command -v shadow-tls >/dev/null 2>&1 || \
     ! command -v haproxy >/dev/null 2>&1 || ! command -v caddy >/dev/null 2>&1 || \
     [[ ! -f /etc/systemd/system/xray.service ]] || \
     [[ ! -f /etc/systemd/system/shadowtls.service ]] || \
     [[ ! -f /etc/systemd/system/caddy.service ]]; then
    echo "[deploy] installing base stack (haproxy / xray / shadow-tls / caddy)..."
    if [[ -z "$BASE_SCRIPT_URL" ]]; then
      BASE_SCRIPT_URL="$RELEASE_BASE/ubuntu-install-base.sh"
    fi
    if ! curl -fsSL --retry 3 "$BASE_SCRIPT_URL" -o "$TMPDIR/ubuntu-install-base.sh" 2>/dev/null; then
      curl -fsSL --retry 3 "$REPO_RAW_BASE/deploy/ubuntu-install-base.sh" -o "$TMPDIR/ubuntu-install-base.sh"
    fi
    BASE_DOMAIN=""
    if [[ "$USE_TLS" -eq 1 ]]; then BASE_DOMAIN="$CONTROL_DOMAIN"; fi
    if ! ALLOY_CONTROL_DOMAIN="$BASE_DOMAIN" bash "$TMPDIR/ubuntu-install-base.sh"; then
      die "base stack installation failed"
    fi
  else
    echo "[deploy] base stack already present, skipping"
  fi
fi

install -d -m 0755 /etc/alloy /var/lib/alloy

KEEP_AGENT_CFG=0
LISTEN_EFFECTIVE="$LISTEN"
if [[ -s /etc/alloy/agent.json && "$FORCE" -eq 0 ]]; then
  KEEP_AGENT_CFG=1
  LISTEN_EFFECTIVE="$(python3 - /etc/alloy/agent.json "$USE_TLS" <<'PY' 2>/dev/null || true
import json, sys
try:
    path = sys.argv[1]
    use_tls = sys.argv[2] == "1"
    cfg = json.load(open(path))
    changed = False
    # Migrate the old 10s default to the slower 2m peer-sync cadence without
    # rotating tokens or other local settings.
    if cfg.get("sync_interval") == "10s":
        cfg["sync_interval"] = "2m"
        changed = True
    # In HTTPS/Caddy deployments Agent should only listen on loopback.
    if use_tls:
        listen = str(cfg.get("listen", ""))
        if ":" in listen:
            host, port = listen.rsplit(":", 1)
            if host.strip("[]") in ("", "0.0.0.0", "::") and port:
                cfg["listen"] = "127.0.0.1:" + port
                changed = True
    if changed:
        with open(path, "w") as f:
            json.dump(cfg, f, indent=2)
            f.write("\n")
    print(cfg.get("listen", ""))
except Exception:
    pass
PY
)"
  if [[ -z "$LISTEN_EFFECTIVE" ]]; then
    LISTEN_EFFECTIVE="$LISTEN"
  fi
fi
AGENT_PORT="${LISTEN_EFFECTIVE##*:}"
if [[ ! "$AGENT_PORT" =~ ^[0-9]+$ ]]; then
  die "could not determine agent listen port from $LISTEN_EFFECTIVE"
fi

LAYOUT_READY=0
if [[ -f /etc/haproxy/conf.d/alloy-control.cfg ]] && \
   grep -q '^frontend alloy_in' /etc/haproxy/conf.d/alloy-control.cfg 2>/dev/null && \
   grep -q 'alloy-routes.map' /etc/haproxy/conf.d/alloy-control.cfg 2>/dev/null && \
   [[ -f /etc/haproxy/alloy-routes.map ]] && \
   [[ -f /etc/systemd/system/haproxy.service.d/alloy.conf ]]; then
  LAYOUT_READY=1
fi

if [[ "$AGENT_RUNNING" -eq 1 && "$REINSTALL_BASE" -eq 0 && "$LAYOUT_READY" -eq 1 ]]; then
  echo "[deploy] keeping existing HAProxy/Caddy config (use --reinstall-base to refresh it)"
else
  if [[ "$AGENT_RUNNING" -eq 1 && "$REINSTALL_BASE" -eq 0 ]]; then
    echo "[deploy] agent is running but HAProxy layout is outdated; refreshing HAProxy/Caddy layout only"
  fi
  LAYOUT_DOMAIN=""
  if [[ "$USE_TLS" -eq 1 ]]; then
    LAYOUT_DOMAIN="$CONTROL_DOMAIN"
  fi
  ensure_haproxy_layout "$LAYOUT_DOMAIN"
  systemctl restart haproxy

  if [[ "$USE_TLS" -eq 1 ]]; then
    echo "[deploy] configuring control endpoint https://${CONTROL_DOMAIN} -> 127.0.0.1:${AGENT_PORT} ..."
    install -d -m 0755 /etc/caddy
    install -d -m 0700 /var/lib/caddy /var/lib/caddy/data /var/lib/caddy/config
    {
      echo "{"
      if [[ -n "$ACME_EMAIL" ]]; then
        echo "    email ${ACME_EMAIL}"
      fi
      echo "    https_port 8443"
      echo "    auto_https disable_redirects"
      echo "}"
      echo
      echo "${CONTROL_DOMAIN} {"
      echo "    reverse_proxy 127.0.0.1:${AGENT_PORT}"
      echo "}"
    } > /etc/caddy/Caddyfile
    chmod 0644 /etc/caddy/Caddyfile
    if ! /usr/local/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null; then
      die "Caddyfile validation failed"
    fi
    systemctl enable caddy >/dev/null 2>&1 || true
    systemctl restart caddy
  fi
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
if [[ -z "$AGENT_URL" ]]; then
  AGENT_URL="$RELEASE_BASE/alloy-agent-linux-$ARCH"
fi
echo "[deploy] downloading alloy-agent from $AGENT_URL ..."
curl -fsSL --retry 3 "$AGENT_URL" -o "$TMPDIR/alloy-agent"
install -m 0755 "$TMPDIR/alloy-agent" /usr/local/bin/alloy-agent

if [[ "$KEEP_AGENT_CFG" -eq 1 ]]; then
  echo "[deploy] /etc/alloy/agent.json exists, keeping existing config (use --force to regenerate)"
else
  API_TOKEN="$(python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)"
  python3 - "/etc/alloy/agent.json" "$API_TOKEN" "$LISTEN" <<'PY'
import json, sys
cfg = {
    "api_token": sys.argv[2],
    "listen": sys.argv[3] or "127.0.0.1:8848",
    "state_dir": "/var/lib/alloy",
    "xray_api": "127.0.0.1:10085",
    "reconcile_interval": "5s",
    "stats_interval": "30s",
    "sync_interval": "2m",
    "manage_static": True,
    "xray_config_path": "/usr/local/etc/xray/config.json",
    "haproxy_config_path": "/etc/haproxy/haproxy.cfg",
    "shadowtls_args_path": "/etc/alloy/shadowtls.args",
    "xray_service": "xray",
    "haproxy_service": "haproxy",
    "shadowtls_service": "shadowtls",
    "upgrade_binary_path": "/usr/local/bin/alloy-agent",
    "upgrade_service": "alloy-agent",
    "mock": False,
    "mock_traffic": False,
}
with open(sys.argv[1], "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
print("[deploy] generated local api_token: " + sys.argv[3])
PY
  chmod 0600 /etc/alloy/agent.json
fi

cat > /etc/systemd/system/alloy-agent.service <<'UNIT'
[Unit]
Description=Alloy Node Agent
After=network-online.target xray.service shadowtls.service haproxy.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/alloy-agent --config /etc/alloy/agent.json
Restart=always
RestartSec=3
StateDirectory=alloy

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable alloy-agent >/dev/null
systemctl restart alloy-agent
sleep 2
systemctl --no-pager --lines=0 status alloy-agent || true

if [[ "$USE_TLS" -eq 1 ]]; then
  echo "[deploy] waiting for HTTPS endpoint https://${CONTROL_DOMAIN} (Caddy certificate) ..."
  READY=0
  for _ in $(seq 1 90); do
    CODE="$(curl --noproxy '*' -sS --max-time 4 \
      --resolve "${CONTROL_DOMAIN}:443:127.0.0.1" \
      -o /dev/null -w '%{http_code}' \
      "https://${CONTROL_DOMAIN}/v1/health" 2>/dev/null || true)"
    if [[ "$CODE" == "401" || "$CODE" == "200" ]]; then
      READY=1
      break
    fi
    sleep 2
  done
  if [[ "$READY" -ne 1 ]]; then
    echo "---- journalctl -u caddy (last 30 lines) ----" >&2
    journalctl -u caddy --no-pager -n 30 -o cat >&2 || true
    die "HTTPS control endpoint did not become ready; check that ${CONTROL_DOMAIN} resolves to this VPS, port 443 is reachable, and HAProxy routes its SNI to Caddy. The api_token remains in /etc/alloy/agent.json."
  fi
fi

API_TOKEN="$(python3 - /etc/alloy/agent.json <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
print(cfg.get("api_token", ""))
PY
)"
if [[ "$USE_TLS" -eq 1 ]]; then
  API_URL="https://${CONTROL_DOMAIN}"
else
  HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  if [[ -z "$HOST_IP" ]]; then HOST_IP="<server-ip>"; fi
  API_URL="http://${HOST_IP}:${LISTEN_PORT}"
fi

echo
echo "[deploy] done. alloy-agent: $(systemctl is-active alloy-agent || true)"
echo "[deploy] API URL  : ${API_URL}"
echo "[deploy] API Token: ${API_TOKEN}"
if [[ "$USE_TLS" -eq 1 ]]; then
  echo "[deploy] Control  : SNI ${CONTROL_DOMAIN} -> Caddy :8443 -> 127.0.0.1:${AGENT_PORT}"
fi
echo "[deploy] waiting for Controller: add this VPS in the Controller panel with the API URL and API Token above."
echo "[deploy] watch logs: journalctl -u alloy-agent -f  (HTTPS/Caddy: journalctl -u caddy -f)"
