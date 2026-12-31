#!/usr/bin/env bash
# Alloy Agent Lite 安装脚本（Ubuntu / root）。
# 仅管理本机已有 Xray 中指定 tag 的 VLESS inbound 用户（VLESS+WS+TLS 等），
# 不安装、不修改、不重启 haproxy / Xray / Caddy / nginx 配置。
#
# 示例：
#   curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy-agent-lite.sh | \
#     sudo bash -s -- --vless-inbound-tag vless-ws
set -euo pipefail

RELEASE_BASE="${ALLOY_RELEASE_BASE:-https://github.com/36huo/Alloy/releases/latest/download}"

CLUSTER_SECRET="${ALLOY_CLUSTER_SECRET:-}"
VLESS_INBOUND_TAG="vless-ws"
XRAY_API="127.0.0.1:10085"
LISTEN="127.0.0.1:8848"
STATE_DIR="/var/lib/alloy-lite"
AGENT_URL=""
FORCE=0
TAG_SET=0
XRAY_SET=0
LISTEN_SET=0
STATE_SET=0

usage() {
  cat <<'USAGE'
Alloy Agent Lite installer (Xray-only, no HAProxy/Caddy/ShadowTLS management)

Options / environment:
  --cluster-secret SECRET     Deprecated / ignored (no longer needed)
  --vless-inbound-tag TAG     Xray VLESS inbound tag (default: vless-ws)
  --xray-api ADDR             Local Xray API address (default: 127.0.0.1:10085)
  --listen ADDR               Agent API listen address (default: 127.0.0.1:8848)
  --state-dir DIR             State directory (default: /var/lib/alloy-lite)
  --agent-url URL             Override alloy-agent-lite download URL
  --force                     Rewrite /etc/alloy/agent-lite.json and generate a new api_token
  -h, --help                  Show this help
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster-secret) CLUSTER_SECRET="${2:-}"; shift 2 ;;
    --vless-inbound-tag) VLESS_INBOUND_TAG="${2:-}"; TAG_SET=1; shift 2 ;;
    --xray-api) XRAY_API="${2:-}"; XRAY_SET=1; shift 2 ;;
    --listen) LISTEN="${2:-}"; LISTEN_SET=1; shift 2 ;;
    --state-dir) STATE_DIR="${2:-}"; STATE_SET=1; shift 2 ;;
    --agent-url) AGENT_URL="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "please run as root (sudo)"
[[ -n "$VLESS_INBOUND_TAG" ]] || die "vless_inbound_tag is required"

export DEBIAN_FRONTEND=noninteractive
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  apt-get update
  apt-get install -y --no-install-recommends curl python3 ca-certificates
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
if [[ -z "$AGENT_URL" ]]; then
  AGENT_URL="$RELEASE_BASE/alloy-agent-lite-linux-$ARCH"
fi

echo "[agent-lite] downloading alloy-agent-lite from $AGENT_URL ..."
curl -fsSL --retry 3 "$AGENT_URL" -o "$TMPDIR/alloy-agent-lite"
install -m 0755 "$TMPDIR/alloy-agent-lite" /usr/local/bin/alloy-agent-lite
install -d -m 0755 /etc/alloy "$STATE_DIR"

CFG_PATH="/etc/alloy/agent-lite.json"
if [[ -s "$CFG_PATH" && "$FORCE" -eq 0 ]]; then
  echo "[agent-lite] $CFG_PATH exists, keeping existing config (use --force to regenerate)"
  python3 - "$CFG_PATH" "$TAG_SET" "$VLESS_INBOUND_TAG" "$XRAY_SET" "$XRAY_API" "$LISTEN_SET" "$LISTEN" "$STATE_SET" "$STATE_DIR" <<'PY'
import json, sys
path = sys.argv[1]
tag_set, tag = int(sys.argv[2]), sys.argv[3]
xray_set, xray_api = int(sys.argv[4]), sys.argv[5]
listen_set, listen = int(sys.argv[6]), sys.argv[7]
state_set, state_dir = int(sys.argv[8]), sys.argv[9]
cfg = json.load(open(path))
if tag_set and tag:
    cfg["vless_inbound_tag"] = tag
if xray_set and xray_api:
    cfg["xray_api"] = xray_api
if listen_set and listen:
    cfg["listen"] = listen
elif not listen_set:
    cur = str(cfg.get("listen", ""))
    if ":" in cur:
        host, port = cur.rsplit(":", 1)
        if host.strip("[]") in ("", "0.0.0.0", "::") and port:
            cfg["listen"] = "127.0.0.1:" + port
if state_set and state_dir:
    cfg["state_dir"] = state_dir
cfg["manage_static"] = False
cfg["manage_ss"] = False
cfg.setdefault("vless_flow", "")
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
else
  API_TOKEN="$(python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)"
  python3 - "$CFG_PATH" "$API_TOKEN" "$LISTEN" "$STATE_DIR" "$XRAY_API" "$VLESS_INBOUND_TAG" <<'PY'
import json, sys
path, token, listen, state_dir, xray_api, tag = sys.argv[1:7]
cfg = {
    "api_token": token,
    "listen": listen,
    "state_dir": state_dir,
    "xray_api": xray_api,
    "reconcile_interval": "5s",
    "stats_interval": "30s",
    "sync_interval": "2m",
    "manage_static": False,
    "manage_ss": False,
    "vless_inbound_tag": tag,
    "vless_flow": "",
    "xray_service": "xray",
    "upgrade_binary_path": "/usr/local/bin/alloy-agent-lite",
    "upgrade_service": "alloy-agent-lite",
    "mock": False,
    "mock_traffic": False,
}
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
  chmod 0600 "$CFG_PATH"
fi

cat > /etc/systemd/system/alloy-agent-lite.service <<'UNIT'
[Unit]
Description=Alloy Node Agent Lite (Xray-only)
After=network-online.target xray.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/alloy-agent-lite --config /etc/alloy/agent-lite.json
Restart=always
RestartSec=3
StateDirectory=alloy-lite

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable alloy-agent-lite >/dev/null
systemctl restart alloy-agent-lite
sleep 2
systemctl --no-pager --lines=0 status alloy-agent-lite || true

API_TOKEN="$(python3 - "$CFG_PATH" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
print(cfg.get("api_token", ""))
PY
)"

echo
echo "[agent-lite] done. alloy-agent-lite: $(systemctl is-active alloy-agent-lite || true)"
CFG_SUMMARY="$(python3 - "$CFG_PATH" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))
print(f"{cfg.get('vless_inbound_tag','')}|{cfg.get('xray_api','')}|{cfg.get('listen','')}")
PY
)"
CFG_TAG="${CFG_SUMMARY%%|*}"
REST="${CFG_SUMMARY#*|}"
CFG_XRAY="${REST%%|*}"
CFG_LISTEN="${REST#*|}"
echo "[agent-lite] VLESS inbound tag: ${CFG_TAG}"
echo "[agent-lite] Xray API         : ${CFG_XRAY}"
echo "[agent-lite] Listen           : ${CFG_LISTEN}"
echo "[agent-lite] API Token        : ${API_TOKEN}"
echo
echo "[agent-lite] Requirements:"
echo "  1. Existing Xray must expose HandlerService + StatsService on ${XRAY_API}"
echo "     (api inbound, \"stats\": {}, routing rule inboundTag=api -> outboundTag=api)."
echo "  2. Configure nginx (HTTPS) to reverse proxy your chosen path to ${LISTEN}, e.g.:"
echo "       location /agent/ { proxy_pass http://127.0.0.1:8848/; }"
echo "  3. In Controller add a node with type 'Lite / VLESS+WS', fill public address,"
echo "     TLS SNI, WebSocket path/Host, API URL (https://your-domain/agent) and the token above."
echo "[agent-lite] logs: journalctl -u alloy-agent-lite -f"
