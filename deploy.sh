#!/usr/bin/env bash
# Alloy 新 VPS 一句话部署脚本（Ubuntu / root）。
# 只需要提供 cluster_secret：
#   - 自动安装 haproxy / Xray / shadow-tls / alloy-agent；
#   - 在节点本地生成该 VPS 专属 api_token；
#   - 写入 /etc/alloy/agent.json 并启动 Agent 等待 Controller 连接；
#   - 之后在 Controller 面板添加节点（填公网地址、SNI 等），Controller 会主动连接并下发全部配置。
#
# 示例：
#   curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy.sh | \
#     sudo ALLOY_CLUSTER_SECRET=<cluster_secret> bash -s --
set -euo pipefail

REPO_RAW_BASE="${ALLOY_RAW_BASE:-https://raw.githubusercontent.com/36huo/Alloy/main}"
RELEASE_BASE="${ALLOY_RELEASE_BASE:-https://github.com/36huo/Alloy/releases/latest/download}"

CLUSTER_SECRET="${ALLOY_CLUSTER_SECRET:-}"
LISTEN="0.0.0.0:8848"
AGENT_URL=""
BASE_SCRIPT_URL=""
SKIP_BASE=0
FORCE=0

usage() {
  cat <<'USAGE'
Alloy node deploy (wait mode)

Options / environment:
  --cluster-secret SECRET   Cluster secret (or ALLOY_CLUSTER_SECRET), required
  --listen ADDR             Agent API listen address (default: 0.0.0.0:8848)
  --agent-url URL           Override alloy-agent download URL
  --base-script-url URL     Override ubuntu-install-base.sh URL
  --skip-base               Skip base stack install
  --force                   Rewrite /etc/alloy/agent.json even if it exists
  -h, --help                Show this help

Examples:
  ALLOY_CLUSTER_SECRET=xxxx sudo -E bash deploy.sh
  sudo bash deploy.sh --cluster-secret xxxx
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster-secret) CLUSTER_SECRET="${2:-}"; shift 2 ;;
    --listen) LISTEN="${2:-}"; shift 2 ;;
    --agent-url) AGENT_URL="${2:-}"; shift 2 ;;
    --base-script-url) BASE_SCRIPT_URL="${2:-}"; shift 2 ;;
    --skip-base) SKIP_BASE=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "please run as root (sudo)"
[[ -n "$CLUSTER_SECRET" ]] || die "cluster_secret required (--cluster-secret or ALLOY_CLUSTER_SECRET)"

export DEBIAN_FRONTEND=noninteractive
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  apt-get update
  apt-get install -y --no-install-recommends curl python3 ca-certificates
fi

if [[ "$SKIP_BASE" -eq 0 ]]; then
  if ! command -v xray >/dev/null 2>&1 || ! command -v shadow-tls >/dev/null 2>&1 || \
     ! command -v haproxy >/dev/null 2>&1 || [[ ! -f /etc/systemd/system/xray.service ]] || \
     [[ ! -f /etc/systemd/system/shadowtls.service ]]; then
    echo "[deploy] installing base stack (haproxy / xray / shadow-tls)..."
    if [[ -z "$BASE_SCRIPT_URL" ]]; then
      BASE_SCRIPT_URL="$RELEASE_BASE/ubuntu-install-base.sh"
    fi
    if ! curl -fsSL --retry 3 "$BASE_SCRIPT_URL" -o "$TMPDIR/ubuntu-install-base.sh" 2>/dev/null; then
      curl -fsSL --retry 3 "$REPO_RAW_BASE/deploy/ubuntu-install-base.sh" -o "$TMPDIR/ubuntu-install-base.sh"
    fi
    if ! bash "$TMPDIR/ubuntu-install-base.sh"; then
      die "base stack installation failed"
    fi
  else
    echo "[deploy] base stack already present, skipping"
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
install -d -m 0755 /etc/alloy /var/lib/alloy

if [[ -s /etc/alloy/agent.json && "$FORCE" -eq 0 ]]; then
  echo "[deploy] /etc/alloy/agent.json exists, keeping existing config (use --force to regenerate)"
else
  API_TOKEN="$(python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)"
  python3 - "/etc/alloy/agent.json" "$CLUSTER_SECRET" "$API_TOKEN" "$LISTEN" <<'PY'
import json, sys
cfg = {
    "cluster_secret": sys.argv[2],
    "api_token": sys.argv[3],
    "listen": sys.argv[4] or "0.0.0.0:8848",
    "state_dir": "/var/lib/alloy",
    "xray_api": "127.0.0.1:10085",
    "reconcile_interval": "5s",
    "stats_interval": "30s",
    "sync_interval": "10s",
    "manage_static": True,
    "xray_config_path": "/usr/local/etc/xray/config.json",
    "haproxy_config_path": "/etc/haproxy/haproxy.cfg",
    "shadowtls_args_path": "/etc/alloy/shadowtls.args",
    "xray_service": "xray",
    "haproxy_service": "haproxy",
    "shadowtls_service": "shadowtls",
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
echo
echo "[deploy] done. alloy-agent: $(systemctl is-active alloy-agent || true)"
echo "[deploy] waiting for Controller: add this VPS in the Controller panel"
echo "         (API URL defaults to http://<public-ip>:8848; copy the api_token printed above into the node form)."
echo "[deploy] watch logs: journalctl -u alloy-agent -f"
