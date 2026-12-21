#!/usr/bin/env bash
# Alloy 新 VPS 一句话部署脚本（Ubuntu / root）。
# 会安装 haproxy、Xray、shadow-tls、alloy-agent，并通过 Controller 注册节点，
# 由 Controller 生成该 VPS 独立的 node_id 与 api_token。
#
# 示例：
#   curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy.sh | \
#     sudo ALLOY_CONTROLLER=http://controller:8081 ALLOY_CLUSTER_SECRET=xxxx bash -s -- \
#     --name node-tokyo-1 --reality-sni www.microsoft.com --shadowtls-sni www.cloudflare.com
#
# 也可以用参数传：
#   sudo bash deploy.sh --controller http://... --cluster-secret ... [--name ...]
set -euo pipefail

REPO_RAW_BASE="${ALLOY_RAW_BASE:-https://raw.githubusercontent.com/36huo/Alloy/main}"
RELEASE_BASE="${ALLOY_RELEASE_BASE:-https://github.com/36huo/Alloy/releases/latest/download}"

CONTROLLER="${ALLOY_CONTROLLER:-}"
CLUSTER_SECRET="${ALLOY_CLUSTER_SECRET:-}"
NODE_NAME=""
HOSTNAME_VAL=""
PUBLIC_HOST=""
PUBLIC_PORT="443"
REALITY_SNI="www.microsoft.com"
SHADOWTLS_SNI="www.cloudflare.com"
API_URL=""
LISTEN="0.0.0.0:8848"
AGENT_URL=""
SKIP_BASE=0
FORCE=0

usage() {
  cat <<'USAGE'
Alloy node deploy

Options / environment:
  --controller URL          Controller URL (or ALLOY_CONTROLLER), required
  --cluster-secret SECRET   Cluster secret (or ALLOY_CLUSTER_SECRET), required
  --name NAME               Node display name (default: hostname)
  --hostname NAME           Hostname sent to Controller
  --public-host HOST        Public IP/domain (default: source IP seen by Controller)
  --public-port PORT        Public proxy port (default: 443)
  --reality-sni DOMAIN      Reality SNI (default: www.microsoft.com)
  --shadowtls-sni DOMAIN    ShadowTLS SNI (default: www.cloudflare.com)
  --api-url URL             Agent API URL stored in Controller
  --listen ADDR             Agent API listen address (default: 0.0.0.0:8848)
  --agent-url URL           Override alloy-agent download URL
  --skip-base               Skip base stack install
  --force                   Re-enroll even if /etc/alloy/agent.json exists
  -h, --help                Show this help
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --controller) CONTROLLER="${2:-}"; shift 2 ;;
    --cluster-secret) CLUSTER_SECRET="${2:-}"; shift 2 ;;
    --name) NODE_NAME="${2:-}"; shift 2 ;;
    --hostname) HOSTNAME_VAL="${2:-}"; shift 2 ;;
    --public-host) PUBLIC_HOST="${2:-}"; shift 2 ;;
    --public-port) PUBLIC_PORT="${2:-443}"; shift 2 ;;
    --reality-sni) REALITY_SNI="${2:-}"; shift 2 ;;
    --shadowtls-sni) SHADOWTLS_SNI="${2:-}"; shift 2 ;;
    --api-url) API_URL="${2:-}"; shift 2 ;;
    --listen) LISTEN="${2:-}"; shift 2 ;;
    --agent-url) AGENT_URL="${2:-}"; shift 2 ;;
    --skip-base) SKIP_BASE=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "please run as root (sudo)"
[[ -n "$CONTROLLER" ]] || die "controller URL required (--controller or ALLOY_CONTROLLER)"
[[ -n "$CLUSTER_SECRET" ]] || die "cluster secret required (--cluster-secret or ALLOY_CLUSTER_SECRET)"
CONTROLLER="${CONTROLLER%/}"
[[ "$CONTROLLER" =~ ^https?:// ]] || die "controller must start with http:// or https://"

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
    if ! curl -fsSL --retry 3 "$BASE_SCRIPT_URL" -o "$TMPDIR/ubuntu-install-base.sh" 2>/dev/null; then
      curl -fsSL --retry 3 "$REPO_RAW_BASE/deploy/ubuntu-install-base.sh" -o "$TMPDIR/ubuntu-install-base.sh"
    fi
    bash "$TMPDIR/ubuntu-install-base.sh"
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
  echo "[deploy] /etc/alloy/agent.json exists, skipping enrollment (use --force to re-enroll)"
else
  ENROLL_PAYLOAD="$(NODE_NAME="$NODE_NAME" HOSTNAME_VAL="${HOSTNAME_VAL:-$(hostname)}" \
    PUBLIC_HOST="$PUBLIC_HOST" PUBLIC_PORT="$PUBLIC_PORT" REALITY_SNI="$REALITY_SNI" \
    SHADOWTLS_SNI="$SHADOWTLS_SNI" API_URL="$API_URL" python3 - <<'PY'
import json, os
print(json.dumps({
    "name": os.environ.get("NODE_NAME", ""),
    "hostname": os.environ.get("HOSTNAME_VAL", ""),
    "public_host": os.environ.get("PUBLIC_HOST", ""),
    "public_port": int(os.environ.get("PUBLIC_PORT", "443") or "443"),
    "reality_sni": os.environ.get("REALITY_SNI", ""),
    "shadowtls_sni": os.environ.get("SHADOWTLS_SNI", ""),
    "api_url": os.environ.get("API_URL", ""),
}))
PY
)"
  echo "[deploy] enrolling node with controller..."
  CODE="$(curl -sS -o "$TMPDIR/enroll.json" -w '%{http_code}' -X POST "$CONTROLLER/api/node/enroll" \
    -H 'Content-Type: application/json' \
    -H "X-Alloy-Cluster-Secret: $CLUSTER_SECRET" \
    --data-binary "$ENROLL_PAYLOAD")"
  if [[ "$CODE" != "200" ]]; then
    cat "$TMPDIR/enroll.json" >&2 2>/dev/null || true
    die "enrollment failed (HTTP $CODE)"
  fi
  python3 - "$TMPDIR/enroll.json" /etc/alloy/agent.json "$LISTEN" <<'PY'
import json, sys
resp = json.load(open(sys.argv[1]))
cfg = resp["agent_config"]
if sys.argv[3]:
    cfg["listen"] = sys.argv[3]
with open(sys.argv[2], "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
node = resp.get("node", {})
print(f"[deploy] enrolled node id={node.get('id')} name={node.get('name')} api_token={resp.get('token','')}")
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
echo "[deploy] Controller will push Xray/HAProxy/shadow-tls configs automatically. Watch: journalctl -u alloy-agent -f"
