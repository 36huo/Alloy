#!/usr/bin/env bash
# Alloy Controller 一键安装脚本（Ubuntu / root）。
# 安装最新 alloy-controller，启动 systemd 服务，并在首次安装完成后输出：
#   - 管理员用户名 / 密码
#   - cluster_secret
#   - 面板访问地址
#   - 新节点的 deploy.sh 部署命令示例
#
# 示例：
#   curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy-controller.sh | sudo bash
#
# 可选参数：
#   --listen ADDR          监听地址（默认 :8081）
#   --admin-user USER      管理员用户名（默认 admin）
#   --admin-password PASS  指定初始管理员密码（默认随机生成）
#   --poll DURATION        节点轮询间隔（默认 10s）
#   --controller-url URL   覆盖 alloy-controller 下载地址
#   --help                 显示帮助
set -euo pipefail

RELEASE_BASE="${ALLOY_RELEASE_BASE:-https://github.com/36huo/Alloy/releases/latest/download}"

LISTEN=":8081"
ADMIN_USER="admin"
ADMIN_PASSWORD="${ALLOY_ADMIN_PASSWORD:-}"
POLL="10s"
CONTROLLER_URL=""
DATA_DIR="/var/lib/alloy"
DB_PATH="$DATA_DIR/controller.db"
ENV_FILE="/etc/alloy/controller.env"
CRED_FILE="/root/alloy-controller-credentials.txt"

usage() {
  cat <<'USAGE'
Alloy Controller one-click installer

Options / environment:
  --listen ADDR           Listen address (default: :8081)
  --admin-user USER       Initial admin username (default: admin)
  --admin-password PASS   Initial admin password (default: random)
  --poll DURATION         Node poll interval (default: 10s)
  --controller-url URL    Override alloy-controller binary URL
  -h, --help              Show this help

Environment:
  ALLOY_ADMIN_PASSWORD    Same as --admin-password
  ALLOY_RELEASE_BASE      Override release download base URL
  ALLOY_CREDENTIALS_FILE  Override credentials output file path
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --listen) LISTEN="${2:?missing value}"; shift 2 ;;
    --admin-user) ADMIN_USER="${2:?missing value}"; shift 2 ;;
    --admin-password) ADMIN_PASSWORD="${2:-}"; shift 2 ;;
    --poll) POLL="${2:?missing value}"; shift 2 ;;
    --controller-url) CONTROLLER_URL="${2:?missing value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ "$(id -u)" -eq 0 ]] || die "please run as root (sudo)"
[[ -n "$ADMIN_PASSWORD" ]] || true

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

if [[ -z "$CONTROLLER_URL" ]]; then
  CONTROLLER_URL="$RELEASE_BASE/alloy-controller-linux-$ARCH"
fi
echo "[controller] downloading alloy-controller from $CONTROLLER_URL ..."
curl -fsSL --retry 3 "$CONTROLLER_URL" -o "$TMPDIR/alloy-controller"
install -m 0755 "$TMPDIR/alloy-controller" /usr/local/bin/alloy-controller
install -d -m 0700 /etc/alloy
install -d -m 0755 "$DATA_DIR"

EXISTING=0
if [[ -s "$DB_PATH" ]]; then
  EXISTING=1
fi

if [[ "$EXISTING" -eq 0 ]]; then
  if [[ -z "$ADMIN_PASSWORD" ]]; then
    ADMIN_PASSWORD="$(python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(18))
PY
)"
  fi
  umask 077
  printf 'ALLOY_ADMIN_PASSWORD=%s\n' "$ADMIN_PASSWORD" > "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
  echo "[controller] fresh install: will create admin user '$ADMIN_USER'"
else
  echo "[controller] existing database found at $DB_PATH; keeping existing admin account"
fi

cat > /etc/systemd/system/alloy-controller.service <<UNIT
[Unit]
Description=Alloy Controller (panel + API)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-$ENV_FILE
ExecStart=/usr/local/bin/alloy-controller --listen $LISTEN --data $DB_PATH --admin-user $ADMIN_USER --poll $POLL
Restart=always
RestartSec=3
StateDirectory=alloy

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable alloy-controller >/dev/null
systemctl restart alloy-controller

PORT="${LISTEN##*:}"
if [[ "$LISTEN" =~ ^[^:]+:(.*)$ ]]; then
  HOSTPART="${LISTEN%:*}"
  if [[ -n "$HOSTPART" && "$HOSTPART" != "0.0.0.0" && "$HOSTPART" != "[::]" ]]; then
    CHECK_HOST="$HOSTPART"
  else
    CHECK_HOST="127.0.0.1"
  fi
else
  CHECK_HOST="127.0.0.1"
fi

CLUSTER_SECRET=""
READY=0
for _ in $(seq 1 30); do
  if ! systemctl is-active --quiet alloy-controller; then
    sleep 1
    continue
  fi
  CLUSTER_SECRET="$(python3 - "$DB_PATH" <<'PY' 2>/dev/null || true
import sqlite3, sys
try:
    con = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
    row = con.execute("select value from settings where key='cluster_secret'").fetchone()
    if row and row[0]:
        print(row[0])
except Exception:
    pass
PY
)"
  CODE="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "http://${CHECK_HOST}:${PORT}/api/me" 2>/dev/null || true)"
  if [[ -n "$CLUSTER_SECRET" && "$CODE" == "401" ]]; then
    READY=1
    break
  fi
  sleep 1
done

if [[ "$READY" -ne 1 ]]; then
  echo "---- journalctl -u alloy-controller (last 40 lines) ----" >&2
  journalctl -u alloy-controller --no-pager -n 40 -o cat >&2 || true
  die "controller did not become ready on port $PORT"
fi

if [[ "$EXISTING" -eq 0 ]]; then
  # Admin account has been created; remove the plaintext password env file.
  rm -f "$ENV_FILE"
fi

VPS_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
if [[ -z "$VPS_IP" ]]; then VPS_IP="<VPS-IP>"; fi
if [[ -n "${ALLOY_CREDENTIALS_FILE:-}" ]]; then
  CRED_FILE="$ALLOY_CREDENTIALS_FILE"
fi

echo
echo "=================================================="
echo " Alloy Controller installed"
echo "=================================================="
echo " Panel URL     : http://${VPS_IP}:${PORT}"
echo " Listen        : ${LISTEN}"
echo " Database      : ${DB_PATH}"
if [[ "$EXISTING" -eq 0 ]]; then
  echo " Admin user    : ${ADMIN_USER}"
  echo " Admin password: ${ADMIN_PASSWORD}"
else
  echo " Admin user    : ${ADMIN_USER} (existing password unchanged)"
fi
echo " Cluster secret: ${CLUSTER_SECRET}"
echo "=================================================="
echo
if [[ "$EXISTING" -eq 0 ]]; then
  umask 077
  cat > "$CRED_FILE" <<CREDS
Alloy Controller installed $(date -u +%Y-%m-%dT%H:%M:%SZ)
Panel URL: http://${VPS_IP}:${PORT}
Admin user: ${ADMIN_USER}
Admin password: ${ADMIN_PASSWORD}
Cluster secret: ${CLUSTER_SECRET}
CREDS
  chmod 0600 "$CRED_FILE"
  echo "Credentials saved to: $CRED_FILE (mode 0600)"
  echo
fi
echo "Deploy a new node with:"
echo "  curl -fsSL ${RELEASE_BASE}/deploy.sh | sudo ALLOY_CLUSTER_SECRET='${CLUSTER_SECRET}' bash -s --"
echo
echo "Relevant files:"
echo "  systemd unit : /etc/systemd/system/alloy-controller.service"
echo "  binary       : /usr/local/bin/alloy-controller"
echo "  controller   : systemctl status alloy-controller / journalctl -u alloy-controller -f"
