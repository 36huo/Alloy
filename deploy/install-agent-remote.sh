#!/usr/bin/env bash
# Run on a node as root after uploading alloy-agent and agent.json to /tmp.
# Usage: sudo bash /tmp/install-agent-remote.sh /tmp/alloy-agent /tmp/agent.json
set -euo pipefail
BIN="${1:-/tmp/alloy-agent}"
CFG="${2:-/tmp/agent.json}"
if [[ "$(id -u)" -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi
install -m 0755 "$BIN" /usr/local/bin/alloy-agent
install -d -m 0755 /etc/alloy /var/lib/alloy
install -m 0600 "$CFG" /etc/alloy/agent.json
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
systemctl enable alloy-agent
systemctl restart alloy-agent
sleep 1
systemctl --no-pager --lines=15 status alloy-agent || true
