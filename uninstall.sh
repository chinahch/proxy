#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 root 权限运行 (sudo bash uninstall.sh)"
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now proxyip-agent.service 2>/dev/null || true
  systemctl disable --now proxyip-master.service 2>/dev/null || true
  systemctl disable --now proxyip-web.service 2>/dev/null || true
  rm -f /etc/systemd/system/proxyip-agent.service /etc/systemd/system/proxyip-master.service /etc/systemd/system/proxyip-web.service
  systemctl daemon-reload 2>/dev/null || true
fi

if command -v rc-service >/dev/null 2>&1; then
  rc-service proxyip-agent stop 2>/dev/null || true
  rc-update del proxyip-agent default 2>/dev/null || true
  rm -f /etc/init.d/proxyip-agent
fi

pkill -f "/opt/proxyip-scanner/agent.py" 2>/dev/null || true
pkill -f "/opt/proxyip-scanner/master.py" 2>/dev/null || true

rm -f /usr/local/bin/proxyip-scan /var/log/proxyip-agent.log /run/proxyip-agent.pid
rm -rf /opt/proxyip-scanner /opt/proxyip-scanner-src

echo "[✓] ProxyIP 扫描器（主控 / Agent 节点）已彻底卸载清理完成！"
