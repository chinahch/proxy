#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo bash install.sh)"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq masscan python3 tmux >/dev/null

INSTALL_DIR="/opt/proxyip-scanner"
mkdir -p "${INSTALL_DIR}/results"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cp -f "${SCRIPT_DIR}/scan.py" "${INSTALL_DIR}/scan.py"
cp -f "${SCRIPT_DIR}/web.py" "${INSTALL_DIR}/web.py"
cp -f "${SCRIPT_DIR}/master.py" "${INSTALL_DIR}/master.py"
chmod +x "${INSTALL_DIR}/scan.py" "${INSTALL_DIR}/web.py" "${INSTALL_DIR}/master.py"
ln -sf "${INSTALL_DIR}/scan.py" /usr/local/bin/proxyip-scan

cp -f "${SCRIPT_DIR}/proxyip-web.service" /etc/systemd/system/proxyip-web.service
cp -f "${SCRIPT_DIR}/proxyip-master.service" /etc/systemd/system/proxyip-master.service
systemctl daemon-reload
systemctl enable --now proxyip-web.service
if [ "${1:-}" = "master" ]; then
  systemctl enable --now proxyip-master.service
fi

echo ""
echo "[✓] ProxyIP 全端口扫描器安装完成！"
echo "    - 命令行工具: proxyip-scan --help"
echo "    - 节点 Web 界面: http://<服务器IP>:8899"
if [ "${1:-}" = "master" ]; then
  echo "    - 集群主控面板: http://<服务器IP>:8900"
fi
echo "    - 服务状态:   systemctl status proxyip-web.service"
