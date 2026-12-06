#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo bash install.sh)"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl masscan python3 >/dev/null
apt-get install -y -qq libpcap0.8 >/dev/null 2>&1 || apt-get install -y -qq libpcap0.8t64 >/dev/null 2>&1 || apt-get install -y -qq libpcap-dev >/dev/null 2>&1 || true

INSTALL_DIR="/opt/proxyip-scanner"
mkdir -p "${INSTALL_DIR}/results"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cp -f "${SCRIPT_DIR}/scan.py" "${INSTALL_DIR}/scan.py"
cp -f "${SCRIPT_DIR}/agent.py" "${INSTALL_DIR}/agent.py"
cp -f "${SCRIPT_DIR}/master.py" "${INSTALL_DIR}/master.py"
chmod +x "${INSTALL_DIR}/scan.py" "${INSTALL_DIR}/agent.py" "${INSTALL_DIR}/master.py"
ln -sf "${INSTALL_DIR}/scan.py" /usr/local/bin/proxyip-scan

cp -f "${SCRIPT_DIR}/proxyip-master.service" /etc/systemd/system/proxyip-master.service
systemctl daemon-reload
systemctl enable --now proxyip-master.service
systemctl restart proxyip-master.service

# Wait for cluster.json to be created by master.py
for _ in $(seq 1 15); do
  if [ -f "${INSTALL_DIR}/cluster.json" ]; then
    break
  fi
  sleep 0.5
done

TOKEN="$(python3 -c "import json; print(json.load(open('${INSTALL_DIR}/cluster.json'))['token'])")"
NODE_NAME="主节点-$(curl -s4 --max-time 3 ifconfig.me || hostname)"

cat >/etc/systemd/system/proxyip-agent.service <<EOF
[Unit]
Description=ProxyIP Distributed Scanner Agent
After=network.target proxyip-master.service

[Service]
Type=simple
LimitNOFILE=65535
Environment="MASTER_URL=http://127.0.0.1:8900"
Environment="CLUSTER_TOKEN=${TOKEN}"
Environment="NODE_NAME=${NODE_NAME}"
ExecStart=/usr/bin/python3 -u ${INSTALL_DIR}/agent.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now proxyip-agent.service
systemctl restart proxyip-agent.service

echo ""
echo "[✓] ProxyIP Agent 集群调度面板安装完成！"
echo "    - 主控面板: http://<服务器IP>:8900"
echo "    - 集群 Token: ${TOKEN}"
echo "    - 服务状态: systemctl status proxyip-master.service proxyip-agent.service"
echo "    - 接入更多服务器: curl -sSL \"http://<主控IP>:8900/join.sh?token=${TOKEN}\" | bash"
