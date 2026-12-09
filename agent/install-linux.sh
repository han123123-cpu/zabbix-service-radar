#!/usr/bin/env bash
# 在 Linux 被监控主机上安装只读端口信息采集器。
# 用法：sudo bash install-linux.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请用 root 运行：sudo bash $0" >&2
  exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="/usr/local/lib/zabbix-port-info"
STATE_DIR="/var/lib/zabbix-port-info"
AGENT_INCLUDE="/etc/zabbix/zabbix_agentd.d"

install -d -m 0755 "$LIB_DIR" "$STATE_DIR" "$AGENT_INCLUDE"
install -m 0755 "$HERE/zabbix_port_info.py" "$LIB_DIR/zabbix_port_info.py"
install -m 0644 "$HERE/userparameter_port_info.conf" "$AGENT_INCLUDE/userparameter_port_info.conf"

cat > /etc/systemd/system/zabbix-port-info.service <<'EOF'
[Unit]
Description=Collect read-only listening port inventory for Zabbix Agent
After=local-fs.target

[Service]
Type=oneshot
User=root
Nice=10
IOSchedulingClass=idle
ExecStart=/usr/bin/python3 /usr/local/lib/zabbix-port-info/zabbix_port_info.py --write /var/lib/zabbix-port-info/ports.json
TimeoutStartSec=30
PrivateTmp=true
ProtectHome=read-only
ProtectSystem=full
NoNewPrivileges=true
EOF

cat > /etc/systemd/system/zabbix-port-info.timer <<'EOF'
[Unit]
Description=Refresh read-only port inventory every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s
Unit=zabbix-port-info.service

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now zabbix-port-info.timer
/usr/bin/python3 "$LIB_DIR/zabbix_port_info.py" --write "$STATE_DIR/ports.json"
systemctl restart zabbix-agent 2>/dev/null || systemctl restart zabbix-agentd 2>/dev/null || true

echo "已安装："
echo "  采集器  $LIB_DIR/zabbix_port_info.py"
echo "  缓存    $STATE_DIR/ports.json"
echo "  定时器  zabbix-port-info.timer (60s)"
echo "  Agent   $AGENT_INCLUDE/userparameter_port_info.conf"
echo
if command -v zabbix_get >/dev/null 2>&1; then
  zabbix_get -s 127.0.0.1 -k biz.ports.info 2>/dev/null | head -c 400 || true
  echo
else
  echo "未找到 zabbix_get，跳过本机自检。"
fi
