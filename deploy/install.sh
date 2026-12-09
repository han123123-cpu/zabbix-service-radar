#!/usr/bin/env bash
# Service Radar 单目录一体化安装 / 升级脚本（类似 Nginx --prefix 体验）
# 示例：
#   ./install.sh --prefix=/usr/local/service-radar
#   sudo ./install.sh --prefix=/usr/local/service-radar --systemd --port=8080
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="/usr/local/service-radar"
INSTALL_SYSTEMD=0
LISTEN_HOST="127.0.0.1"
LISTEN_PORT="8080"
SERVICE_NAME="service-radar"

for arg in "$@"; do
  case "${arg}" in
    --prefix=*)   PREFIX="${arg#*=}" ;;
    --host=*)     LISTEN_HOST="${arg#*=}" ;;
    --port=*)     LISTEN_PORT="${arg#*=}" ;;
    --systemd)    INSTALL_SYSTEMD=1 ;;
    -h|--help)
      cat <<EOF
Service Radar 一体化离线安装脚本

用法:
  ./install.sh [选项]

选项:
  --prefix=DIR    安装根目录（默认 /usr/local/service-radar）
  --host=ADDR     监听地址（默认 127.0.0.1，推荐前置 Nginx 反向代理）
  --port=PORT     监听端口（默认 8080）
  --systemd       自动注册并启用 systemd 服务（需要 root 权限）
  -h, --help      显示帮助

说明:
  - 所有程序、内置 Python 运行时、命令、配置、数据与日志均集中安装在 --prefix 目录内。
  - 重复对已有目录执行安装时，只更新程序与运行时，绝不覆盖现有的 conf/portal.env 与 data/portal.db。
EOF
      exit 0
      ;;
    *)
      echo "未知参数: ${arg}（使用 --help 查看用法）" >&2
      exit 1
      ;;
  esac
done

# 确认从解压后的发布包目录运行
if [ ! -d "${SCRIPT_DIR}/app/backend" ] || [ ! -d "${SCRIPT_DIR}/runtime" ]; then
  echo "错误：请在解压后的发布包根目录运行 ./install.sh（缺少 app/ 或 runtime/）" >&2
  exit 1
fi

# 校验发布包架构与当前主机 CPU 架构一致，避免误装跨架构包
if [ -f "${SCRIPT_DIR}/runtime/.arch" ]; then
  PKG_ARCH="$(tr -d '\r\n ' < "${SCRIPT_DIR}/runtime/.arch")"
  HOST_ARCH="$(uname -m)"
  if [ "${PKG_ARCH}" != "${HOST_ARCH}" ]; then
    echo "错误：安装包架构（${PKG_ARCH}）与当前服务器架构（${HOST_ARCH}）不匹配，请下载对应的 linux-${HOST_ARCH} 离线包。" >&2
    exit 1
  fi
fi

SRC_REAL="$(cd "${SCRIPT_DIR}" && pwd)"
mkdir -p "${PREFIX}"
DST_REAL="$(cd "${PREFIX}" && pwd)"

echo "==> 安装目标目录: ${DST_REAL}"
mkdir -p "${DST_REAL}/bin" "${DST_REAL}/conf" "${DST_REAL}/data" "${DST_REAL}/logs" "${DST_REAL}/backups"

if [ "${SRC_REAL}" != "${DST_REAL}" ]; then
  echo "==> 复制程序与内置 Python 运行时..."
  rm -rf "${DST_REAL}/app" "${DST_REAL}/runtime"
  cp -a "${SRC_REAL}/app" "${DST_REAL}/app"
  cp -a "${SRC_REAL}/runtime" "${DST_REAL}/runtime"
  cp -a "${SRC_REAL}/bin/service-radar" "${DST_REAL}/bin/service-radar"
  [ -f "${SRC_REAL}/VERSION" ] && cp -a "${SRC_REAL}/VERSION" "${DST_REAL}/VERSION"
  [ -f "${SRC_REAL}/README.md" ] && cp -a "${SRC_REAL}/README.md" "${DST_REAL}/README.md"
  cp -a "${SRC_REAL}/conf/portal.env.example" "${DST_REAL}/conf/portal.env.example"
fi

chmod +x "${DST_REAL}/bin/service-radar"

CONF_FILE="${DST_REAL}/conf/portal.env"
GENERATED_TOKEN=""
if [ ! -f "${CONF_FILE}" ]; then
  GENERATED_TOKEN="$("${DST_REAL}/runtime/bin/python3" -c 'import secrets; print("sr_" + secrets.token_urlsafe(24))')"
  cat > "${CONF_FILE}" <<EOF
# Service Radar 生产配置文件（由 install.sh 自动生成，权限 600）
# 修改后执行 ${DST_REAL}/bin/service-radar restart 生效

# 看板写接口访问令牌（多人运维可改为 PORTAL_TOKENS="token1:张三,token2:李四"）
PORTAL_TOKEN=${GENERATED_TOKEN}

# 监听地址与端口（生产建议保持 127.0.0.1 并前置 Nginx 提供 HTTPS）
PORTAL_HOST=${LISTEN_HOST}
PORTAL_PORT=${LISTEN_PORT}
PORTAL_CORS=http://localhost:${LISTEN_PORT},http://127.0.0.1:${LISTEN_PORT}

# 后台定时扫描开关（1=开启 0=仅手动扫描）
PORTAL_SCHEDULER=1

# 数据目录与 SQLite 文件（默认随安装根目录存放）
PORTAL_DATA_DIR=${DST_REAL}/data
PORTAL_DB=${DST_REAL}/data/portal.db

# Zabbix API 配置（请修改为生产 Zabbix 地址，强烈建议使用只读 API 账号）
ZABBIX_URL=http://127.0.0.1/zabbix/api_jsonrpc.php
ZABBIX_USER=Admin
ZABBIX_PASSWORD=zabbix
ZABBIX_FRONTEND=http://127.0.0.1/zabbix
EOF
  chmod 600 "${CONF_FILE}"
  echo "==> 已生成初始配置: ${CONF_FILE}（权限 600）"
else
  echo "==> 保留现有配置文件（未覆盖）: ${CONF_FILE}"
fi

echo "==> 校验内置运行时..."
"${DST_REAL}/bin/service-radar" check

if [ "${INSTALL_SYSTEMD}" = "1" ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "错误：--systemd 需要 root 权限，请使用 sudo 执行" >&2
    exit 1
  fi
  UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
  cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=Service Radar - Zabbix 业务服务可视化运维看板
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${DST_REAL}/app
ExecStart=${DST_REAL}/bin/service-radar foreground
Restart=always
RestartSec=3
KillSignal=SIGINT
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}.service"
  echo "==> 已注册 systemd 服务: ${UNIT_FILE}"
  echo "    启动命令: systemctl start ${SERVICE_NAME}"
fi

# 注册全局变量 SERVICE_RADAR_HOME、写入全局 PATH 并创建 /usr/local/bin 软链接（当前终端立即可用）
GLOBAL_CMD_READY=0
if [ "$(id -u)" -eq 0 ]; then
  if [ -d "/etc/profile.d" ]; then
    PROFILE_FILE="/etc/profile.d/${SERVICE_NAME}.sh"
    cat > "${PROFILE_FILE}" <<EOF
# Service Radar 全局环境变量与 PATH（由 install.sh 自动生成）
export SERVICE_RADAR_HOME="${DST_REAL}"
case ":\${PATH}:" in
  *":\${SERVICE_RADAR_HOME}/bin:"*) ;;
  *) export PATH="\${SERVICE_RADAR_HOME}/bin:\${PATH}" ;;
esac
EOF
    chmod 644 "${PROFILE_FILE}"
    echo "==> 已写入全局环境变量: ${PROFILE_FILE}（SERVICE_RADAR_HOME + PATH）"
  fi
  if [ -d "/usr/local/bin" ] || mkdir -p "/usr/local/bin" 2>/dev/null; then
    ln -sfn "${DST_REAL}/bin/service-radar" "/usr/local/bin/service-radar"
    echo "==> 已创建全局命令链接: /usr/local/bin/service-radar -> ${DST_REAL}/bin/service-radar"
    GLOBAL_CMD_READY=1
  fi
fi

echo ""
echo "============================================================"
echo "Service Radar 安装完成！"
echo "  安装目录 : ${DST_REAL}"
echo "  配置文件 : ${CONF_FILE}"
if [ -n "${GENERATED_TOKEN}" ]; then
  echo "  初始令牌 : ${GENERATED_TOKEN}"
fi
if [ "${GLOBAL_CMD_READY}" = "1" ]; then
  echo "  全局命令 : service-radar status | start | stop | restart | logs | backup"
  echo "  环境变量 : source /etc/profile.d/${SERVICE_NAME}.sh（当前终端已可直接执行 service-radar）"
else
  echo "  手动加入 PATH : export SERVICE_RADAR_HOME=\"${DST_REAL}\" && export PATH=\"\${SERVICE_RADAR_HOME}/bin:\${PATH}\""
fi
echo ""
echo "下一步："
echo "  1) 编辑 ${CONF_FILE}，填入生产 Zabbix 地址与账号"
if [ "${INSTALL_SYSTEMD}" = "1" ]; then
  echo "  2) 启动服务: sudo systemctl start ${SERVICE_NAME}"
else
  echo "  2) 启动服务: ${DST_REAL}/bin/service-radar start"
fi
echo "  3) 查看状态: ${DST_REAL}/bin/service-radar status"
echo "============================================================"
