#!/usr/bin/env bash
# 本地/新环境启动入口：不依赖 systemd，也不写死 /opt 虚拟环境。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# 可选：项目内 config/portal.env（已在 .gitignore 中）
if [[ -f "$ROOT/config/portal.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  . "$ROOT/config/portal.env"
  set +a
fi

# 优先使用项目内 .venv，其次使用 PATH 里的 python3
if [[ -n "${PYTHON:-}" ]]; then
  :
elif [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON="$ROOT/.venv/bin/python"
else
  PYTHON="$(command -v python3 || true)"
fi

if [[ -z "${PYTHON:-}" || ! -x "$PYTHON" ]]; then
  echo "未找到 Python。请先安装 Python 3.10+，或设置 PYTHON=/path/to/python3" >&2
  exit 1
fi

if ! "$PYTHON" -c 'import fastapi, uvicorn' >/dev/null 2>&1; then
  echo "当前 Python 缺少运行依赖：$PYTHON" >&2
  echo "请先执行：$PYTHON -m pip install -r requirements.txt" >&2
  exit 1
fi

if [[ -z "${PORTAL_TOKEN:-}${PORTAL_TOKENS:-}" ]]; then
  cat >&2 <<'EOF'
未配置 PORTAL_TOKEN / PORTAL_TOKENS，拒绝启动。
请复制配置并填入令牌：
  cp config/portal.env.example config/portal.env
  # 编辑 config/portal.env
或者使用环境变量：
  PORTAL_TOKEN=replace-with-token ./scripts/run.sh
EOF
  exit 1
fi

export PORTAL_SCHEDULER="${PORTAL_SCHEDULER:-1}"
export PORTAL_HOST="${PORTAL_HOST:-127.0.0.1}"
export PORTAL_PORT="${PORTAL_PORT:-8080}"
export ZABBIX_URL="${ZABBIX_URL:-http://localhost/zabbix/api_jsonrpc.php}"

# 默认把 SQLite 放在项目 data/ 下；生产可用 PORTAL_DB 指到 /var/lib
if [[ -z "${PORTAL_DB:-}" ]]; then
  mkdir -p "$ROOT/data"
  export PORTAL_DB="$ROOT/data/portal.db"
else
  mkdir -p "$(dirname "$PORTAL_DB")"
fi

exec "$PYTHON" -m uvicorn backend.main:app --host "$PORTAL_HOST" --port "$PORTAL_PORT"
