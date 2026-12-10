#!/usr/bin/env bash
# 构建真正免装 Python、可跨发行版离线运行的 Service Radar tar.gz 发布包
# 支持 linux-x86_64 与 linux-aarch64（ARM64 鲲鹏/飞腾/树莓派等），支持在 x86_64 上直接交叉打包 aarch64！
#
# 用法：
#   bash deploy/build_bundle.sh                       # 默认构建当前宿主机架构
#   bash deploy/build_bundle.sh --arch=x86_64         # 仅构建 linux-x86_64
#   bash deploy/build_bundle.sh --arch=aarch64        # 仅构建 linux-aarch64（亦支持 --arch=arm64）
#   bash deploy/build_bundle.sh --arch=app            # 仅构建 ~200KB 跨架构纯代码热更新补丁包
#   bash deploy/build_bundle.sh --arch=all            # 同时构建 x86_64 + aarch64 + app 补丁包
#   bash deploy/build_bundle.sh --version=1.1.0 --arch=all
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(tr -d '\r\n' < "${ROOT_DIR}/VERSION")"
TARGET_ARCH=""

for arg in "$@"; do
  case "${arg}" in
    --arch=*)    TARGET_ARCH="${arg#*=}" ;;
    --version=*) VERSION="${arg#*=}" ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      # 兼容旧位置参数：build_bundle.sh <version>
      if [[ "${arg}" != -* ]]; then
        VERSION="${arg}"
      else
        echo "未知参数: ${arg}（使用 --help 查看用法）" >&2
        exit 1
      fi
      ;;
  esac
done

HOST_ARCH="$(uname -m)"
normalize_arch() {
  case "$1" in
    x86_64|amd64)  echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    app|patch)     echo "app" ;;
    all)           echo "all" ;;
    *)
      echo "不支持的架构: $1（可选: x86_64 / aarch64 / arm64 / app / all）" >&2
      exit 1
      ;;
  esac
}

if [ -z "${TARGET_ARCH}" ]; then
  TARGET_ARCH="$(normalize_arch "${HOST_ARCH}")"
else
  TARGET_ARCH="$(normalize_arch "${TARGET_ARCH}")"
fi

# 固定经过验证的 python-build-standalone 发行版，保证构建可复现
PBS_TAG="${PBS_TAG:-20261201}"
PY_VER="${PY_VER:-3.12.16}"
PY_MINOR="${PY_VER%.*}"
PY_NODOT="${PY_MINOR//./}"

CACHE_DIR="${ROOT_DIR}/.cache/release"
DIST_DIR="${ROOT_DIR}/dist"
mkdir -p "${CACHE_DIR}" "${DIST_DIR}"

find_host_pip_python() {
  for cand in "${HOST_PYTHON:-}" /opt/zabbix-portal-venv/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
    if [ -n "${cand}" ] && [ -x "${cand}" ] && "${cand}" -m pip --version >/dev/null 2>&1; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

build_one() {
  local arch="$1"
  local pkg_name="service-radar-v${VERSION}-linux-${arch}"
  local pbs_file="cpython-${PY_VER}+${PBS_TAG}-${arch}-unknown-linux-gnu-install_only_stripped.tar.gz"
  local pbs_url="https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_TAG}/${pbs_file//+/%2B}"
  local pbs_local="${CACHE_DIR}/${pbs_file}"
  local build_root="/tmp/${pkg_name}-build-$$"
  local stage_dir="${build_root}/${pkg_name}"
  local out_tar="${DIST_DIR}/${pkg_name}.tar.gz"

  trap 'rm -rf "${build_root}"' RETURN
  mkdir -p "${stage_dir}"

  echo ""
  echo "============================================================"
  echo "  构建目标: ${pkg_name}（宿主机: ${HOST_ARCH}）"
  echo "============================================================"

  echo "==> [1/6] 准备可移植 Python 运行时 (${pbs_file})"
  if [ ! -s "${pbs_local}" ]; then
    echo "    下载: ${pbs_url}"
    curl -fL --retry 3 --connect-timeout 20 -o "${pbs_local}.part" "${pbs_url}"
    mv "${pbs_local}.part" "${pbs_local}"
  else
    echo "    复用本地缓存: ${pbs_local}"
  fi

  echo "==> [2/6] 解压独立运行时到暂存目录"
  mkdir -p "${stage_dir}/runtime"
  tar -xzf "${pbs_local}" -C "${stage_dir}/runtime" --strip-components=1
  local py="${stage_dir}/runtime/bin/python3"
  local site_packages="${stage_dir}/runtime/lib/python${PY_MINOR}/site-packages"
  mkdir -p "${site_packages}"

  if [ "${arch}" = "$(normalize_arch "${HOST_ARCH}")" ]; then
    "${py}" --version
    echo "==> [3/6] 在独立运行时中本机安装生产依赖（requirements.txt）"
    "${py}" -m pip install --no-cache-dir --disable-pip-version-check \
      --only-binary=:all: \
      -r "${ROOT_DIR}/requirements.txt"
    echo "==> [4/6] 精简运行时体积（移除 pip/测试/缓存文件）"
    "${py}" -m pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true
  else
    echo "    交叉构建模式（${HOST_ARCH} -> ${arch}）：使用 manylinux2014_${arch} 预编译轮子"
    local host_py
    if ! host_py="$(find_host_pip_python)"; then
      echo "错误：交叉构建需要宿主机具备带 pip 的 python3（可通过 HOST_PYTHON 指定）" >&2
      exit 1
    fi
    echo "==> [3/6] 交叉安装 ${arch} 生产依赖至 site-packages（requirements.txt）"
    "${host_py}" -m pip install --no-cache-dir --disable-pip-version-check \
      --only-binary=:all: \
      --platform "manylinux2014_${arch}" \
      --platform "manylinux_2_17_${arch}" \
      --platform "manylinux_2_28_${arch}" \
      --python-version "${PY_MINOR}" \
      --implementation cp \
      --abi "cp${PY_NODOT}" \
      --target "${site_packages}" \
      --upgrade \
      -r "${ROOT_DIR}/requirements.txt"
    echo "==> [4/6] 精简运行时体积（移除 pip/测试/缓存文件）"
    rm -rf "${site_packages}/pip" "${site_packages}/pip-"*.dist-info \
           "${site_packages}/setuptools" "${site_packages}/setuptools-"*.dist-info \
           "${site_packages}/wheel" "${site_packages}/wheel-"*.dist-info \
           "${site_packages}/_distutils_hack" "${site_packages}/pkg_resources" \
           "${stage_dir}/runtime/bin/pip"*
  fi

  find "${stage_dir}/runtime" -type d \( -name "__pycache__" -o -name "test" -o -name "tests" -o -name "idlelib" -o -name "tkinter" -o -name "ensurepip" -o -name "turtledemo" \) -prune -exec rm -rf {} +
  find "${stage_dir}/runtime" -type f \( -name "*.pyc" -o -name "*.pyo" -o -name "*.a" \) -delete
  rm -rf "${stage_dir}/runtime/include" "${stage_dir}/runtime/share/man"

  echo "==> [5/6] 组装一体化单目录发布包结构"
  mkdir -p "${stage_dir}/app" "${stage_dir}/bin" "${stage_dir}/conf" "${stage_dir}/data" "${stage_dir}/logs" "${stage_dir}/backups"
  cp -a "${ROOT_DIR}/backend" "${stage_dir}/app/backend"
  cp -a "${ROOT_DIR}/frontend" "${stage_dir}/app/frontend"
  mkdir -p "${stage_dir}/app/config" "${stage_dir}/app/agent"
  [ -d "${ROOT_DIR}/config/zabbix" ] && cp -a "${ROOT_DIR}/config/zabbix" "${stage_dir}/app/config/zabbix"
  [ -f "${ROOT_DIR}/agent/install-linux.sh" ] && cp -a "${ROOT_DIR}/agent/install-linux.sh" "${stage_dir}/app/agent/install-linux.sh"
  [ -f "${ROOT_DIR}/agent/zabbix_port_info.py" ] && cp -a "${ROOT_DIR}/agent/zabbix_port_info.py" "${stage_dir}/app/agent/zabbix_port_info.py"
  find "${stage_dir}/app" -type d -name "__pycache__" -prune -exec rm -rf {} +
  find "${stage_dir}/app" -type f -name "*.pyc" -delete

  cp -a "${ROOT_DIR}/deploy/service-radar" "${stage_dir}/bin/service-radar"
  cp -a "${ROOT_DIR}/deploy/install.sh" "${stage_dir}/install.sh"
  cp -a "${ROOT_DIR}/config/portal.env.example" "${stage_dir}/conf/portal.env.example"
  cp -a "${ROOT_DIR}/VERSION" "${stage_dir}/VERSION"
  cp -a "${ROOT_DIR}/README.md" "${stage_dir}/README.md"
  printf '%s\n' "${arch}" > "${stage_dir}/runtime/.arch"

  # 统一去掉可能的 CRLF 并设置正确执行权限
  sed -i 's/\r$//' "${stage_dir}/bin/service-radar" "${stage_dir}/install.sh" "${stage_dir}/conf/portal.env.example" "${stage_dir}/VERSION"
  chmod +x "${stage_dir}/bin/service-radar" "${stage_dir}/install.sh"

  # 核对二进制目标架构与最高 GLIBC 符号需求，确认跨发行版兼容性
  echo "==> 校验内置二进制架构与最高 GLIBC 符号版本:"
  if command -v readelf >/dev/null 2>&1; then
    local elf_machines
    elf_machines="$(find "${stage_dir}/runtime" -type f \( -name "*.so*" -o -path "*/bin/python3.${PY_MINOR#*.}" \) -print0 \
      | xargs -0 readelf -h 2>/dev/null \
      | awk -F: '/Machine:/{gsub(/^[ \t]+/, "", $2); print $2}' \
      | sort -u)"
    echo "    ELF Machine: ${elf_machines}"
    if [ "${arch}" = "aarch64" ] && ! echo "${elf_machines}" | grep -qi "AArch64"; then
      echo "错误：未检测到 AArch64 二进制，交叉打包异常！" >&2
      exit 1
    fi
    if [ "${arch}" = "aarch64" ] && echo "${elf_machines}" | grep -qi "X86-64"; then
      echo "错误：ARM64 包中混入了 x86_64 二进制，终止打包！" >&2
      exit 1
    fi
    if [ "${arch}" = "x86_64" ] && echo "${elf_machines}" | grep -qi "AArch64"; then
      echo "错误：x86_64 包中混入了 AArch64 二进制，终止打包！" >&2
      exit 1
    fi
  fi
  if command -v objdump >/dev/null 2>&1; then
    find "${stage_dir}/runtime" -type f \( -name "*.so*" -o -path "*/bin/python3*" \) -print0 \
      | xargs -0 objdump -T 2>/dev/null \
      | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' \
      | sort -uV | tail -n 5 || true
  fi

  echo "==> [6/6] 生成 tar.gz 产物与 SHA256 校验文件"
  tar -C "${build_root}" -czf "${out_tar}" "${pkg_name}"
  (cd "${DIST_DIR}" && sha256sum "$(basename "${out_tar}")" > "$(basename "${out_tar}").sha256")

  local size_mb
  size_mb="$(du -m "${out_tar}" | awk '{print $1}')"
  echo ""
  echo "打包完成 (${arch}):"
  echo "  产物路径 : ${out_tar} (${size_mb} MB)"
  echo "  SHA256   : $(cat "${out_tar}.sha256")"
}

build_app_patch() {
  local pkg_name="service-radar-app-v${VERSION}"
  local build_root="/tmp/${pkg_name}-build-$$"
  local stage_dir="${build_root}/${pkg_name}"
  local out_tar="${DIST_DIR}/${pkg_name}.tar.gz"

  trap 'rm -rf "${build_root}"' RETURN
  mkdir -p "${stage_dir}/deploy" "${stage_dir}/config"

  echo ""
  echo "============================================================"
  echo "  构建热更新纯代码补丁包: ${pkg_name}（x86_64 / ARM64 通用）"
  echo "============================================================"
  cp -a "${ROOT_DIR}/backend" "${stage_dir}/backend"
  cp -a "${ROOT_DIR}/frontend" "${stage_dir}/frontend"
  [ -d "${ROOT_DIR}/config/zabbix" ] && cp -a "${ROOT_DIR}/config/zabbix" "${stage_dir}/config/zabbix"
  mkdir -p "${stage_dir}/agent"
  [ -f "${ROOT_DIR}/agent/install-linux.sh" ] && cp -a "${ROOT_DIR}/agent/install-linux.sh" "${stage_dir}/agent/install-linux.sh"
  [ -f "${ROOT_DIR}/agent/zabbix_port_info.py" ] && cp -a "${ROOT_DIR}/agent/zabbix_port_info.py" "${stage_dir}/agent/zabbix_port_info.py"
  find "${stage_dir}" -type d -name "__pycache__" -prune -exec rm -rf {} +
  find "${stage_dir}" -type f -name "*.pyc" -delete

  cp -a "${ROOT_DIR}/deploy/service-radar" "${stage_dir}/deploy/service-radar"
  cp -a "${ROOT_DIR}/deploy/install.sh" "${stage_dir}/deploy/install.sh"
  cp -a "${ROOT_DIR}/config/portal.env.example" "${stage_dir}/config/portal.env.example"
  cp -a "${ROOT_DIR}/VERSION" "${stage_dir}/VERSION"
  cp -a "${ROOT_DIR}/README.md" "${stage_dir}/README.md"
  sed -i 's/\r$//' "${stage_dir}/deploy/service-radar" "${stage_dir}/deploy/install.sh" "${stage_dir}/config/portal.env.example" "${stage_dir}/VERSION"
  chmod +x "${stage_dir}/deploy/service-radar" "${stage_dir}/deploy/install.sh"

  tar -C "${build_root}" -czf "${out_tar}" "${pkg_name}"
  (cd "${DIST_DIR}" && sha256sum "$(basename "${out_tar}")" > "$(basename "${out_tar}").sha256")

  local size_kb
  size_kb="$(du -k "${out_tar}" | awk '{print $1}')"
  echo "打包完成 (app 通用热更新包):"
  echo "  产物路径 : ${out_tar} (${size_kb} KB)"
  echo "  SHA256   : $(cat "${out_tar}.sha256")"
}

if [ "${TARGET_ARCH}" = "all" ]; then
  build_one "x86_64"
  build_one "aarch64"
  build_app_patch
elif [ "${TARGET_ARCH}" = "app" ]; then
  build_app_patch
else
  build_one "${TARGET_ARCH}"
fi
