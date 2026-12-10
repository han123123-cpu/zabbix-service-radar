#!/usr/bin/env bash
# Service Radar 客户机单文件只读采集安装脚本（离线可用 · 零改 Zabbix 配置 · 零重启任何服务）。
# 仅需上传本文件到目标 Linux 主机执行：
#   sudo bash install-linux.sh                 # 安装（默认每 15 分钟刷新只读缓存）
#   sudo bash install-linux.sh --interval=30   # 自定义刷新周期（分钟）
#   sudo bash install-linux.sh --uninstall     # 一键无痕卸载还原
#
# Zabbix 侧直接使用原生只读 key：vfs.file.contents[/var/lib/zabbix-port-info/ports.json]
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请用 root 运行：sudo bash $0" >&2
  exit 1
fi

INTERVAL_MIN=15
UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --interval=*) INTERVAL_MIN="${arg#*=}" ;;
    --uninstall)  UNINSTALL=1 ;;
    --help|-h)
      echo "用法: sudo bash $0 [--interval=15] [--uninstall]"
      exit 0
      ;;
    *)
      echo "未知参数: $arg（使用 --help 查看用法）" >&2
      exit 1
      ;;
  esac
done

LIB_DIR="/usr/local/lib/zabbix-port-info"
STATE_DIR="/var/lib/zabbix-port-info"
STATE_FILE="${STATE_DIR}/ports.json"

if [[ "$UNINSTALL" -eq 1 ]]; then
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl disable --now zabbix-port-info.timer 2>/dev/null || true
    rm -f /etc/systemd/system/zabbix-port-info.timer /etc/systemd/system/zabbix-port-info.service
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f /etc/cron.d/zabbix-port-info
  rm -rf "$LIB_DIR" "$STATE_DIR"
  echo "已无痕卸载 Service Radar 只读采集器（未改动 Zabbix 配置，未重启任何服务）。"
  exit 0
fi

if ! [[ "$INTERVAL_MIN" =~ ^[0-9]+$ ]] || [[ "$INTERVAL_MIN" -lt 1 ]]; then
  echo "无效的 --interval 参数（需正整数分钟）：$INTERVAL_MIN" >&2
  exit 1
fi

PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then
  echo "未找到 python3（需 Python 3.6+，仅使用标准库、无需联网）。" >&2
  exit 1
fi

install -d -m 0755 "$LIB_DIR" "$STATE_DIR"

# 释放内嵌的只读采集脚本（不依赖外部文件，单文件离线即可运行）
cat > "${LIB_DIR}/zabbix_port_info.py" <<'__SR_PORT_INFO_PY__'
#!/usr/bin/env python3
"""Zabbix Agent 只读端口采集器（Linux）。

读取 /proc/net/{tcp,tcp6,udp,udp6} 和 /proc/<pid>/fd，输出本机正在监听的
TCP/UDP 端口及对应进程、软件包、版本。不连接业务端口、不执行被监控进程、
不修改任何业务配置。

推荐由 root 定时器每分钟生成一次 JSON 缓存，Agent 只负责 cat 该文件：

    zabbix_port_info.py --write /var/lib/zabbix-port-info/ports.json

也可以直接运行查看结果：

    sudo python3 zabbix_port_info.py --pretty
"""
import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple
import zipfile

CN_TZ = timezone(timedelta(hours=8))
EPHEMERAL_PORT_START = 49152
PROC = Path("/proc")
DEFAULT_OUTPUT = Path("/var/lib/zabbix-port-info/ports.json")
MAX_PORTS = 256
PACKAGE_CACHE: Dict[str, Tuple[str, str, str]] = {}
BINARY_VER_CACHE: Dict[str, Tuple[str, str, str]] = {}

# 只读白名单可执行文件 -> (命令参数, 版本正则, 标准服务名)
_BINARY_VERSION_RULES: Dict[str, Tuple[List[str], str, str]] = {
    "nginx": (["-v"], r"(?:openresty|nginx)/(\d+(?:\.\d+)+)", "nginx"),
    "openresty": (["-v"], r"(?:openresty|nginx)/(\d+(?:\.\d+)+)", "OpenResty"),
    "httpd": (["-v"], r"Apache/(\d+(?:\.\d+)+)", "Apache httpd"),
    "apache2": (["-v"], r"Apache/(\d+(?:\.\d+)+)", "Apache httpd"),
    "mysqld": (["-V"], r"Ver\s+(\d+(?:\.\d+)+(?:-[^\s,]+)?)", "MySQL"),
    "mariadbd": (["-V"], r"Ver\s+(\d+(?:\.\d+)+(?:-[^\s,]+)?)", "MariaDB"),
    "postgres": (["--version"], r"(\d+(?:\.\d+)+)", "PostgreSQL"),
    "redis-server": (["-v"], r"v=(\d+(?:\.\d+)+)", "Redis"),
    "memcached": (["-h"], r"memcached\s+(\d+(?:\.\d+)+)", "Memcached"),
    "mongod": (["--version"], r"db version v(\d+(?:\.\d+)+)", "MongoDB"),
    "sshd": (["-V"], r"OpenSSH_(\d+(?:\.\d+)+p?\d*(?:\s+[^\s,]+)?)", "OpenSSH"),
    "haproxy": (["-v"], r"version\s+(\d+(?:\.\d+)+)", "HAProxy"),
    "caddy": (["version"], r"v(\d+(?:\.\d+)+)", "Caddy"),
    "prometheus": (["--version"], r"version\s+(\d+(?:\.\d+)+)", "Prometheus"),
    "grafana-server": (["-v"], r"Version\s+(\d+(?:\.\d+)+)", "Grafana"),
    "grafana": (["-v"], r"Version\s+(\d+(?:\.\d+)+)", "Grafana"),
    "zabbix_agentd": (["-V"], r"v(\d+(?:\.\d+)+)", "Zabbix Agent"),
    "zabbix_agent2": (["-V"], r"v(\d+(?:\.\d+)+)", "Zabbix Agent"),
    "zabbix_server": (["-V"], r"v(\d+(?:\.\d+)+)", "Zabbix Server"),
    "zabbix_proxy": (["-V"], r"v(\d+(?:\.\d+)+)", "Zabbix Server"),
    "vsftpd": (["-v"], r"version\s+(\d+(?:\.\d+)+)", "vsftpd"),
    "named": (["-v"], r"BIND\s+(\d+(?:\.\d+)+[^\s]*)", "BIND"),
    "chronyd": (["-v"], r"version\s+(\d+(?:\.\d+)+)", "chrony"),
    "ollama": (["-v"], r"(\d+(?:\.\d+)+)", "Ollama"),
}

_PROCESS_SERVICE_MAP: Dict[str, str] = {
    "sshd": "OpenSSH",
    "nginx": "nginx",
    "openresty": "OpenResty",
    "httpd": "Apache httpd",
    "apache2": "Apache httpd",
    "mysqld": "MySQL",
    "mariadbd": "MariaDB",
    "postgres": "PostgreSQL",
    "redis-server": "Redis",
    "memcached": "Memcached",
    "mongod": "MongoDB",
    "haproxy": "HAProxy",
    "caddy": "Caddy",
    "prometheus": "Prometheus",
    "grafana-server": "Grafana",
    "grafana": "Grafana",
    "zabbix_agentd": "Zabbix Agent",
    "zabbix_agent2": "Zabbix Agent",
    "zabbix_server": "Zabbix Server",
    "zabbix_proxy": "Zabbix Server",
    "vsftpd": "vsftpd",
    "named": "BIND",
    "chronyd": "chrony",
    "snmpd": "SNMP",
    "ollama": "Ollama",
    "beam.smp": "RabbitMQ",
}


def _proc_text(path: Path, limit: int = 4096) -> str:
    try:
        return path.read_text("utf-8", "replace")[:limit]
    except (OSError, UnicodeError):
        return ""


def _decode_addr(raw: str, family: int) -> str:
    try:
        if family == 4:
            return socket.inet_ntoa(struct.pack("<I", int(raw, 16)))
        chunks = [int(raw[i:i + 8], 16) for i in range(0, 32, 8)]
        return socket.inet_ntop(socket.AF_INET6, struct.pack("<4I", *chunks))
    except (ValueError, OSError):
        return ""


def _listening_rows() -> List[Dict[str, Any]]:
    """从 /proc/net 读取处于监听/绑定状态的 socket。"""
    rows: List[Dict[str, Any]] = []
    sources = (
        ("tcp", 4), ("tcp6", 6),
        ("udp", 4), ("udp6", 6),
    )
    for name, family in sources:
        text = _proc_text(PROC / "net" / name, limit=2_000_000)
        if not text:
            continue
        proto = "tcp" if name.startswith("tcp") else "udp"
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10:
                continue
            local, remote, state, inode = fields[1], fields[2], fields[3], fields[9]
            if not inode.isdigit() or inode == "0":
                continue
            if proto == "tcp" and state != "0A":
                continue
            if proto == "udp":
                # 只保留绑定的本地端口，排除已连接的外发 UDP 会话。
                try:
                    remote_port = int(remote.rsplit(":", 1)[1], 16)
                except (ValueError, IndexError):
                    continue
                if remote_port != 0:
                    continue
            try:
                addr_raw, port_raw = local.rsplit(":", 1)
                port = int(port_raw, 16)
            except (ValueError, IndexError):
                continue
            if not 1 <= port <= 65535:
                continue
            rows.append({
                "proto": proto,
                "port": port,
                "address": _decode_addr(addr_raw, family),
                "inode": inode,
            })
    return rows


def _inode_pids() -> Dict[str, List[int]]:
    """socket inode -> PID。root 运行时能覆盖所有进程。"""
    result: Dict[str, List[int]] = {}
    try:
        proc_dirs = [p for p in PROC.iterdir() if p.name.isdigit()]
    except OSError:
        return result
    for pid_dir in proc_dirs:
        try:
            pid = int(pid_dir.name)
        except ValueError:
            continue
        fd_dir = pid_dir / "fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(fd_dir / fd)
            except OSError:
                continue
            if not link.startswith("socket:["):
                continue
            inode = link[8:-1]
            result.setdefault(inode, []).append(pid)
    return result


def _cmdline(pid: int) -> str:
    raw = b""
    try:
        raw = (PROC / str(pid) / "cmdline").read_bytes()
    except OSError:
        return ""
    parts = [p.decode("utf-8", "replace") for p in raw.split(b"\0") if p]
    return " ".join(parts)[:300]


def _package_for(exe: str) -> Tuple[str, str, str]:
    """返回 (包名, 版本, 来源)。只读系统包数据库，不安装/不更新。"""
    if not exe or not os.path.isfile(exe):
        return "", "", ""
    cached = PACKAGE_CACHE.get(exe)
    if cached:
        return cached

    package = version = source = ""
    try:
        proc = subprocess.run(
            ["dpkg-query", "-S", exe],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=2,
        )
        for line in (proc.stdout or "").splitlines():
            head, sep, _ = line.partition(": ")
            if sep and head:
                package = head.split(",")[0].strip()
                break
        if package:
            proc = subprocess.run(
                ["dpkg-query", "-W", "-f=${Version}", package],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=2,
            )
            version = (proc.stdout or "").strip()
            source = "dpkg" if version else ""
    except (OSError, subprocess.SubprocessError):
        pass

    if not package:
        try:
            proc = subprocess.run(
                ["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", exe],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=2,
            )
            text = (proc.stdout or "").strip()
            if "\t" in text:
                package, version = text.split("\t", 1)
                source = "rpm"
        except (OSError, subprocess.SubprocessError):
            pass

    if version and ":" in version:
        head, tail = version.split(":", 1)
        if head.isdigit() and tail:
            version = tail
    PACKAGE_CACHE[exe] = (package, version, source)
    return PACKAGE_CACHE[exe]


def _container_of(pid: int) -> str:
    text = _proc_text(PROC / str(pid) / "cgroup", limit=8192)
    if not text:
        return ""
    patterns = (
        r"docker[-/]([0-9a-f]{12,64})",
        r"kubepods[^\n]*?pod([0-9a-f-]{12,64})",
        r"containerd[-/]([0-9a-f]{12,64})",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return match.group(1)[:64]
    return ""


def _tomcat_version_from_cmdline(cmdline: str) -> str:
    """不启动 JVM，直接只读检查 catalina.home 下的 catalina.jar 或 RELEASE-NOTES 提取 Tomcat 版本。"""
    m = re.search(r"-Dcatalina\.home=(\S+)", cmdline or "")
    if not m:
        return ""
    home = Path(m.group(1).strip("'\""))
    jar = home / "lib" / "catalina.jar"
    if jar.is_file():
        try:
            with zipfile.ZipFile(jar) as zf:
                data = zf.read("org/apache/catalina/util/ServerInfo.properties").decode("utf-8", "replace")
                vm = re.search(r"server\.number\s*=\s*(\d+(?:\.\d+)+)", data)
                if vm:
                    return vm.group(1)
        except Exception:
            pass
    rn = home / "RELEASE-NOTES"
    if rn.is_file():
        try:
            head = rn.read_text("utf-8", "replace")[:2048]
            vm = re.search(r"Apache Tomcat Version\s+(\d+(?:\.\d+)+)", head, re.I)
            if vm:
                return vm.group(1)
        except OSError:
            pass
    return ""


def _binary_version_for(exe: str, process: str, cmdline: str) -> Tuple[str, str, str]:
    """对源码编译 / 二进制解压部署的白名单服务端执行只读版本查询，返回 (标准服务名, 版本号, 来源)。"""
    proc_low = (process or "").lower()
    if proc_low == "java" and "catalina.home=" in (cmdline or ""):
        tv = _tomcat_version_from_cmdline(cmdline)
        return ("Apache Tomcat", tv, "tomcat-home" if tv else "")

    base = Path(exe).name.lower() if exe else proc_low
    # 去掉类似 mysqld (deleted) 后缀
    if exe.endswith(" (deleted)"):
        return ("", "", "")
    rule_key = base if base in _BINARY_VERSION_RULES else (proc_low if proc_low in _BINARY_VERSION_RULES else "")
    if not rule_key or not exe or not os.path.isfile(exe):
        return ("", "", "")

    cached = BINARY_VER_CACHE.get(exe)
    if cached is not None:
        return cached

    args, pattern, svc_name = _BINARY_VERSION_RULES[rule_key]
    ver = ""
    detected_svc = svc_name
    try:
        proc = subprocess.run(
            [exe] + args,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=2,
            stdin=subprocess.DEVNULL,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        low = out.lower()
        if rule_key == "mysqld" and "mariadb" in low:
            detected_svc = "MariaDB"
        elif rule_key == "nginx" and "openresty" in low:
            detected_svc = "OpenResty"
        m = re.search(pattern, out, re.I)
        if m:
            ver = m.group(1).strip()
    except (OSError, subprocess.SubprocessError):
        pass

    result = (detected_svc, ver, "binary" if ver else "")
    BINARY_VER_CACHE[exe] = result
    return result


def _collect_os_info() -> Dict[str, Any]:
    """只读采集宿主机内核与 /etc/os-release 发行版画像。"""
    u = os.uname()
    uname_str = "{} {} {} {} {}".format(u.sysname, u.nodename, u.release, u.version, u.machine)
    kv: Dict[str, str] = {}
    os_rel_path = Path("/etc/os-release")
    if os_rel_path.is_file():
        try:
            for line in os_rel_path.read_text("utf-8", "replace").splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, _, v = s.partition("=")
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                if k:
                    kv[k] = v
        except OSError:
            pass
    elif Path("/etc/redhat-release").is_file():
        try:
            rh = Path("/etc/redhat-release").read_text("utf-8", "replace").splitlines()[0].strip()
            if rh:
                kv["PRETTY_NAME"] = rh
                kv["NAME"] = rh
        except OSError:
            pass

    info: Dict[str, Any] = {
        "pretty_name": kv.get("PRETTY_NAME", ""),
        "name": kv.get("NAME", ""),
        "id": kv.get("ID", ""),
        "id_like": kv.get("ID_LIKE", ""),
        "version_id": kv.get("VERSION_ID", ""),
        "version": kv.get("VERSION", ""),
        "codename": kv.get("VERSION_CODENAME", "") or kv.get("UBUNTU_CODENAME", ""),
        "kernel_name": u.sysname,
        "kernel_release": u.release,
        "arch": u.machine,
        "uname": uname_str,
    }
    return {k: v for k, v in info.items() if v}


def _service_radar_version(pid: int, cmdline: str) -> str:
    """识别本机运行的 Service Radar 进程并只读读取其 VERSION 文件。"""
    if "backend.main:app" not in (cmdline or ""):
        return ""
    try:
        cwd = Path(os.readlink(PROC / str(pid) / "cwd"))
        vf = cwd / "VERSION"
        if vf.is_file():
            return vf.read_text("utf-8", "replace").strip()
    except OSError:
        pass
    return ""


def _pid_info(pid: int) -> Dict[str, Any]:
    process = _proc_text(PROC / str(pid) / "comm", limit=100).strip()
    try:
        exe = os.readlink(PROC / str(pid) / "exe")
    except OSError:
        exe = ""
    cmdline = _cmdline(pid)
    package, version, source = _package_for(exe)
    # Python/Java 之类解释器的“包版本”不是业务服务版本，宁可留空，
    # 交给白名单服务探测或扫描器的 HTTP/TLS/Banner 指纹补。
    if process in ("python", "python3", "uvicorn", "gunicorn", "hypercorn", "java") or package.startswith("python"):
        package, version, source = "", "", ""

    svc_name = _PROCESS_SERVICE_MAP.get((process or "").lower(), "")
    if not version:
        sr_ver = _service_radar_version(pid, cmdline)
        if sr_ver:
            svc_name = "Service Radar"
            version = sr_ver
            source = "app"
    if not version:
        b_svc, b_ver, b_src = _binary_version_for(exe, process, cmdline)
        if b_svc:
            svc_name = b_svc
        if b_ver:
            version = b_ver
            source = b_src

    if not svc_name:
        if "rabbitmq" in cmdline.lower():
            svc_name = "RabbitMQ"
        elif "elasticsearch" in cmdline.lower():
            svc_name = "Elasticsearch"
        else:
            svc_name = process or Path(exe).name

    return {
        "pid": pid,
        "process": process or Path(exe).name,
        "cmdline": cmdline,
        "service": svc_name,
        "package": package,
        "version": version,
        "version_source": source,
        "container": _container_of(pid),
    }


def _detail_score(detail: Dict[str, Any]) -> int:
    """多 PID 共享端口时，优先选真正的业务进程，而不是 socket 激活的 init。"""
    score = 0
    if detail.get("process") in ("systemd", "init"):
        score -= 100
    if detail.get("package", "").startswith("python"):
        score -= 20
    if detail.get("version"):
        score += 10
    if detail.get("package"):
        score += 5
    if detail.get("cmdline"):
        score += 1
    return score


def collect(verbose: bool = False) -> Dict[str, Any]:
    inode_pids = _inode_pids()
    grouped: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for row in _listening_rows():
        if row["port"] >= EPHEMERAL_PORT_START:
            continue
        key = (row["proto"], row["port"])
        info = grouped.get(key)
        if info is None:
            info = {
                "proto": row["proto"],
                "port": row["port"],
                "bind": row["address"],
                "pids": [],
            }
            grouped[key] = info
        elif info["bind"] in ("127.0.0.1", "::1") and row["address"] not in ("127.0.0.1", "::1"):
            info["bind"] = row["address"]
        for pid in inode_pids.get(row["inode"], []):
            if pid not in info["pids"]:
                info["pids"].append(pid)

    ports: List[Dict[str, Any]] = []
    for info in grouped.values():
        pids = sorted(info.get("pids") or [])
        details = [_pid_info(pid) for pid in pids[:8]]
        details.sort(key=_detail_score, reverse=True)
        primary = next((d for d in details if d.get("version") or d.get("package")), details[0]) if details else {}
        container = next((d.get("container") for d in details if d.get("container")), "")

        entry: Dict[str, Any] = {
            "proto": info["proto"],
            "port": info["port"],
            "bind": info["bind"],
            "service": primary.get("service") or primary.get("process") or "",
            "version": primary.get("version") or "",
            "process": primary.get("process") or "",
            "source": primary.get("version_source") or "",
        }
        if container:
            entry["container"] = container
        if verbose:
            entry["package"] = primary.get("package") or ""
            entry["pid"] = primary.get("pid")
            entry["pids"] = pids
            entry["cmdline"] = primary.get("cmdline") or ""
        ports.append(entry)

    ports.sort(key=lambda item: (item["proto"], item["port"]))
    truncated = len(ports) > MAX_PORTS
    ports = ports[:MAX_PORTS]
    payload: Dict[str, Any] = {
        "host": socket.gethostname(),
        "collected_at": datetime.now(CN_TZ).isoformat(timespec="seconds"),
        "os": _collect_os_info(),
        "ports": ports,
    }
    if truncated:
        payload["truncated"] = True
    return payload


def _format_clean_json(payload: Dict[str, Any]) -> str:
    """清爽排版：顶层与 os 缩进清晰，每个端口对象紧凑占 1 行，在 Zabbix 最新数据中像表格一样直观。"""
    lines = ["{"]
    lines.append('  "host": ' + json.dumps(payload["host"], ensure_ascii=False) + ",")
    lines.append('  "collected_at": ' + json.dumps(payload["collected_at"], ensure_ascii=False) + ",")
    os_obj = payload.get("os") or {}
    lines.append('  "os": {')
    os_items = list(os_obj.items())
    for idx, (k, v) in enumerate(os_items):
        comma = "," if idx < len(os_items) - 1 else ""
        lines.append("    " + json.dumps(k, ensure_ascii=False) + ": " + json.dumps(v, ensure_ascii=False) + comma)
    lines.append("  },")
    ports = payload.get("ports") or []
    if not ports:
        lines.append('  "ports": []' + ("," if payload.get("truncated") else ""))
    else:
        lines.append('  "ports": [')
        for idx, p in enumerate(ports):
            comma = "," if idx < len(ports) - 1 else ""
            lines.append("    " + json.dumps(p, ensure_ascii=False, separators=(", ", ": ")) + comma)
        lines.append("  ]" + ("," if payload.get("truncated") else ""))
    if payload.get("truncated"):
        lines.append('  "truncated": true')
    lines.append("}")
    return "\n".join(lines) + "\n"


def _write_atomic(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ports-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(_format_clean_json(payload))
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="只读采集 Linux 宿主机 OS、监听端口及进程/源码/包版本")
    parser.add_argument("--write", nargs="?", const=str(DEFAULT_OUTPUT), default="",
                        help="原子写入 JSON 文件；不传路径时写 /var/lib/zabbix-port-info/ports.json")
    parser.add_argument("--pretty", action="store_true", help="输出清晰格式化 JSON 到终端")
    parser.add_argument("--verbose", action="store_true", help="附加 pids、package 与 cmdline 调试字段")
    args = parser.parse_args()

    payload = collect(verbose=args.verbose)
    if args.write:
        _write_atomic(Path(args.write), payload)
    if args.pretty or not args.write:
        sys.stdout.write(_format_clean_json(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
__SR_PORT_INFO_PY__
chmod 0755 "${LIB_DIR}/zabbix_port_info.py"

# 定时任务：优先 systemd timer，无 systemd 老系统自动回退 /etc/cron.d/（不碰 Zabbix 配置也不重启服务）
SCHED_MODE=""
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  cat > /etc/systemd/system/zabbix-port-info.service <<EOF
[Unit]
Description=Collect read-only listening port & service version inventory for Zabbix Agent
After=local-fs.target

[Service]
Type=oneshot
User=root
Nice=10
IOSchedulingClass=idle
ExecStart=${PYTHON_BIN} ${LIB_DIR}/zabbix_port_info.py --write ${STATE_FILE}
TimeoutStartSec=30
PrivateTmp=true
ProtectHome=read-only
ProtectSystem=full
NoNewPrivileges=true
EOF

  cat > /etc/systemd/system/zabbix-port-info.timer <<EOF
[Unit]
Description=Refresh read-only port inventory every ${INTERVAL_MIN} minutes

[Timer]
OnBootSec=30s
OnUnitActiveSec=${INTERVAL_MIN}min
AccuracySec=15s
Unit=zabbix-port-info.service

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now zabbix-port-info.timer
  SCHED_MODE="systemd timer (每 ${INTERVAL_MIN} 分钟)"
else
  cat > /etc/cron.d/zabbix-port-info <<EOF
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
*/${INTERVAL_MIN} * * * * root ${PYTHON_BIN} ${LIB_DIR}/zabbix_port_info.py --write ${STATE_FILE} >/dev/null 2>&1
EOF
  chmod 0644 /etc/cron.d/zabbix-port-info
  SCHED_MODE="/etc/cron.d/zabbix-port-info (每 ${INTERVAL_MIN} 分钟)"
fi

# 立即生成首份只读缓存（0644 权限，Zabbix Agent 无需提权即可直接读取）
"$PYTHON_BIN" "${LIB_DIR}/zabbix_port_info.py" --write "$STATE_FILE"

echo
echo "安装完成（单文件离线安装 · 未修改 Zabbix 配置 · 未重启任何服务）："
echo "  采集器 : ${LIB_DIR}/zabbix_port_info.py"
echo "  缓存   : ${STATE_FILE}"
echo "  定时器 : ${SCHED_MODE}"
echo "  监控键 : vfs.file.contents[${STATE_FILE}]"
echo
if command -v zabbix_get >/dev/null 2>&1; then
  echo "本机 zabbix_get 自检预览："
  zabbix_get -s 127.0.0.1 -k "vfs.file.contents[${STATE_FILE}]" 2>/dev/null | head -c 400 || head -c 400 "$STATE_FILE" || true
  echo
else
  echo "首份缓存预览："
  head -c 400 "$STATE_FILE" || true
  echo
fi
