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
from __future__ import annotations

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
from pathlib import Path
from typing import Any

PROC = Path("/proc")
DEFAULT_OUTPUT = Path("/var/lib/zabbix-port-info/ports.json")
MAX_PORTS = 256
PACKAGE_CACHE: dict[str, tuple[str, str, str]] = {}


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


def _listening_rows() -> list[dict[str, Any]]:
    """从 /proc/net 读取处于监听/绑定状态的 socket。"""
    rows: list[dict[str, Any]] = []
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


def _inode_pids() -> dict[str, list[int]]:
    """socket inode -> PID。root 运行时能覆盖所有进程。"""
    result: dict[str, list[int]] = {}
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


def _package_for(exe: str) -> tuple[str, str, str]:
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
            capture_output=True, text=True, timeout=2,
        )
        for line in (proc.stdout or "").splitlines():
            head, sep, _ = line.partition(": ")
            if sep and head:
                package = head.split(",")[0].strip()
                break
        if package:
            proc = subprocess.run(
                ["dpkg-query", "-W", "-f=${Version}", package],
                capture_output=True, text=True, timeout=2,
            )
            version = (proc.stdout or "").strip()
            source = "dpkg" if version else ""
    except (OSError, subprocess.SubprocessError):
        pass

    if not package:
        try:
            proc = subprocess.run(
                ["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", exe],
                capture_output=True, text=True, timeout=2,
            )
            text = (proc.stdout or "").strip()
            if "\t" in text:
                package, version = text.split("\t", 1)
                source = "rpm"
        except (OSError, subprocess.SubprocessError):
            pass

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


def _pid_info(pid: int) -> dict[str, Any]:
    process = _proc_text(PROC / str(pid) / "comm", limit=100).strip()
    try:
        exe = os.readlink(PROC / str(pid) / "exe")
    except OSError:
        exe = ""
    package, version, source = _package_for(exe)
    # Python/Java 之类解释器的“包版本”不是业务服务版本，宁可留空，
    # 交给扫描器的 HTTP/TLS/Banner 指纹补，避免把 Python 版本误报成服务版本。
    if process in ("python", "python3", "uvicorn", "gunicorn", "hypercorn") or package.startswith("python"):
        package, version, source = "", "", ""
    return {
        "pid": pid,
        "process": process or Path(exe).name,
        "cmdline": _cmdline(pid),
        "service": process or Path(exe).name,
        "package": package,
        "version": version,
        "version_source": source,
        "container": _container_of(pid),
    }


def _detail_score(detail: dict[str, Any]) -> int:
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


def collect() -> dict[str, Any]:
    inode_pids = _inode_pids()
    grouped: dict[tuple[str, int], dict[str, Any]] = {}
    for row in _listening_rows():
        key = (row["proto"], row["port"])
        info = grouped.get(key)
        if info is None:
            info = {
                "proto": row["proto"],
                "port": row["port"],
                "address": row["address"],
                "pids": [],
            }
            grouped[key] = info
        if row["address"] and not info.get("address"):
            info["address"] = row["address"]
        for pid in inode_pids.get(row["inode"], []):
            if pid not in info["pids"]:
                info["pids"].append(pid)

    ports: list[dict[str, Any]] = []
    for info in grouped.values():
        pids = sorted(info.get("pids") or [])
        details = [_pid_info(pid) for pid in pids[:8]]
        details.sort(key=_detail_score, reverse=True)
        if details:
            primary = next((d for d in details if d.get("version") or d.get("package")), details[0])
            info.update({
                "pid": primary.get("pid"),
                "process": primary.get("process") or "",
                "cmdline": primary.get("cmdline") or "",
                "service": primary.get("service") or "",
                "package": primary.get("package") or "",
                "version": primary.get("version") or "",
                "version_source": primary.get("version_source") or "",
                "container": next((d.get("container") for d in details if d.get("container")), ""),
            })
        info["pids"] = pids
        if not info.get("service"):
            info["service"] = info.get("process") or ""
        ports.append(info)

    ports.sort(key=lambda item: (item["proto"], item["port"]))
    truncated = len(ports) > MAX_PORTS
    ports = ports[:MAX_PORTS]
    return {
        "generated_at": int(time.time()),
        "host": socket.gethostname(),
        "source": "zabbix-port-info/1",
        "truncated": truncated,
        "ports": ports,
    }


def _write_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ports-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
            handle.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="只读采集 Linux 监听端口及进程/包版本")
    parser.add_argument("--write", nargs="?", const=str(DEFAULT_OUTPUT), default="",
                        help="原子写入 JSON 文件；不传路径时写 /var/lib/zabbix-port-info/ports.json")
    parser.add_argument("--pretty", action="store_true", help="缩进输出，便于人工查看")
    args = parser.parse_args()

    payload = collect()
    if args.write:
        _write_atomic(Path(args.write), payload)
    if args.pretty:
        json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    elif not args.write:
        json.dump(payload, sys.stdout, ensure_ascii=False, separators=(",", ":"))
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
