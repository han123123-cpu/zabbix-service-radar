"""服务端探测器：TCP 连接扫描 + UDP 主动探针 + 服务指纹识别。

扫描入口仍由看板发起；被监控主机上的 Zabbix Agent 只读提供
``biz.ports.info`` 中的进程 / 软件包 / 版本信息，用于补全扫描结果。
Agent 不决定扫描范围，也不向业务端口发包。
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import random
import re
import socket
import ssl
import struct
from typing import Any

from .config import PORT as PORTAL_PORT, PORT_SERVICE_HINTS

HTTP_PORTS = {80, 81, 88, 443, 3000, 5000, 6443, 7001, 8000, 8008, 8080, 8081, 8086, 8088, 8443, 8888, 9000, 9090, 9200, 15672}
TLS_PORTS = {443, 465, 636, 993, 995, 6443, 8443}
SSH_PORTS = {22}
ZABBIX_AGENT_PORT = 10050
# 整机 UDP 探测只发给具备明确应用层探针的端口，避免对上千个未监听 UDP 端口盲发 \r\n 干等超时
UDP_PROBED_PORTS = {53, 123, 161, 1900, 5353}
CANARY_PORT_RANGE = (54000, 64999)
CANARY_PROBE_COUNT = 3
FAKE_OPEN_THRESHOLD = 80
FAKE_OPEN_NO_FP_RATIO = 0.80


def _is_loopback(host: str) -> bool:
    text = (host or "").strip().lower()
    if text in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def parse_ports(spec: str) -> list[int]:
    """解析 "1-1024,3306,8080-8090" 形式的端口范围。"""
    ports: set[int] = set()
    text = (spec or "").replace("，", ",").replace("；", ";").replace("、", ",")
    for token in re.split(r"[,;\s]+", text):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            try:
                start, end = token.split("-", 1)
                start_i, end_i = int(start), int(end)
            except ValueError:
                continue
            if start_i > end_i:
                start_i, end_i = end_i, start_i
            for port in range(max(1, start_i), min(65535, end_i) + 1):
                ports.add(port)
        else:
            try:
                port = int(token)
            except ValueError:
                continue
            if 1 <= port <= 65535:
                ports.add(port)
    return sorted(ports)


def _printable(data: bytes, limit: int = 120) -> str:
    text = data[:limit].decode("utf-8", "ignore")
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return re.sub(r"\s+", " ", text).strip()


def _hint_service(port: int, proto: str) -> str:
    name, kinds = PORT_SERVICE_HINTS.get(port, ("未知服务", "both"))
    if kinds not in ("both", proto):
        return "未知服务"
    return name


async def _read_banner(reader: asyncio.StreamReader, timeout: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(512), timeout=timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return b""


HTTP_PRODUCTS = {
    "apache": "Apache httpd",
    "nginx": "nginx",
    "openresty": "OpenResty",
    "microsoft-iis": "IIS",
    "uvicorn": "uvicorn",
    "simplehttp": "Python SimpleHTTP",
    "werkzeug": "Werkzeug",
    "gunicorn": "gunicorn",
    "waitress": "Waitress",
    "caddy": "Caddy",
}

PROTOCOL_HINTS = {
    22: "SSH", 25: "SMTP", 21: "FTP", 110: "POP3", 143: "IMAP", 445: "SMB",
    465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S",
    1433: "TDS", 1521: "TNS", 2181: "ZooKeeper", 3306: "MySQL", 33060: "MySQL-X",
    5432: "PostgreSQL", 5672: "AMQP", 6379: "RESP", 6443: "HTTPS",
    8009: "AJP", 9092: "Kafka", 10050: "Zabbix", 10051: "Zabbix",
    11211: "Memcached", 27017: "MongoDB",
}


def _is_mysqlx_banner(banner: bytes) -> bool:
    """识别 MySQL 8.0 X Protocol 建连后的初始 Notice 帧（4 字节小端长度 + 0x0B 消息类型）。"""
    if len(banner) < 5:
        return False
    frame_len = struct.unpack("<I", banner[:4])[0]
    return 1 <= frame_len <= 256 and frame_len == len(banner) - 4 and banner[4] == 0x0B


def _http_product(server: str) -> tuple[str, str]:
    """把 Server 头拆成（产品名, 版本）。"""
    raw = server.strip()[:80]
    if not raw:
        return "HTTP", ""
    name, _, ver = raw.partition("/")
    key = name.strip().lower()
    product = HTTP_PRODUCTS.get(key, name.strip() or "HTTP")
    return product, ver.strip()


async def _zbx_agent_exchange(host: str, payload: bytes, timeout: float) -> bytes:
    """向 Zabbix Agent 10050 发送一次 ZBXD 帧并返回载荷字节。"""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, ZABBIX_AGENT_PORT), timeout=timeout)
    try:
        writer.write(b"ZBXD\x01" + struct.pack("<Q", len(payload)) + payload)
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(13), timeout=timeout)
        if head[:5] != b"ZBXD\x01":
            return b""
        length = struct.unpack("<Q", head[5:13])[0]
        if length <= 0 or length > 2_000_000:
            return b""
        return await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
    finally:
        await _close_writer(writer)


async def _zbx_agent_key_v7(host: str, key: str, timeout: float) -> str | None:
    """Zabbix 7.0+ JSON 被动检查协议；协议不兼容返回 None，明确不支持返回空串。"""
    payload = json.dumps({
        "request": "passive checks",
        "data": [{"host": host, "key": key, "timeout": int(max(1, timeout))}],
    }).encode()
    try:
        body = await _zbx_agent_exchange(host, payload, timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError):
        return None
    if not body:
        return None
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if data.get("error"):
        return ""
    rows = data.get("data") or []
    if not rows or not isinstance(rows[0], dict):
        return ""
    if rows[0].get("error"):
        return ""
    value = str(rows[0].get("value", ""))
    return "" if value.startswith("ZBX_NOTSUPPORTED") else value


async def _zbx_agent_key_legacy(host: str, key: str, timeout: float) -> str:
    """Zabbix 5.x / 6.x 经典被动检查协议（纯文本 key -> 纯文本值）。"""
    try:
        body = await _zbx_agent_exchange(host, key.encode("utf-8"), timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError):
        return ""
    if not body:
        return ""
    text = body.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
    if not text or text.startswith("ZBX_NOTSUPPORTED"):
        return ""
    return text


async def _zbx_agent_key(host: str, key: str, timeout: float, protocol: str = "auto") -> str:
    """走 Zabbix Agent 被动检查协议取单个 item 值（自动兼容 7.0 JSON 与 5.x/6.x 经典协议）。"""
    if protocol == "legacy":
        return await _zbx_agent_key_legacy(host, key, timeout)
    v7 = await _zbx_agent_key_v7(host, key, timeout)
    if v7 is not None:
        return v7
    if protocol == "v7":
        return ""
    return await _zbx_agent_key_legacy(host, key, timeout)


async def probe_zabbix_enhanced_script(host: str, timeout: float = 1.5) -> bool | None:
    """只读检测被动 Agent 主机是否已安装采集脚本（存在 /var/lib/zabbix-port-info/ports.json）。

    返回 True=已安装，False=确认未安装，None=不可直连探测（如 Proxy 隔离或单向主动主机）。
    """
    val = await _zbx_agent_key(host, "vfs.file.exists[/var/lib/zabbix-port-info/ports.json]", timeout)
    if val == "1":
        return True
    if val == "0":
        return False
    return None


async def _fingerprint_zabbix_agent(host: str, timeout: float) -> dict[str, Any] | None:
    """只读采集 Agent 基础信息（不执行命令、不改配置；自动兼容 5.x/6.x/7.0）。"""
    per_key_timeout = min(timeout, 1.0)
    proto = "v7"
    version = await _zbx_agent_key_v7(host, "agent.version", per_key_timeout)
    if not version:
        legacy_ver = await _zbx_agent_key_legacy(host, "agent.version", per_key_timeout)
        if legacy_ver:
            version = legacy_ver
            proto = "legacy"
    if not version:
        return None
    extra_keys = {
        "uname": "system.uname",
        "hostname": "system.hostname",
        "uptime": "system.uptime",
        "cpu_load_1m": "system.cpu.load[all,avg1]",
        "mem_total": "vm.memory.size[total]",
        "mem_available": "vm.memory.size[available]",
        "root_free_pct": "vfs.fs.size[/,pfree]",
    }
    results = await asyncio.gather(
        *[_zbx_agent_key(host, key, per_key_timeout, protocol=proto) for key in extra_keys.values()],
        return_exceptions=True,
    )
    info: dict[str, str] = {"version": str(version)[:300]}
    for field, value in zip(extra_keys, results):
        if isinstance(value, BaseException) or not value:
            continue
        info[field] = str(value)[:300]
    return {
        "service": "Zabbix Agent",
        "version": info["version"],
        "detail": info.get("uname", "")[:200],
        "protocol": "Zabbix",
        "agent": info,
    }


AGENT_PORTS_KEY = "biz.ports.info"
AGENT_INFO_FIELDS = (
    "proto", "port", "address", "pid", "pids", "process", "cmdline",
    "service", "package", "version", "version_source", "container",
)
GENERIC_SERVICES = {
    "", "未知服务", "TCP", "UDP", "HTTP", "HTTP-Alt", "HTTPS", "HTTPS-Alt",
    "HTTP-Proxy", "Zabbix Agent",
}


def _normalize_agent_payload(payload: Any) -> dict[tuple[str, int], dict[str, Any]]:
    """把 Agent 返回的端口清单整理成 ``{(proto, port): info}``。

    兼容三种常见返回：``{"ports": [...]}``、``{"data": [...]}`` 和裸数组。
    字段缺失或端口非法时跳过，绝不让 Agent 数据影响扫描主流程。
    """
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError):
            return {}
    if isinstance(payload, dict):
        rows = payload.get("ports") or payload.get("data") or payload.get("items") or []
    elif isinstance(payload, list):
        rows = payload
    else:
        return {}
    if not isinstance(rows, list):
        return {}

    result: dict[tuple[str, int], dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("proto") or row.get("protocol") or "").strip().lower()
        if proto not in ("tcp", "udp"):
            continue
        try:
            port = int(row.get("port") or row.get("local_port") or 0)
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        info = {
            key: row.get(key)
            for key in AGENT_INFO_FIELDS
            if row.get(key) not in (None, "", [])
        }
        info["proto"] = proto
        info["port"] = port
        if "pid" in info:
            try:
                info["pid"] = int(info["pid"])
            except (TypeError, ValueError):
                info.pop("pid", None)
        key = (proto, port)
        previous = result.get(key)
        if previous:
            # 同一端口可能有多个进程（SO_REUSEPORT）；保留首个有版本/进程的记录，
            # 同时把 PID 合并成列表，便于详情页排查。
            pids = set(previous.get("pids") or [])
            if previous.get("pid"):
                pids.add(previous["pid"])
            new_pids = set(info.get("pids") or [])
            if info.get("pid"):
                new_pids.add(info["pid"])
            merged_pids = sorted(pids | new_pids)
            if merged_pids:
                previous["pids"] = merged_pids
            for field in ("process", "cmdline", "service", "package", "version",
                          "version_source", "container", "address"):
                if not previous.get(field) and info.get(field):
                    previous[field] = info[field]
            continue
        result[key] = info
    return result


async def _agent_ports(host: str, timeout: float = 1.5) -> dict[tuple[str, int], dict[str, Any]]:
    """读取 Agent 的本机端口信息；不可达、key 不存在或 JSON 异常都安静回退。"""
    try:
        raw = await _zbx_agent_key(host, AGENT_PORTS_KEY, max(1.0, min(timeout, 2.0)))
    except Exception:  # noqa: BLE001 - Agent 只是增强，不能影响端口扫描
        return {}
    if not raw:
        return {}
    return _normalize_agent_payload(raw)


def _merge_agent_services(services: list[dict[str, Any]],
                          agent_ports: dict[tuple[str, int], dict[str, Any]]) -> None:
    """把 Agent 的进程/包/版本合并进扫描结果。

    扫描器仍然是服务名的第一来源；只有扫描器只拿到通用名（HTTP-Alt、未知服务等）
    时才用 Agent 的进程名补位。版本优先采用系统包版本，更准确、可复现。
    """
    for svc in services:
        if svc.get("state") != "open":
            continue
        if svc.get("agent"):
            # 10050 已有更完整的 Agent 基础信息，不让通用端口清单覆盖。
            continue
        info = agent_ports.get((str(svc.get("proto")), int(svc.get("port", 0))))
        if not info:
            continue
        svc["agent"] = info
        agent_service = str(info.get("service") or info.get("process") or "").strip()
        current_service = str(svc.get("service") or "").strip()
        if agent_service and (not current_service or current_service in GENERIC_SERVICES):
            svc["service"] = agent_service
        if info.get("version"):
            svc["version"] = str(info["version"])[:200]
            svc["version_source"] = str(info.get("version_source") or "agent")[:30]
        parts = []
        if info.get("process"):
            parts.append(f"进程 {info['process']}")
        if info.get("package"):
            parts.append(f"包 {info['package']}")
        if info.get("version"):
            parts.append(f"版本 {info['version']}")
        if parts:
            prefix = str(svc.get("detail") or "").strip()
            extra = "Agent: " + "，".join(parts)
            svc["detail"] = f"{prefix}；{extra}" if prefix else extra


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


def _parse_amqp_start(data: bytes) -> dict[str, str] | None:
    """解析 AMQP 0-9-1 Connection.Start 帧里的 server-properties（如 RabbitMQ 产品与版本）。"""
    if len(data) < 18 or data[0] != 0x01:
        return None
    payload_len = struct.unpack(">I", data[3:7])[0]
    payload = data[7:7 + payload_len]
    if len(payload) < 10:
        return None
    class_id, method_id = struct.unpack(">HH", payload[0:4])
    if (class_id, method_id) != (10, 10):
        return None
    table_len = struct.unpack(">I", payload[6:10])[0]
    pos = 10
    end = min(len(payload), pos + table_len)
    props: dict[str, str] = {}

    def skip_val(tag: int, cur: int) -> tuple[str | None, int]:
        if tag in (ord("t"), ord("b"), ord("B")):
            return None, cur + 1
        if tag in (ord("U"), ord("u")):
            return None, cur + 2
        if tag in (ord("I"), ord("i"), ord("f")):
            return None, cur + 4
        if tag in (ord("L"), ord("l"), ord("d"), ord("T")):
            return None, cur + 8
        if tag == ord("D"):
            return None, cur + 5
        if tag == ord("V"):
            return None, cur
        if tag == ord("s"):
            if cur + 1 > end:
                return None, end
            n = payload[cur]
            return payload[cur + 1:cur + 1 + n].decode("utf-8", "ignore"), cur + 1 + n
        if tag in (ord("S"), ord("x")):
            if cur + 4 > end:
                return None, end
            n = struct.unpack(">I", payload[cur:cur + 4])[0]
            val = payload[cur + 4:cur + 4 + n].decode("utf-8", "ignore") if tag == ord("S") else None
            return val, cur + 4 + n
        if tag in (ord("F"), ord("A")):
            if cur + 4 > end:
                return None, end
            n = struct.unpack(">I", payload[cur:cur + 4])[0]
            return None, cur + 4 + n
        return None, end

    while pos < end:
        klen = payload[pos]
        pos += 1
        if pos + klen >= end:
            break
        key = payload[pos:pos + klen].decode("utf-8", "ignore")
        pos += klen
        tag = payload[pos]
        pos += 1
        val, pos = skip_val(tag, pos)
        if val is not None and key in ("product", "version", "platform"):
            props[key] = val.strip()
    if not props:
        return None
    return props


# SQL Server TDS 7.x Pre-Login 只读探针包（不登录，仅交换 Pre-Login 元数据）
_TDS_PRELOGIN_PROBE = bytes.fromhex(
    "1201001a00000100"  # TDS header: type=0x12 PRELOGIN, EOM, len=26
    "00000b0006"        # token 0x00 VERSION: offset=11, len=6
    "0100110001"        # token 0x01 ENCRYPTION: offset=17, len=1
    "ff"                # terminator
    "000000000000"      # client version placeholder
    "02"                # encryption NOT_SUP
)


def _parse_tds_prelogin(data: bytes) -> str:
    """解析 SQL Server TDS Pre-Login 响应中的版本号（major.minor.build）。"""
    if len(data) < 16 or data[0] != 0x04:
        return ""
    payload = data[8:]
    pos = 0
    while pos < len(payload):
        token = payload[pos]
        if token == 0xFF:
            break
        if pos + 5 > len(payload):
            break
        offset, length = struct.unpack(">HH", payload[pos + 1:pos + 5])
        if token == 0x00 and length >= 4 and offset + 4 <= len(payload):
            major = payload[offset]
            minor = payload[offset + 1]
            build = (payload[offset + 2] << 8) | payload[offset + 3]
            if major > 0:
                return f"{major}.{minor}.{build}"
        pos += 5
    return ""


# MongoDB OP_MSG 只读探针（buildInfo 取精确版本，认证受限时回退 hello 取 wireVersion）
def _bson_cstring(name: str) -> bytes:
    return name.encode("utf-8") + b"\x00"


def _bson_doc(fields: list[tuple[str, Any]]) -> bytes:
    body = bytearray()
    for key, val in fields:
        if isinstance(val, str):
            raw = val.encode("utf-8") + b"\x00"
            body += b"\x02" + _bson_cstring(key) + struct.pack("<i", len(raw)) + raw
        elif isinstance(val, int):
            body += b"\x10" + _bson_cstring(key) + struct.pack("<i", val)
    total = 4 + len(body) + 1
    return struct.pack("<i", total) + bytes(body) + b"\x00"


def _mongo_op_msg(cmd: str, req_id: int = 1) -> bytes:
    doc = _bson_doc([(cmd, 1), ("$db", "admin")])
    payload = struct.pack("<I", 0) + b"\x00" + doc  # flagBits=0, kind=0 (body)
    header = struct.pack("<iiii", 16 + len(payload), req_id, 0, 2013)  # opCode=2013 OP_MSG
    return header + payload


_MONGO_WIRE_VERSIONS = {
    25: "8.0", 21: "7.0", 17: "6.0", 13: "5.0", 9: "4.4", 8: "4.2", 7: "4.0", 6: "3.6",
}


async def _read_mongo_reply(reader: asyncio.StreamReader, timeout: float) -> bytes:
    """按 MongoDB Wire Protocol 4 字节小端总长度读取单帧，避免长连接干等超时。"""
    buf = bytearray()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    expected: int | None = None
    while True:
        remain = deadline - loop.time()
        if remain <= 0:
            break
        want = 4 - len(buf) if expected is None else expected - len(buf)
        if want <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(min(want, 4096)), timeout=remain)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            break
        if not chunk:
            break
        buf.extend(chunk)
        if expected is None and len(buf) >= 4:
            msg_len = struct.unpack("<i", buf[:4])[0]
            if not (16 <= msg_len <= 65536):
                break
            expected = msg_len
    return bytes(buf)


def _parse_mongo_op_msg(data: bytes) -> dict[str, Any]:
    """从 MongoDB OP_MSG 响应中提取顶层简单字符串/整数字段（如 version / maxWireVersion / ok）。"""
    if len(data) < 26:
        return {}
    msg_len, _req_id, _resp_to, opcode = struct.unpack("<iiii", data[:16])
    if opcode != 2013 or msg_len > len(data) or data[20] != 0x00:
        return {}
    doc = data[21:msg_len]
    if len(doc) < 5:
        return {}
    doc_len = struct.unpack("<i", doc[:4])[0]
    pos = 4
    end = min(len(doc), doc_len) - 1
    out: dict[str, Any] = {}
    while pos < end:
        etype = doc[pos]
        pos += 1
        nul = doc.find(b"\x00", pos, end)
        if nul < 0:
            break
        key = doc[pos:nul].decode("utf-8", "ignore")
        pos = nul + 1
        if etype == 0x01 and pos + 8 <= end:  # double
            out[key] = struct.unpack("<d", doc[pos:pos + 8])[0]
            pos += 8
        elif etype == 0x02 and pos + 4 <= end:  # utf8 string
            slen = struct.unpack("<i", doc[pos:pos + 4])[0]
            pos += 4
            if slen < 1 or pos + slen > end + 1:
                break
            out[key] = doc[pos:pos + slen - 1].decode("utf-8", "ignore")
            pos += slen
        elif etype in (0x03, 0x04) and pos + 4 <= end:  # embedded doc / array
            sub_len = struct.unpack("<i", doc[pos:pos + 4])[0]
            if sub_len < 5:
                break
            pos += sub_len
        elif etype == 0x05 and pos + 5 <= end:  # binary
            blen = struct.unpack("<i", doc[pos:pos + 4])[0]
            pos += 5 + max(0, blen)
        elif etype == 0x08 and pos + 1 <= end:  # bool
            out[key] = bool(doc[pos])
            pos += 1
        elif etype in (0x09, 0x11, 0x12) and pos + 8 <= end:  # datetime / timestamp / int64
            out[key] = struct.unpack("<q", doc[pos:pos + 8])[0]
            pos += 8
        elif etype == 0x0A:  # null
            out[key] = None
        elif etype == 0x10 and pos + 4 <= end:  # int32
            out[key] = struct.unpack("<i", doc[pos:pos + 4])[0]
            pos += 4
        else:
            break
    return out


# SMB2/3 Negotiate 只读探测包（支持 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1 方言协商）
def _build_smb2_negotiate() -> bytes:
    dialects = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
    hdr = (
        b"\xfeSMB"
        + struct.pack("<HH", 64, 0)       # StructureSize=64, CreditCharge=0
        + struct.pack("<I", 0)            # Status
        + struct.pack("<HH", 0, 1)        # Command=NEGOTIATE(0), CreditRequest=1
        + struct.pack("<II", 0, 0)        # Flags, NextCommand
        + struct.pack("<Q", 0)            # MessageId=0
        + struct.pack("<II", 0, 0)        # Reserved, TreeId
        + struct.pack("<Q", 0)            # SessionId=0
        + b"\x00" * 16                    # Signature
    )
    body = (
        struct.pack("<HHH", 36, len(dialects), 1)  # StructureSize=36, DialectCount, SecurityMode
        + struct.pack("<HI", 0, 0)                 # Reserved, Capabilities
        + b"\x00" * 16                             # ClientGuid
        + struct.pack("<II", 0, 0)                 # NegotiateContextOffset/Count
        + b"".join(struct.pack("<H", d) for d in dialects)
    )
    msg = hdr + body
    return struct.pack(">I", len(msg)) + msg


_SMB2_DIALECTS = {
    0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2", 0x0311: "SMB 3.1.1", 0x02FF: "SMB 2.x/3.x",
}


def _parse_smb2_negotiate(data: bytes) -> str:
    """解析 SMB2 Negotiate 响应中的协议方言版本。"""
    if len(data) < 76 or data[4:8] != b"\xfeSMB":
        return ""
    dialect = struct.unpack("<H", data[72:74])[0]
    return _SMB2_DIALECTS.get(dialect, f"SMB 0x{dialect:04x}")


def _build_oracle_tns_connect() -> bytes:
    """构造最小 Oracle TNS Connect 探测帧，从 Listener Refuse 响应中读取 VSNNUM 版本。"""
    connect_data = b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=probe)))"
    data_offset = 58
    total_len = data_offset + len(connect_data)
    header = struct.pack(">HHBBH", total_len, 0, 1, 0, 0)  # Type=1 CONNECT
    body = (
        struct.pack(">HHHHHHHH", 314, 300, 0, 8192, 32767, 0x4F98, 0, 1)
        + struct.pack(">HHHH", len(connect_data), data_offset, 0, 0)
        + b"\x00" * 26
    )
    return header + body + connect_data


def _parse_oracle_tns_version(data: bytes) -> str:
    """解析 Oracle TNS Refuse/Accept 帧里的 VSNNUM（如 318767104 -> 19.0.0.0.0）。"""
    if len(data) < 10 or data[4] not in (2, 4, 5):  # Accept / Refuse / Redirect
        return ""
    text = data.decode("latin-1", "ignore")
    match = re.search(r"VSNNUM=(\d+)", text)
    if not match:
        return ""
    num = int(match.group(1))
    major = (num >> 24) & 0xFF
    minor = (num >> 20) & 0x0F
    upd = (num >> 12) & 0xFF
    patch = (num >> 8) & 0x0F
    port_upd = num & 0xFF
    return f"{major}.{minor}.{upd}.{patch}.{port_upd}" if major > 0 else ""


# PostgreSQL SSLRequest（8 字节只读握手）
_PG_SSL_REQUEST = struct.pack(">II", 8, 80877103)

# Kafka ApiVersionsRequest v0（只读查询 Broker 支持的 API 列表）
_KAFKA_APIVERSIONS_PROBE = (
    struct.pack(">I", 18)             # message length
    + struct.pack(">HHI", 18, 0, 1)   # api_key=18 (ApiVersions), v0, correlation_id=1
    + struct.pack(">H", 8) + b"zbxprobe"
)


def _parse_kafka_apiversions(data: bytes) -> str:
    """确认 Kafka ApiVersionsResponse 并按最大支持的 Produce/ApiVersions 推断代际。"""
    if len(data) < 14:
        return ""
    msg_len, corr_id, err_code, arr_len = struct.unpack(">IIHI", data[:14])
    if corr_id != 1 or err_code != 0 or msg_len > 65536 or not (1 <= arr_len <= 200):
        return ""
    return f"Kafka Protocol ({arr_len} APIs)"


def _parse_mail_banner(port: int, text: str, is_tls: bool = False) -> dict[str, str] | None:
    """解析明文或 TLS 内的 SMTP / IMAP / POP3 / FTP Banner。"""
    line = (text or "").splitlines()[0].strip() if text else ""
    if not line:
        return None
    upper = line.upper()
    if line.startswith("* OK") and (port in (143, 993) or "IMAP" in upper or "DOVECOT" in upper or "CYRUS" in upper):
        prod = "Dovecot IMAP" if "DOVECOT" in upper else ("Cyrus IMAP" if "CYRUS" in upper else "IMAP")
        return {"service": prod, "version": line[4:].strip()[:80], "detail": line[:100], "protocol": "IMAPS" if is_tls else "IMAP"}
    if line.startswith("+OK") and (port in (110, 995) or "POP" in upper or "DOVECOT" in upper):
        prod = "Dovecot POP3" if "DOVECOT" in upper else "POP3"
        return {"service": prod, "version": line[3:].strip()[:80], "detail": line[:100], "protocol": "POP3S" if is_tls else "POP3"}
    if line.startswith("220") and (port in (25, 465, 587) or "SMTP" in upper or "POSTFIX" in upper or "EXIM" in upper):
        prod = "Postfix" if "POSTFIX" in upper else ("Exim" if "EXIM" in upper else ("Sendmail" if "SENDMAIL" in upper else "SMTP"))
        ver_match = re.search(r"(?:Exim|Sendmail)\s+([\w.\-]+)", line, re.I)
        ver = ver_match.group(1) if ver_match else line[4:].strip()[:60]
        return {"service": prod, "version": ver, "detail": line[:100], "protocol": "SMTPS" if is_tls else "SMTP"}
    if line.startswith("220") and (port == 21 or "FTP" in upper):
        m = re.search(r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server)\s*([\d.]+[\w.-]*)?", line, re.I)
        if m:
            return {"service": m.group(1), "version": (m.group(2) or line[4:].strip())[:60], "detail": line[:100], "protocol": "FTP"}
        return {"service": "FTP", "version": line[4:].strip()[:60], "detail": line[:100], "protocol": "FTP"}
    return None


def _parse_http_headers(text: str, port: int, is_tls: bool = False) -> dict[str, str]:
    """从 HTTP 响应头提取产品名、版本、应用层协议与状态行。"""
    status_line = text.split("\r\n", 1)[0].strip() if text else ""
    http_ver = re.match(r"HTTP/(\d(?:\.\d)?)", status_line)
    base_proto = ("HTTPS" if is_tls else "HTTP") + (f"/{http_ver.group(1)}" if http_ver and not is_tls else "")
    radar = re.search(r"^X-Service-Radar:\s*(.+)$", text, re.I | re.M)
    server = re.search(r"^Server:\s*(.+)$", text, re.I | re.M)
    powered = re.search(r"^X-Powered-By:\s*(.+)$", text, re.I | re.M)
    if radar:
        raw_radar = radar.group(1).strip()
        if "/" in raw_radar:
            r_name, _, r_ver = raw_radar.partition("/")
            service, version = (r_name.strip() or "Service Radar"), r_ver.strip()[:40]
        else:
            service, version = "Service Radar", raw_radar[:40] if re.match(r"^v?\d", raw_radar, re.I) else ""
        return {
            "service": service,
            "version": version,
            "detail": status_line[:80],
            "protocol": base_proto,
            "has_server": "1",
        }
    service, version = _http_product(server.group(1)) if server else (("HTTPS" if is_tls else "HTTP"), "")
    if service in ("HTTP", "HTTPS") and powered:
        service = powered.group(1).strip()[:40]
    if "Elasticsearch" in text or port == 9200 and "elastic" in text.lower():
        service = "Elasticsearch"
    return {
        "service": service,
        "version": version.strip(),
        "detail": status_line[:80],
        "protocol": base_proto,
        "has_server": "1" if server else "",
    }


def _format_tls_protocol(tls_version: str, is_http: bool = False) -> str:
    ver = (tls_version or "").strip()
    if is_http:
        return f"HTTPS ({ver})" if ver else "HTTPS"
    if not ver:
        return "TLS"
    return ver if ver.upper().startswith(("TLS", "SSL")) else f"TLS {ver}"


async def _read_http_reply(reader: asyncio.StreamReader, timeout: float, limit: int = 4096) -> bytes:
    """读取完整 HTTP 响应头及前部 JSON/文本体，避免 512 字节截断。"""
    buf = bytearray()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while len(buf) < limit:
        remain = deadline - loop.time()
        if remain <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(limit - len(buf)), timeout=min(remain, 0.6))
        except (asyncio.TimeoutError, ConnectionError, OSError):
            break
        if not chunk:
            break
        buf.extend(chunk)
        # 仅当只有响应头（如 HEAD）或读到完整 JSON 对象结束符时尽早返回，避免干等 keep-alive
        if b"\r\n\r\n" in buf:
            head, _, body = bytes(buf).partition(b"\r\n\r\n")
            m_len = re.search(rb"^Content-Length:\s*(\d+)", head, re.I | re.M)
            if m_len and len(body) >= int(m_len.group(1)):
                break
    return bytes(buf)


def _extract_json_body(raw_text: str) -> dict[str, Any] | None:
    """从 HTTP 响应体解析 JSON 对象（兼容普通体与 chunked 编码前缀）。"""
    _head, _, body = raw_text.partition("\r\n\r\n")
    text = body.strip()
    if not text:
        return None
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


async def _fingerprint_tls(host: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), timeout=timeout)
        ssl_obj = writer.get_extra_info("ssl_object")
        tls_version = ssl_obj.version() if ssl_obj else ""
        cipher = writer.get_extra_info("cipher")
        cipher_name = cipher[0] if cipher else ""
        try:
            if port == 6443:
                writer.write(
                    f"GET /version HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                    f"Connection: close\r\n\r\n".encode()
                )
                await writer.drain()
                raw = await _read_http_reply(reader, min(1.2, max(0.5, timeout)))
                text = raw.decode("utf-8", "ignore")
                if text.startswith("HTTP/"):
                    parsed = _parse_http_headers(text, port, is_tls=True)
                    payload = _extract_json_body(text)
                    if payload and payload.get("gitVersion"):
                        ver = str(payload["gitVersion"]).strip()
                        return {
                            "service": "Kubernetes API",
                            "version": ver,
                            "detail": f"{parsed['detail']} · {cipher_name}".strip(" ·")[:120],
                            "protocol": _format_tls_protocol(tls_version, is_http=True),
                        }
                    if "401" in parsed["detail"] or "403" in parsed["detail"] or (payload and payload.get("kind") == "Status"):
                        return {
                            "service": "Kubernetes API",
                            "version": "",
                            "detail": f"{parsed['detail']}（需认证）",
                            "protocol": _format_tls_protocol(tls_version, is_http=True),
                        }
                    return {
                        "service": parsed["service"] or "Kubernetes API",
                        "version": parsed["version"] or cipher_name,
                        "detail": parsed["detail"],
                        "protocol": _format_tls_protocol(tls_version, is_http=True),
                    }
            elif port in HTTP_PORTS:
                writer.write(
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                    f"Connection: close\r\n\r\n".encode()
                )
                await writer.drain()
                raw = await _read_banner(reader, min(1.2, max(0.5, timeout)))
                text = raw.decode("iso-8859-1", "ignore")
                if text.startswith("HTTP/"):
                    parsed = _parse_http_headers(text, port, is_tls=True)
                    detail_parts = [p for p in (parsed["detail"], cipher_name) if p]
                    return {
                        "service": parsed["service"] or "HTTPS",
                        "version": parsed["version"] or cipher_name,
                        "detail": " · ".join(detail_parts)[:120],
                        "protocol": _format_tls_protocol(tls_version, is_http=True),
                    }
            elif port in (465, 993, 995):
                raw = await _read_banner(reader, min(0.9, max(0.4, timeout)))
                text = raw.decode("utf-8", "ignore")
                mail = _parse_mail_banner(port, text, is_tls=True)
                if mail:
                    return mail
        finally:
            await _close_writer(writer)
        service = "HTTPS" if port in (443, 8443) else _hint_service(port, "tcp")
        return {
            "service": service,
            "version": cipher_name,
            "detail": "",
            "protocol": _format_tls_protocol(tls_version, is_http=False),
        }
    except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
        return {
            "service": _hint_service(port, "tcp"),
            "version": "",
            "detail": "",
            "protocol": PROTOCOL_HINTS.get(port, "TCP"),
        }


async def _fingerprint_tcp_stream(host: str, port: int, reader: asyncio.StreamReader,
                                  writer: asyncio.StreamWriter, timeout: float) -> dict[str, Any]:
    """在已建立的 TCP 连接上直接完成协议指纹识别并关闭连接（避免重复建连）。"""
    service = ""
    version = ""
    detail = ""
    protocol = ""
    try:
        if port == 9200:
            writer.write(
                f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                f"Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            raw = await _read_http_reply(reader, min(1.2, max(0.5, timeout)))
            text = raw.decode("utf-8", "ignore")
            head_text, _, _body = text.partition("\r\n\r\n")
            parsed = _parse_http_headers(head_text, port, is_tls=False)
            payload = _extract_json_body(text)
            es_ver = ""
            if payload and isinstance(payload.get("version"), dict):
                es_ver = str(payload["version"].get("number") or "").strip()
            if es_ver:
                return {"service": "Elasticsearch", "version": es_ver, "detail": parsed["detail"], "protocol": parsed["protocol"]}
            if "401" in parsed["detail"] and ("elastic" in head_text.lower() or "kibana" in head_text.lower() or port == 9200):
                return {"service": "Elasticsearch", "version": "", "detail": "HTTP 401（需认证）", "protocol": parsed["protocol"]}
            return {
                "service": parsed["service"] or "Elasticsearch",
                "version": parsed["version"],
                "detail": parsed["detail"],
                "protocol": parsed["protocol"],
            }

        if port == 8086:
            writer.write(
                f"GET /ping HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                f"Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            raw = await _read_http_reply(reader, min(1.2, max(0.5, timeout)))
            text = raw.decode("iso-8859-1", "ignore")
            parsed = _parse_http_headers(text, port, is_tls=False)
            inf_ver = re.search(r"^X-Influxdb-Version:\s*(.+)$", text, re.I | re.M)
            if inf_ver:
                ver = inf_ver.group(1).strip().lstrip("v")
                return {"service": "InfluxDB", "version": ver, "detail": parsed["detail"], "protocol": parsed["protocol"]}
            return {
                "service": parsed["service"] or "InfluxDB",
                "version": parsed["version"] or ("" if parsed["has_server"] else parsed["detail"][:40]),
                "detail": parsed["detail"],
                "protocol": parsed["protocol"],
            }

        if port == 3000:
            writer.write(
                f"GET /api/health HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                f"Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            raw = await _read_http_reply(reader, min(1.2, max(0.5, timeout)))
            text = raw.decode("utf-8", "ignore")
            head_text, _, _body = text.partition("\r\n\r\n")
            parsed = _parse_http_headers(head_text, port, is_tls=False)
            payload = _extract_json_body(text)
            if payload and payload.get("version") and ("database" in payload or "commit" in payload):
                ver = str(payload["version"]).strip()
                return {"service": "Grafana", "version": ver, "detail": parsed["detail"], "protocol": parsed["protocol"]}
            ver = parsed["version"] or ("" if parsed["has_server"] else parsed["detail"][:40])
            return {"service": parsed["service"], "version": ver.strip(), "detail": parsed["detail"], "protocol": parsed["protocol"]}

        if port == 9090:
            writer.write(
                f"GET /api/v1/status/buildinfo HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                f"Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            raw = await _read_http_reply(reader, min(1.2, max(0.5, timeout)))
            text = raw.decode("utf-8", "ignore")
            head_text, _, _body = text.partition("\r\n\r\n")
            parsed = _parse_http_headers(head_text, port, is_tls=False)
            payload = _extract_json_body(text)
            if payload and payload.get("status") == "success" and isinstance(payload.get("data"), dict):
                ver = str(payload["data"].get("version") or "").strip()
                if ver:
                    return {"service": "Prometheus", "version": ver, "detail": parsed["detail"], "protocol": parsed["protocol"]}
            ver = parsed["version"] or ("" if parsed["has_server"] else parsed["detail"][:40])
            return {"service": parsed["service"], "version": ver.strip(), "detail": parsed["detail"], "protocol": parsed["protocol"]}

        if port == 11434:
            writer.write(
                f"GET /api/version HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n"
                f"Connection: close\r\n\r\n".encode()
            )
            await writer.drain()
            raw = await _read_http_reply(reader, min(1.2, max(0.5, timeout)))
            text = raw.decode("utf-8", "ignore")
            head_text, _, _body = text.partition("\r\n\r\n")
            parsed = _parse_http_headers(head_text, port, is_tls=False)
            payload = _extract_json_body(text)
            if payload and payload.get("version"):
                ver = str(payload["version"]).strip()
                return {"service": "Ollama", "version": ver, "detail": parsed["detail"], "protocol": parsed["protocol"]}
            if text.startswith("HTTP/"):
                return {
                    "service": "Ollama" if parsed["service"] in ("HTTP", "HTTPS", "") else parsed["service"],
                    "version": parsed["version"],
                    "detail": parsed["detail"],
                    "protocol": parsed["protocol"],
                }

        if (port in HTTP_PORTS or port == PORTAL_PORT) and port not in TLS_PORTS:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n\r\n".encode())
            await writer.drain()
            raw = await _read_banner(reader, min(1.2, max(0.5, timeout)))
            text = raw.decode("iso-8859-1", "ignore")
            parsed = _parse_http_headers(text, port, is_tls=False)
            service = parsed["service"]
            version = parsed["version"]
            detail = parsed["detail"]
            protocol = parsed["protocol"]
            if not version and not parsed["has_server"]:
                version = detail[:40]
            return {"service": service, "version": version.strip(), "detail": detail.strip(), "protocol": protocol}

        if port == 6379:
            writer.write(b"PING\r\n")
            await writer.drain()
            pong = await _read_banner(reader, 0.8)
            if b"+PONG" in pong:
                writer.write(b"INFO server\r\n")
                await writer.drain()
                info = await _read_banner(reader, 1.0)
                match = re.search(rb"redis_version:([\w.\-]+)", info)
                return {
                    "service": "Redis",
                    "version": match.group(1).decode() if match else "",
                    "detail": "PONG 正常",
                    "protocol": "RESP",
                }
            if b"-NOAUTH" in pong or (pong.startswith(b"-ERR") and b"auth" in pong.lower()):
                return {
                    "service": "Redis",
                    "version": "",
                    "detail": "需认证（已启用密码/ACL）",
                    "protocol": "RESP",
                }
        elif port == 11211:
            writer.write(b"version\r\n")
            await writer.drain()
            reply = await _read_banner(reader, 0.8)
            match = re.match(rb"VERSION\s+([^\r\n]+)", reply)
            if match:
                ver = match.group(1).decode("utf-8", "ignore").strip()
                return {"service": "Memcached", "version": ver, "detail": f"Memcached {ver}", "protocol": "Memcached"}
        elif port == 5672:
            writer.write(b"AMQP\x00\x00\x09\x01")
            await writer.drain()
            reply = await _read_banner(reader, 0.9)
            props = _parse_amqp_start(reply)
            if props:
                prod = props.get("product") or "RabbitMQ"
                ver = props.get("version") or ""
                return {"service": prod, "version": ver, "detail": props.get("platform", "")[:80], "protocol": "AMQP"}
        elif port == 1433:
            writer.write(_TDS_PRELOGIN_PROBE)
            await writer.drain()
            reply = await _read_banner(reader, 0.9)
            ver = _parse_tds_prelogin(reply)
            if ver:
                return {"service": "SQL Server", "version": ver, "detail": f"TDS {ver}", "protocol": "TDS"}
        elif port == 27017:
            writer.write(_mongo_op_msg("buildInfo", 1))
            await writer.drain()
            reply = await _read_mongo_reply(reader, 1.0)
            doc = _parse_mongo_op_msg(reply)
            if doc.get("version"):
                ver = str(doc["version"]).strip()
                return {"service": "MongoDB", "version": ver, "detail": f"MongoDB {ver}", "protocol": "MongoDB"}
            if doc:
                writer.write(_mongo_op_msg("hello", 2))
                await writer.drain()
                reply2 = await _read_mongo_reply(reader, 0.9)
                doc2 = _parse_mongo_op_msg(reply2)
                wire = doc2.get("maxWireVersion")
                if isinstance(wire, int) and wire > 0:
                    major = _MONGO_WIRE_VERSIONS.get(wire, f"wire v{wire}")
                    ver = f"{major} (需认证)" if major != f"wire v{wire}" else f"wire v{wire} (需认证)"
                    return {"service": "MongoDB", "version": ver, "detail": f"需认证 · maxWireVersion={wire}", "protocol": "MongoDB"}
                return {"service": "MongoDB", "version": "", "detail": "需认证", "protocol": "MongoDB"}
        elif port == 2181:
            writer.write(b"stat")
            await writer.drain()
            reply = await _read_banner(reader, 0.9)
            text = reply.decode("utf-8", "ignore")
            m = re.search(r"Zookeeper version:\s*([\w.\-]+)", text, re.I)
            if m:
                ver = m.group(1).strip()
                return {"service": "ZooKeeper", "version": ver, "detail": f"ZooKeeper {ver}", "protocol": "ZooKeeper"}
            if "not executed" in text.lower() or "whitelist" in text.lower():
                return {"service": "ZooKeeper", "version": "", "detail": "四字命令已禁用", "protocol": "ZooKeeper"}
        elif port == 445:
            writer.write(_build_smb2_negotiate())
            await writer.drain()
            reply = await _read_banner(reader, 0.9)
            dialect = _parse_smb2_negotiate(reply)
            if dialect:
                return {"service": "SMB", "version": dialect, "detail": dialect, "protocol": "SMB2/3"}
        elif port == 1521:
            writer.write(_build_oracle_tns_connect())
            await writer.drain()
            reply = await _read_banner(reader, 0.9)
            ver = _parse_oracle_tns_version(reply)
            if ver:
                return {"service": "Oracle", "version": ver, "detail": f"TNS Listener {ver}", "protocol": "TNS"}
        elif port == 5432:
            writer.write(_PG_SSL_REQUEST)
            await writer.drain()
            reply = await _read_banner(reader, 0.8)
            if reply in (b"S", b"N"):
                tls_note = "支持 TLS（版本需认证后获取）" if reply == b"S" else "明文监听（版本需认证后获取）"
                return {"service": "PostgreSQL", "version": "", "detail": tls_note, "protocol": "PostgreSQL"}
        elif port == 9092:
            writer.write(_KAFKA_APIVERSIONS_PROBE)
            await writer.drain()
            reply = await _read_banner(reader, 0.9)
            ver = _parse_kafka_apiversions(reply)
            if ver:
                return {"service": "Kafka", "version": ver, "detail": ver, "protocol": "Kafka"}
        elif port == 8009:
            writer.write(b"\x12\x34\x00\x01\x0a")  # AJP13 CPing
            await writer.drain()
            reply = await _read_banner(reader, 0.8)
            if reply.startswith(b"AB\x00\x01\x09"):
                return {"service": "Tomcat AJP", "version": "", "detail": "AJP13 CPong 正常", "protocol": "AJP13"}

        banner = await _read_banner(reader, 0.9)
        text = banner.decode("utf-8", "ignore")

        if text.startswith("SSH-"):
            parts = text.strip().split("-", 2)
            protocol = f"SSH-{parts[1]}" if len(parts) > 1 else "SSH"
            soft = parts[2] if len(parts) > 2 else text.strip()
            detail = text.strip()[:100]
            if soft.lower().startswith("openssh_"):
                service, _, version = soft.partition("_")
                service = "OpenSSH"
            else:
                service, version = "SSH", soft
        elif (
            port == 3306
            or b"mysql_native_password" in banner
            or b"caching_sha2_password" in banner
            or b"mysql_clear_password" in banner
            or "MariaDB" in text
        ):
            is_mariadb = "MariaDB" in text
            service = "MariaDB" if is_mariadb else "MySQL"
            protocol = "MySQL"
            # MySQL Error Packet（如 IP 未授权）：payload 第 1 字节为 0xFF，不把错误提示当版本号
            if len(banner) > 4 and banner[4] == 0xFF:
                version = ""
                detail = _printable(banner[7:90]) or "访问受限"
            else:
                match = re.match(rb"[\x00-\xff]{4}.{1}([\w.\-]+)\x00", banner, re.S)
                version = match.group(1).decode("utf-8", "ignore") if match else _printable(banner[5:40])
                detail = f"{service} {version}" if version else ""
        elif _is_mysqlx_banner(banner) or port == 33060:
            service = "MySQL-X"
            protocol = "MySQL-X"
            version = ""
            detail = "MySQL 8.0 X Protocol 插件端口"
        elif text.startswith("220") and "VMware" in text:
            service, version, protocol = "VMware Auth Daemon", _printable(banner, 60), "VMware"
        elif (mail := _parse_mail_banner(port, text, is_tls=False)) is not None:
            service, version, detail, protocol = mail["service"], mail["version"], mail["detail"], mail["protocol"]
        elif text:
            service = _hint_service(port, "tcp")
            version = _printable(banner, 60)
            detail = version
        else:
            # 非常用端口若服务端等待客户端先发请求（如换了端口的 HTTP/Service Radar），补发轻量只读 HEAD 识别
            try:
                writer.write(
                    f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: ZabbixPortalProbe/1.0\r\n\r\n".encode()
                )
                await writer.drain()
                http_raw = await _read_banner(reader, min(0.8, max(0.35, timeout)))
                http_text = http_raw.decode("iso-8859-1", "ignore")
                if http_text.startswith("HTTP/"):
                    parsed = _parse_http_headers(http_text, port, is_tls=False)
                    service = parsed["service"]
                    version = parsed["version"]
                    detail = parsed["detail"]
                    protocol = parsed["protocol"]
                else:
                    service = _hint_service(port, "tcp")
            except (asyncio.TimeoutError, ConnectionError, OSError):
                service = _hint_service(port, "tcp")
    except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
        service = _hint_service(port, "tcp")
    finally:
        await _close_writer(writer)
    if not service or service == "未知服务":
        service = _hint_service(port, "tcp")
    if not protocol:
        protocol = PROTOCOL_HINTS.get(port, "TCP")
    if not version:
        version = ""
    return {"service": service, "version": version.strip(), "detail": detail.strip(), "protocol": protocol}


async def _fingerprint_tcp(host: str, port: int, timeout: float) -> dict[str, Any]:
    """读取服务指纹：优先协议交互，其次 Banner。protocol=应用层协议，service=具体产品。"""
    if port == ZABBIX_AGENT_PORT:
        agent = await _fingerprint_zabbix_agent(host, timeout)
        if agent:
            return agent
    if port in TLS_PORTS:
        return await _fingerprint_tls(host, port, timeout)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
        return {
            "service": _hint_service(port, "tcp"),
            "version": "",
            "detail": "",
            "protocol": PROTOCOL_HINTS.get(port, "TCP"),
        }
    return await _fingerprint_tcp_stream(host, port, reader, writer, timeout)


async def _tcp_probe(host: str, port: int, timeout: float, sem: asyncio.Semaphore,
                     jitter_ms: float = 0.0, fingerprint: bool = True) -> dict[str, Any] | None:
    """探测单个 TCP 端口；开放时在同一个 Semaphore 内复用连接完成指纹采集，建连次数减半。"""
    async with sem:
        if jitter_ms > 0:
            await asyncio.sleep(random.uniform(0, jitter_ms) / 1000)
        start = asyncio.get_running_loop().time()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            rt_ms = round((asyncio.get_running_loop().time() - start) * 1000, 1)
        except ConnectionRefusedError:
            return {"port": port, "proto": "tcp", "state": "closed", "rt_ms": None}
        except (asyncio.TimeoutError, OSError):
            return None

        base: dict[str, Any] = {"port": port, "proto": "tcp", "state": "open", "rt_ms": rt_ms}
        if not fingerprint:
            await _close_writer(writer)
            return base

        fp_timeout = max(timeout, 1.0)
        if port == ZABBIX_AGENT_PORT:
            await _close_writer(writer)
            agent = await _fingerprint_zabbix_agent(host, fp_timeout)
            if agent:
                base.update(agent)
            else:
                base.update({"service": _hint_service(port, "tcp"), "version": "", "detail": "", "protocol": "Zabbix"})
            return base
        if port in TLS_PORTS:
            await _close_writer(writer)
            base.update(await _fingerprint_tls(host, port, fp_timeout))
            return base

        # 普通 TCP 端口直接复用本次已建立的 socket 抓指纹，减少对目标服务（SSH/MySQL 等）的额外建连
        base.update(await _fingerprint_tcp_stream(host, port, reader, writer, fp_timeout))
        return base


async def _probe_canary_port(host: str, port: int, timeout: float) -> tuple[bool, bool]:
    """金丝雀探针：返回 (connected, got_banner)。"""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return False, False
    try:
        banner = await _read_banner(reader, 0.25)
        return True, bool(banner)
    finally:
        await _close_writer(writer)


async def _detect_proxy_trap(host: str, exclude_ports: set[int], timeout: float) -> dict[str, Any] | None:
    """扫前检测透明代理 / 防火墙 TCP 假握手（Fake-Open）。

    随机挑选 3 个不在探测目标中的高位冷门端口：若全部建连成功且均无任何服务 Banner，
    高度疑似本机 TUN 代理或中间设备伪造 SYN-ACK，直接中止本次扫描避免污染服务表。
    """
    candidates = [p for p in range(CANARY_PORT_RANGE[0], CANARY_PORT_RANGE[1] + 1) if p not in exclude_ports]
    if len(candidates) < CANARY_PROBE_COUNT:
        return None
    canary_ports = sorted(random.sample(candidates, CANARY_PROBE_COUNT))
    results = await asyncio.gather(
        *[_probe_canary_port(host, p, min(timeout, 0.8)) for p in canary_ports]
    )
    if all(connected and not got_banner for connected, got_banner in results):
        ports_text = ",".join(str(p) for p in canary_ports)
        return {
            "canary_ports": canary_ports,
            "reason": (
                f"检测到透明代理或 TCP 假握手拦截（随机冷门高端口 {ports_text} 均建连成功且无服务响应），"
                "已中止本次扫描以避免污染服务清单"
            ),
        }
    return None


def _detect_fake_open_storm(ip: str, tcp_ports: list[int], services: list[dict[str, Any]]) -> str | None:
    """扫后兜底熔断：非回环主机若单次暴增大量无指纹开放端口，疑似假开放风暴。"""
    if _is_loopback(ip) or len(tcp_ports) < 20:
        return None
    open_tcp = [s for s in services if s.get("proto") == "tcp" and s.get("state") == "open"]
    if len(open_tcp) < FAKE_OPEN_THRESHOLD:
        return None
    no_fp = sum(
        1 for s in open_tcp
        if not (s.get("version") or "").strip()
        and not (s.get("detail") or "").strip()
        and not s.get("agent")
    )
    if no_fp / len(open_tcp) >= FAKE_OPEN_NO_FP_RATIO:
        return (
            f"疑似透明代理或安全设备假响应（开放 TCP 端口达 {len(open_tcp)} 个，"
            f"其中 {no_fp} 个无任何服务指纹），已中止写入以避免污染服务清单"
        )
    return None


def _dns_query(name: str, qtype: int = 16, qclass: int = 1) -> bytes:
    tid = b"\x12\x34"
    flags = b"\x01\x00"
    header = tid + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00"
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + question + struct.pack("!HH", qtype, qclass)


def _parse_dns_txt_answer(data: bytes) -> str:
    """解析 DNS TXT 响应中的第一条可读文本记录（如 CHAOS version.bind）。"""
    if len(data) < 12:
        return ""
    qdcount, ancount = struct.unpack("!HH", data[4:8])
    if ancount < 1:
        return ""
    pos = 12
    # 跳过 Question 段
    for _ in range(qdcount):
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0:
                pos += 2
                break
            pos += 1 + ln
        pos += 4
    # 解析 Answer 段中的 TXT 记录
    for _ in range(ancount):
        if pos >= len(data):
            break
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0:
                pos += 2
                break
            pos += 1 + ln
        if pos + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 16 and len(rdata) >= 2:
            txt_len = rdata[0]
            txt = rdata[1:1 + txt_len].decode("utf-8", "ignore").strip()
            if txt:
                return txt[:80]
    return ""


def _udp_probe_payload(port: int) -> bytes | None:
    if port == 53:
        # version.bind 必须使用 CHAOS 类（qclass=3），否则 BIND/dnsmasq 不会返回版本
        return _dns_query("version.bind", qtype=16, qclass=3)
    if port == 123:
        return b"\x1b" + b"\x00" * 47  # NTP v3 client
    if port == 161:
        # SNMP v2c get sysDescr.0, community public
        return bytes.fromhex("302902010104067075626c6963a01c020401020304020100020100300e300c06082b06010201010100 0500".replace(" ", ""))
    if port == 1900:
        return (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')
    if port == 5353:
        return _dns_query("_services._dns-sd._udp.local", 12)
    return b"\r\n"


def _ber_tlv(data: bytes, offset: int = 0):
    """最小 BER 解析：返回 (tag, value, next_offset)。"""
    if offset + 2 > len(data):
        raise ValueError("ber eof")
    tag = data[offset]
    length = data[offset + 1]
    cursor = offset + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[cursor:cursor + count], "big")
        cursor += count
    value = data[cursor:cursor + length]
    return tag, value, cursor + length


def _snmp_sysdescr(data: bytes) -> str:
    try:
        tag, message, _ = _ber_tlv(data, 0)
        if tag != 0x30:
            return ""
        _t, _v, cursor = _ber_tlv(message, 0)          # version
        _t, _v, cursor = _ber_tlv(message, cursor)     # community
        _t, pdu, _ = _ber_tlv(message, cursor)         # get-response
        _t, _v, pcur = _ber_tlv(pdu, 0)                # request id
        _t, _v, pcur = _ber_tlv(pdu, pcur)             # error status
        _t, _v, pcur = _ber_tlv(pdu, pcur)             # error index
        _t, varbinds, _ = _ber_tlv(pdu, pcur)
        _t, varbind, _ = _ber_tlv(varbinds, 0)
        _t, _oid, vcur = _ber_tlv(varbind, 0)
        vtag, value, _ = _ber_tlv(varbind, vcur)
        if vtag in (0x04, 0x0C):
            return value.decode("utf-8", "ignore").strip()
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _parse_udp_reply(port: int, data: bytes) -> dict[str, str]:
    detail = ""
    service = _hint_service(port, "udp")
    version = ""
    protocol = "UDP"
    try:
        if port == 53:
            service, protocol = "DNS", "DNS"
            version = _parse_dns_txt_answer(data)
            if not version:
                text = data.decode("latin-1", "ignore")
                chunk = re.findall(r"[\x20-\x7e]{8,}", text)
                version = next((c.strip() for c in chunk if "version" in c.lower() or "bind" in c.lower()), "")
            if not version:
                version = "DNS 响应正常"
        elif port == 161:
            service, protocol = "SNMP", "SNMPv2c"
            version = _snmp_sysdescr(data) or "SNMP 响应正常"
        elif port == 123:
            service = "NTP"
            if len(data) >= 12:
                protocol = f"NTPv{(data[0] >> 3) & 0x7}"
                version = f"NTP v{(data[0] >> 3) & 0x7} / stratum {data[1]}"
        elif port == 1900:
            service, protocol = "SSDP", "SSDP"
            text = data.decode("latin-1", "ignore")
            server = re.search(r"Server:\s*(.+)", text, re.I)
            version = server.group(1).strip()[:60] if server else "UPnP"
        elif port == 5353:
            service, protocol = "mDNS", "mDNS"
            version = "mDNS 响应"
    except Exception:
        pass
    return {"service": service or "未知服务", "version": version, "detail": detail, "protocol": protocol}


async def _udp_probe(host: str, port: int, timeout: float, sem: asyncio.Semaphore,
                     jitter_ms: float = 0.0) -> dict[str, Any] | None:
    async with sem:
        if jitter_ms > 0:
            await asyncio.sleep(random.uniform(0, jitter_ms) / 1000)
        return await _udp_probe_inner(host, port, timeout)


async def _udp_probe_inner(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    loop = asyncio.get_running_loop()
    try:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.connect((host, port))
        payload = _udp_probe_payload(port)
        start = loop.time()
        await loop.sock_sendall(sock, payload)
        data = await asyncio.wait_for(loop.sock_recv(sock, 2048), timeout=timeout)
        rt_ms = round((loop.time() - start) * 1000, 1)
        sock.close()
        fingerprint = _parse_udp_reply(port, data)
        return {"port": port, "proto": "udp", "state": "open", "rt_ms": rt_ms, **fingerprint}
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        try:
            sock.close()  # type: ignore[name-defined]
        except Exception:
            pass
        return None


WEAK_UDP = {137, 138, 514, 1900, 5353, 4500, 500}
EPHEMERAL_PORT_START = 49152


def _parse_proc_net(text: str, ipv6: bool = False, states: set[str] | None = None) -> dict[int, set[str]]:
    """解析 Linux ``/proc/net/{tcp,tcp6,udp,udp6}`` 中的监听端口与绑定地址。"""
    wanted = states or {"0A"}
    result: dict[int, set[str]] = {}
    lines = (text or "").splitlines()
    if not lines or "local_address" not in lines[0]:
        return result
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3].upper() not in wanted:
            continue
        if ":" not in parts[1]:
            continue
        ip_hex, port_hex = parts[1].split(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if not 1 <= port <= 65535:
            continue
        try:
            if not ipv6:
                addr = socket.inet_ntoa(struct.pack("<L", int(ip_hex, 16)))
            else:
                raw = bytes.fromhex(ip_hex)
                if len(raw) != 16:
                    continue
                swapped = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                addr = socket.inet_ntop(socket.AF_INET6, swapped)
        except (ValueError, OSError, struct.error):
            continue
        result.setdefault(port, set()).add(addr)
    return result


def _is_loopback_only(addrs: list[str]) -> bool:
    return bool(addrs) and all(_is_loopback(a) for a in addrs)


def _parse_proc_net_or_json(text: str, ipv6: bool = False, states: set[str] | None = None) -> dict[int, set[str]]:
    """同时兼容原始 ``/proc/net/*`` 文本与 Zabbix 预处理生成的 ``[{"port":80,"bind":"0.0.0.0"}]`` JSON。"""
    s = (text or "").strip()
    if not s:
        return {}
    if s.startswith("["):
        try:
            items = json.loads(s)
        except (ValueError, TypeError):
            return {}
        if not isinstance(items, list):
            return {}
        result: dict[int, set[str]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
            bind = str(item.get("bind") or ("::" if ipv6 else "0.0.0.0")).strip()
            result.setdefault(port, set()).add(bind)
        return result
    return _parse_proc_net(s, ipv6=ipv6, states=states)


def parse_proc_net_inventory(
    tcp4: str = "",
    tcp6: str = "",
    udp4: str = "",
    udp6: str = "",
) -> dict[str, dict[int, list[str]]]:
    """解析 Linux ``/proc/net/{tcp,tcp6,udp,udp6}`` 原文或 Zabbix 预处理 JSON 为统一端口清单。

    同时供被动 Agent 直连零扫与 Zabbix 原生模板上报复用。
    """
    tcp_map: dict[int, set[str]] = {}
    if isinstance(tcp4, str) and tcp4:
        for port, addrs in _parse_proc_net_or_json(tcp4, ipv6=False, states={"0A"}).items():
            tcp_map.setdefault(port, set()).update(addrs)
    if isinstance(tcp6, str) and tcp6:
        for port, addrs in _parse_proc_net_or_json(tcp6, ipv6=True, states={"0A"}).items():
            tcp_map.setdefault(port, set()).update(addrs)

    udp_map: dict[int, set[str]] = {}
    if isinstance(udp4, str) and udp4:
        for port, addrs in _parse_proc_net_or_json(udp4, ipv6=False, states={"07"}).items():
            udp_map.setdefault(port, set()).update(addrs)
    if isinstance(udp6, str) and udp6:
        for port, addrs in _parse_proc_net_or_json(udp6, ipv6=True, states={"07"}).items():
            udp_map.setdefault(port, set()).update(addrs)

    return {
        "tcp": {p: sorted(addrs) for p, addrs in sorted(tcp_map.items())},
        "udp": {p: sorted(addrs) for p, addrs in sorted(udp_map.items())},
    }


_RPM_ARCH_TAIL_RE = re.compile(
    r"\.(?:x86_64|aarch64|noarch|i686|i386|armv7hl|loongarch64|riscv64|ppc64le|s390x)$",
    re.I,
)
_RPM_PKG_RE = re.compile(r"^([a-z0-9][a-z0-9.+_-]*?)-((?:\d+:)?\d[a-z0-9._:+~-]*)$", re.I)


def _strip_pkg_version(raw: str) -> str:
    """去掉包管理器 epoch 前缀（如 1:9.6p1-...）与 rpm 末尾架构后缀。"""
    text = (raw or "").strip()
    if not text:
        return ""
    text = _RPM_ARCH_TAIL_RE.sub("", text)
    if ":" in text:
        head, tail = text.split(":", 1)
        if head.isdigit() and tail:
            text = tail
    return text.strip()


def parse_zabbix_packages(raw_json: str = "", raw_text: str = "") -> dict[str, str]:
    """解析 Zabbix 原生 ``system.sw.packages.get`` (6.4/7.0 JSON) 或 ``system.sw.packages`` (6.0/7.0 文本)。

    返回 ``{小写包名: 清洗后版本号}``；同时存在时优先保留结构化 JSON 结果。
    """
    pkgs: dict[str, str] = {}

    if raw_json and raw_json.strip():
        try:
            data = json.loads(raw_json)
            if isinstance(data, list):
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or "").strip().lower()
                    ver = _strip_pkg_version(str(item.get("version") or ""))
                    if name and ver and name not in pkgs:
                        pkgs[name] = ver
        except (ValueError, TypeError):
            pass

    if raw_text and raw_text.strip():
        for line in raw_text.splitlines():
            line = line.strip()
            if not line:
                continue
            mgr = ""
            m_mgr = re.match(r"^\[([a-z0-9_-]+)\]\s*(.*)$", line, re.I)
            if m_mgr:
                mgr = m_mgr.group(1).lower()
                line = m_mgr.group(2).strip()
            if not line:
                continue
            for token in line.split(","):
                entry = token.strip()
                if not entry:
                    continue
                name = ""
                ver = ""
                if " " in entry and mgr in ("dpkg", "pacman", "apk", ""):
                    parts = entry.split()
                    if len(parts) >= 2 and re.match(r"^(?:\d+:)?\d", parts[1]):
                        name = parts[0].split(":", 1)[0].lower()
                        ver = _strip_pkg_version(parts[1])
                if not name and mgr != "dpkg":
                    cleaned = _RPM_ARCH_TAIL_RE.sub("", entry)
                    m_rpm = _RPM_PKG_RE.match(cleaned)
                    if m_rpm:
                        name = m_rpm.group(1).lower()
                        ver = _strip_pkg_version(m_rpm.group(2))
                if name and ver and not pkgs.get(name):
                    pkgs[name] = ver
                elif not name and re.fullmatch(r"[a-z0-9][a-z0-9.+_-]*(?::[a-z0-9_-]+)?", entry, re.I):
                    # Zabbix 6.0/7.0 的 dpkg system.sw.packages 默认仅返回包名（无版本号），仍记录包存在用于识别服务类型
                    bare = entry.split(":", 1)[0].lower()
                    pkgs.setdefault(bare, "")

    return pkgs


# (proto, port) -> 候选规则列表: (包名前缀或精确名集合, 标准化服务名, 协议名)
_PORT_PKG_RULES: dict[tuple[str, int], tuple[tuple[tuple[str, ...], str, str], ...]] = {
    ("tcp", 21): (
        (("vsftpd",), "vsftpd", "FTP"),
        (("proftpd", "proftpd-basic", "proftpd-core"), "ProFTPD", "FTP"),
    ),
    ("tcp", 22): (
        (("openssh-server", "openssh"), "OpenSSH", "SSH-2.0"),
    ),
    ("tcp", 25): (
        (("postfix",), "Postfix", "SMTP"),
        (("exim4", "exim4-daemon-light", "exim4-daemon-heavy", "exim"), "Exim", "SMTP"),
        (("sendmail",), "Sendmail", "SMTP"),
    ),
    ("tcp", 53): (
        (("bind9", "bind"), "BIND", "DNS"),
        (("dnsmasq",), "dnsmasq", "DNS"),
        (("unbound",), "Unbound", "DNS"),
    ),
    ("udp", 53): (
        (("bind9", "bind"), "BIND", "DNS"),
        (("dnsmasq",), "dnsmasq", "DNS"),
        (("unbound",), "Unbound", "DNS"),
    ),
    ("tcp", 80): (
        (("openresty",), "OpenResty", "HTTP"),
        (("nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras"), "nginx", "HTTP"),
        (("apache2", "httpd"), "Apache httpd", "HTTP"),
        (("haproxy",), "HAProxy", "HTTP"),
        (("caddy",), "Caddy", "HTTP"),
    ),
    ("udp", 123): (
        (("chrony",), "chrony", "NTP"),
        (("ntp", "ntpsec"), "NTP", "NTP"),
    ),
    ("udp", 161): (
        (("snmpd", "net-snmp"), "SNMP", "SNMP"),
    ),
    ("tcp", 443): (
        (("openresty",), "OpenResty", "HTTPS"),
        (("nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras"), "nginx", "HTTPS"),
        (("apache2", "httpd"), "Apache httpd", "HTTPS"),
        (("haproxy",), "HAProxy", "HTTPS"),
        (("caddy",), "Caddy", "HTTPS"),
    ),
    ("tcp", 445): (
        (("samba",), "Samba", "SMB"),
    ),
    ("tcp", 3000): (
        (("grafana", "grafana-enterprise"), "Grafana", "HTTP"),
    ),
    ("tcp", 3306): (
        (("mariadb-server", "mariadb-server-core"), "MariaDB", "MySQL"),
        (("mysql-server", "mysql-community-server", "percona-server-server"), "MySQL", "MySQL"),
    ),
    ("tcp", 5432): (
        (("postgresql", "postgresql-server"), "PostgreSQL", "PostgreSQL"),
    ),
    ("tcp", 5672): (
        (("rabbitmq-server",), "RabbitMQ", "AMQP"),
    ),
    ("tcp", 6379): (
        (("redis-server", "redis"), "Redis", "Redis"),
    ),
    ("tcp", 8080): (
        (("tomcat", "tomcat9", "tomcat10", "tomcat8"), "Apache Tomcat", "HTTP"),
    ),
    ("tcp", 9090): (
        (("prometheus",), "Prometheus", "HTTP"),
    ),
    ("tcp", 9200): (
        (("elasticsearch",), "Elasticsearch", "HTTP"),
    ),
    ("tcp", 10050): (
        (("zabbix-agent2", "zabbix-agent"), "Zabbix Agent", "Zabbix"),
    ),
    ("tcp", 10051): (
        (("zabbix-server-mysql", "zabbix-server-pgsql", "zabbix-proxy-mysql", "zabbix-proxy-pgsql", "zabbix-proxy-sqlite3"), "Zabbix Server", "Zabbix"),
    ),
    ("tcp", 11211): (
        (("memcached",), "Memcached", "Memcached"),
    ),
    ("tcp", 27017): (
        (("mongodb-org-server", "mongodb-server", "mongodb"), "MongoDB", "MongoDB"),
    ),
}


def _match_package_version(packages: dict[str, str], candidates: tuple[str, ...]) -> tuple[bool, str]:
    """精确匹配包名，并兼容带主版本号后缀的发行版包（如 postgresql-16、mysql-server-8.0）。

    返回 ``(是否命中包, 版本号或空串)``；优先命中带版本号的条目。
    """
    matched_no_ver = False
    for cand in candidates:
        if cand in packages:
            if packages[cand]:
                return True, packages[cand]
            matched_no_ver = True
    for cand in candidates:
        prefix = cand + "-"
        for pkg_name, ver in packages.items():
            if pkg_name.startswith(prefix) and re.match(r"^\d", pkg_name[len(prefix):]):
                if ver:
                    return True, ver
                matched_no_ver = True
    return matched_no_ver, ""


def infer_service_from_packages(
    port: int,
    proto: str,
    packages: dict[str, str],
    *,
    agent_version: str = "",
    zbx_server_version: str = "",
) -> tuple[str, str, str] | None:
    """结合端口与 Zabbix 原生软件包清单，为无法直连的单向 Active 主机交叉补全服务名与精确版本。"""
    p = (proto or "tcp").lower()
    if p == "tcp" and port == ZABBIX_AGENT_PORT and agent_version:
        return ("Zabbix Agent", agent_version.strip(), "Zabbix")
    if p == "tcp" and port == 10051 and zbx_server_version:
        return ("Zabbix Server", zbx_server_version.strip(), "Zabbix")
    if not packages:
        return None
    rules = _PORT_PKG_RULES.get((p, int(port)))
    if not rules:
        return None
    fallback: tuple[str, str, str] | None = None
    for candidates, svc_name, svc_proto in rules:
        found, ver = _match_package_version(packages, candidates)
        if found and ver:
            return (svc_name, ver, svc_proto)
        if found and fallback is None:
            fallback = (svc_name, "", svc_proto)
    return fallback


async def _agent_proc_inventory(host: str, timeout: float = 2.0) -> dict[str, dict[int, list[str]]] | None:
    """利用原生 Zabbix Agent 只读 key（``vfs.file.contents[/proc/net/*]``）零扫发现监听端口。

    不改动客户机任何配置；兼容 Zabbix 5.x/6.x/7.0 Linux Agent。
    目标不是 Linux、Agent 为主动模式、或 10050 不可达时返回 None，由调用方自动回退网络扫描。
    """
    per_timeout = max(1.0, min(timeout, 2.5))
    proto = "v7"
    t4 = await _zbx_agent_key_v7(host, "vfs.file.contents[/proc/net/tcp]", per_timeout)
    if not t4 or "local_address" not in t4:
        legacy_t4 = await _zbx_agent_key_legacy(host, "vfs.file.contents[/proc/net/tcp]", per_timeout)
        if legacy_t4 and "local_address" in legacy_t4:
            t4 = legacy_t4
            proto = "legacy"
        else:
            return None

    t6, u4, u6 = await asyncio.gather(
        _zbx_agent_key(host, "vfs.file.contents[/proc/net/tcp6]", per_timeout, protocol=proto),
        _zbx_agent_key(host, "vfs.file.contents[/proc/net/udp]", per_timeout, protocol=proto),
        _zbx_agent_key(host, "vfs.file.contents[/proc/net/udp6]", per_timeout, protocol=proto),
        return_exceptions=True,
    )
    return parse_proc_net_inventory(
        tcp4=t4,
        tcp6=t6 if isinstance(t6, str) else "",
        udp4=u4 if isinstance(u4, str) else "",
        udp6=u6 if isinstance(u6, str) else "",
    )


_KNOWN_ARCHS = (
    "x86_64", "aarch64", "arm64", "loongarch64", "riscv64", "ppc64le", "s390x", "armv7l", "i686", "i386", "amd64",
)


def parse_uname_info(raw: str) -> dict[str, str]:
    """从 ``uname -a``（Zabbix ``system.uname``）提取内核名、内核版本与 CPU 架构。"""
    text = (raw or "").strip()
    if not text:
        return {"uname": "", "kernel_name": "", "kernel_release": "", "arch": ""}
    parts = text.split()
    kernel_name = parts[0] if parts else ""
    kernel_release = ""
    if kernel_name.lower() in ("linux", "freebsd", "darwin", "sunos", "aix") and len(parts) >= 3:
        kernel_release = parts[2]
    elif kernel_name.lower() == "windows":
        m = re.search(r"\b(\d+\.\d+\.\d+(?:\.\d+)?)\b", text)
        if m:
            kernel_release = m.group(1)
    arch = ""
    for token in reversed(parts):
        low = token.lower().strip("(),")
        if low in _KNOWN_ARCHS:
            arch = "x86_64" if low == "amd64" else ("aarch64" if low == "arm64" else low)
            break
    return {
        "uname": text,
        "kernel_name": kernel_name,
        "kernel_release": kernel_release,
        "arch": arch,
    }


def parse_os_release(raw: str) -> dict[str, Any]:
    """解析 ``/etc/os-release`` 原文或 Zabbix 预处理 JSON 对象为结构化发行版字段。"""
    text = (raw or "").strip()
    kv: dict[str, str] = {}
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                kv = {str(k).strip(): str(v).strip() for k, v in obj.items() if str(k).strip()}
        except (ValueError, TypeError):
            kv = {}
    if text and not kv:
        for line in text.splitlines():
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
    return {
        "name": kv.get("NAME", ""),
        "pretty_name": kv.get("PRETTY_NAME", ""),
        "id": kv.get("ID", ""),
        "id_like": kv.get("ID_LIKE", ""),
        "version_id": kv.get("VERSION_ID", ""),
        "version": kv.get("VERSION", ""),
        "codename": kv.get("VERSION_CODENAME", "") or kv.get("UBUNTU_CODENAME", ""),
        "os_release": kv,
        "os_release_raw": text,
    }


async def collect_host_os_info(host: str, timeout: float = 2.0) -> dict[str, Any] | None:
    """零侵入通过原生 Zabbix Agent 并发采集主机 ``uname -a``、``/etc/os-release`` 与架构。"""
    uname_raw, os_rel_raw, sw_os_name, sw_arch = await asyncio.gather(
        _zbx_agent_key(host, "system.uname", timeout),
        _zbx_agent_key(host, "vfs.file.contents[/etc/os-release]", timeout),
        _zbx_agent_key(host, "system.sw.os[name]", timeout),
        _zbx_agent_key(host, "system.sw.arch", timeout),
    )
    # 过滤 Zabbix Agent 不支持/权限错误串
    def _clean(val: str) -> str:
        s = (val or "").strip()
        if not s or s.startswith("ZBX_NOTSUPPORTED"):
            return ""
        return s

    uname_raw = _clean(uname_raw)
    os_rel_raw = _clean(os_rel_raw)
    sw_os_name = _clean(sw_os_name)
    sw_arch = _clean(sw_arch)

    if not os_rel_raw and uname_raw.startswith("Linux"):
        # 兼容老旧 CentOS 6 / RHEL 6 等没有 /etc/os-release 的系统
        rh = _clean(await _zbx_agent_key(host, "vfs.file.contents[/etc/redhat-release]", timeout))
        if rh:
            os_rel_raw = f'PRETTY_NAME="{rh}"'

    if not any((uname_raw, os_rel_raw, sw_os_name, sw_arch)):
        return None

    u = parse_uname_info(uname_raw)
    o = parse_os_release(os_rel_raw)
    if not u["arch"] and sw_arch:
        u["arch"] = sw_arch
    if not o["pretty_name"] and sw_os_name:
        o["pretty_name"] = sw_os_name
    if not o["name"] and sw_os_name:
        o["name"] = sw_os_name.split()[0]
    return {
        **u,
        **o,
        "source": "agent",
    }


async def scan_host(ip: str, ports: list[int], protos: list[str], timeout: float = 1.0,
                    udp_timeout: float = 1.2, concurrency: int = 48,
                    jitter_ms: float = 0.0, agent_host: str | None = None,
                    detect_proxy: bool = True, restrict_udp: bool = True,
                    use_agent_discovery: bool = False,
                    agent_discovery_host: str | None = None,
                    blacklist: set[int] | None = None) -> dict[str, Any]:
    """返回 {reachable, services:[{port,proto,state,rt_ms,service,version,detail}], aborted?, discovery?}

    ``agent_host`` 为可选增强 ``biz.ports.info`` 地址；为空时不调用自定义端口脚本。
    ``use_agent_discovery`` 为 True 时，优先通过原生 Zabbix Agent 只读 ``/proc/net/*``
    零扫发现监听端口，再仅对真实监听的端口做精准指纹；不可用时自动无缝回退网络扫描。
    ``detect_proxy`` 为 True 且目标非回环时，扫前执行金丝雀探针并在扫后执行假开放风暴熔断。
    ``restrict_udp`` 为 True 时，UDP 仅探测 ``UDP_PROBED_PORTS``（具备协议探针的端口）。
    """
    black = set(blacklist or ())
    explicit_ports = set(ports)
    sem = asyncio.Semaphore(max(4, min(256, int(concurrency))))
    services: list[dict[str, Any]] = []
    discovery = "network"
    reachable = False

    inventory = None
    os_info = None
    if use_agent_discovery and (agent_discovery_host or ip):
        target_agent = agent_discovery_host or ip
        inventory, os_info = await asyncio.gather(
            _agent_proc_inventory(target_agent, timeout=max(timeout, 1.5)),
            collect_host_os_info(target_agent, timeout=max(timeout, 2.0)),
        )

    if inventory is not None:
        discovery = "agent_proc"
        reachable = True
        target_is_loopback = _is_loopback(ip)

        if "tcp" in protos:
            probe_ports: list[int] = []
            addr_by_port: dict[int, list[str]] = {}
            for port, addrs in inventory["tcp"].items():
                if port in black:
                    continue
                if port >= EPHEMERAL_PORT_START and port not in explicit_ports:
                    continue
                addr_by_port[port] = addrs
                if _is_loopback_only(addrs) and (not target_is_loopback or ip not in addrs):
                    # 仅绑定回环且未绑定在目标探测 IP 上（例如 127.0.0.53），免发无效探测
                    services.append({
                        "port": port,
                        "proto": "tcp",
                        "state": "open",
                        "rt_ms": None,
                        "service": _hint_service(port, "tcp"),
                        "version": f"仅本机监听 ({addrs[0]})",
                        "detail": f"Agent 发现：仅本机回环监听 {', '.join(addrs)}",
                        "protocol": PROTOCOL_HINTS.get(port, "TCP"),
                    })
                else:
                    probe_ports.append(port)

            tcp_results = await asyncio.gather(
                *[_tcp_probe(ip, p, timeout, sem, jitter_ms, fingerprint=True) for p in probe_ports]
            ) if probe_ports else []

            # 若默认探测 IP（如 127.0.0.1 或管理网卡）连不上，但 Agent 发现服务实际绑定了具体业务网卡 IP
            # （例如生产环境禁写 0.0.0.0，服务仅绑 10.0.0.10:8088），自动回退试连其实际绑定 IP。
            retry_jobs: list[tuple[int, int, str]] = []
            for idx, (port, result) in enumerate(zip(probe_ports, tcp_results)):
                if result and result.get("state") == "open":
                    continue
                addrs = addr_by_port.get(port, [])
                alt_ip = next(
                    (
                        a for a in addrs
                        if a and a != ip and a not in ("0.0.0.0", "::", "*") and not _is_loopback(a)
                    ),
                    None,
                )
                if alt_ip:
                    retry_jobs.append((idx, port, alt_ip))
            if retry_jobs:
                retry_results = await asyncio.gather(
                    *[_tcp_probe(alt_ip, p, timeout, sem, jitter_ms, fingerprint=True) for _i, p, alt_ip in retry_jobs]
                )
                tcp_results = list(tcp_results)
                for (idx, _p, _alt), r_res in zip(retry_jobs, retry_results):
                    if r_res and r_res.get("state") == "open":
                        tcp_results[idx] = r_res

            for port, result in zip(probe_ports, tcp_results):
                addrs = addr_by_port.get(port, [])
                if result and result.get("state") == "open":
                    services.append(result)
                else:
                    # 内核确实在非回环地址 LISTEN，但外部网络未放行（如安全组/防火墙隔离）
                    services.append({
                        "port": port,
                        "proto": "tcp",
                        "state": "open",
                        "rt_ms": None,
                        "service": _hint_service(port, "tcp"),
                        "version": "本机监听（外部不可达）",
                        "detail": f"Agent 发现监听 {', '.join(addrs)}，当前网络不可直连（可能受安全组/防火墙限制）",
                        "protocol": PROTOCOL_HINTS.get(port, "TCP"),
                    })

        if "udp" in protos:
            udp_candidates = []
            for port, addrs in inventory["udp"].items():
                if port in black:
                    continue
                if restrict_udp and port not in UDP_PROBED_PORTS:
                    continue
                if not target_is_loopback and _is_loopback_only(addrs):
                    continue
                udp_candidates.append(port)
            if udp_candidates:
                udp_sem = asyncio.Semaphore(min(120, max(4, int(concurrency))))
                udp_results = await asyncio.gather(
                    *[_udp_probe(ip, p, udp_timeout, udp_sem, jitter_ms) for p in udp_candidates]
                )
                for result in udp_results:
                    if result:
                        services.append(result)
    else:
        tcp_ports = ports if "tcp" in protos else []
        raw_udp_ports = ports if "udp" in protos else []
        udp_ports = [p for p in raw_udp_ports if p in UDP_PROBED_PORTS] if restrict_udp else raw_udp_ports

        if detect_proxy and tcp_ports and len(tcp_ports) >= 10 and not _is_loopback(ip):
            trap = await _detect_proxy_trap(ip, set(tcp_ports), timeout)
            if trap:
                return {
                    "reachable": False,
                    "aborted": True,
                    "abort_reason": trap["reason"],
                    "canary_ports": trap["canary_ports"],
                    "discovery": discovery,
                    "services": [],
                }

        tcp_results = await asyncio.gather(
            *[_tcp_probe(ip, p, timeout, sem, jitter_ms, fingerprint=True) for p in tcp_ports]
        ) if tcp_ports else []
        reachable = any(r and r["state"] == "open" for r in tcp_results)
        refused = False
        for result in tcp_results:
            if not result:
                continue
            if result["state"] == "closed":
                refused = True
                services.append({**result, "service": "", "version": "", "detail": ""})
            else:
                services.append(result)

        if not reachable and refused:
            reachable = True

        if detect_proxy:
            storm_reason = _detect_fake_open_storm(ip, tcp_ports, services)
            if storm_reason:
                return {
                    "reachable": False,
                    "aborted": True,
                    "abort_reason": storm_reason,
                    "discovery": discovery,
                    "services": [],
                }

        if udp_ports:
            udp_sem = asyncio.Semaphore(min(120, max(4, int(concurrency))))
            udp_results = await asyncio.gather(
                *[_udp_probe(ip, p, udp_timeout, udp_sem, jitter_ms) for p in udp_ports]
            )
            for result in udp_results:
                if result:
                    services.append(result)
                    reachable = True

    # 可选增强：仅显式开启 agent_enrich 时才读取 biz.ports.info 补进程/包/版本。
    if agent_host and any(s.get("state") == "open" for s in services):
        agent_ports = await _agent_ports(agent_host, timeout=max(1.0, min(timeout, 1.5)))
        if agent_ports:
            _merge_agent_services(services, agent_ports)

    for svc in services:
        if not svc.get("service"):
            svc["service"] = _hint_service(svc["port"], svc["proto"])
        if not svc.get("protocol"):
            svc["protocol"] = "TCP" if svc["proto"] == "tcp" else "UDP"
    return {"reachable": reachable, "aborted": False, "discovery": discovery, "services": services, "os_info": os_info}


def classify_status(state: str, rt_ms: float | None, warn_rt: float, previously_open: bool) -> str:
    if state == "open":
        if rt_ms is not None and rt_ms > warn_rt:
            return "warning"
        return "normal"
    if previously_open:
        return "abnormal"
    return "closed"


def is_system_port(port: int, system_ports: set[int], service: str = "") -> bool:
    return port in system_ports
