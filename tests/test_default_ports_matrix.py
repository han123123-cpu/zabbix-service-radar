"""精选 46 端口协议指纹与版本提取仿真测试矩阵。

使用标准协议响应帧（真实网络字节序）对扫描器的只读探针做端到端校验，
不依赖外部网络，确保生产常见服务均能准确识别产品、协议与版本。
"""
from __future__ import annotations

import asyncio
import json
import struct

from backend import config, scanner


class _SeqStream:
    """按字节流模拟真实 asyncio.StreamReader/Writer（支持分片 read(n) 与多轮交互）。"""

    def __init__(self, replies: list[bytes]) -> None:
        self._replies = list(replies)
        self._buf = bytearray()
        self.sent: list[bytes] = []

    def write(self, data: bytes) -> None:
        self.sent.append(data)

    async def drain(self) -> None:
        pass

    async def read(self, n: int = -1) -> bytes:
        if not self._buf and self._replies:
            self._buf.extend(self._replies.pop(0))
        if not self._buf:
            return b""
        if n < 0 or n >= len(self._buf):
            out = bytes(self._buf)
            self._buf.clear()
            return out
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _mongo_reply(fields: list[tuple[str, object]], resp_to: int = 1) -> bytes:
    doc = scanner._bson_doc(fields)
    payload = struct.pack("<I", 0) + b"\x00" + doc
    header = struct.pack("<iiii", 16 + len(payload), 99, resp_to, 2013)
    return header + payload


def test_default_port_spec_count_and_coverage() -> None:
    ports = scanner.parse_ports(config.DEFAULT_PORT_SPEC)
    assert len(ports) == 46
    for p in (21, 22, 25, 53, 80, 443, 445, 1433, 1521, 2181, 3000, 3306, 5432, 5672, 6379, 6443, 8086, 9090, 9092, 9200, 10050, 10051, 11211, 27017):
        assert p in ports


def test_dns_chaos_version_bind_probe_and_parser() -> None:
    query = scanner._udp_probe_payload(53)
    assert query is not None
    # 末尾 4 字节应为 QTYPE=16(TXT), QCLASS=3(CHAOS)
    assert struct.unpack("!HH", query[-4:]) == (16, 3)

    # 构造真实 DNS CHAOS TXT 响应：9.18.28-0ubuntu0.24.04.1-Ubuntu
    ver = b"9.18.28-0ubuntu0.24.04.1-Ubuntu"
    qname = b"\x07version\x04bind\x00"
    header = b"\x12\x34\x85\x00\x00\x01\x00\x01\x00\x00\x00\x00"
    question = qname + struct.pack("!HH", 16, 3)
    rdata = bytes([len(ver)]) + ver
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 3, 0, len(rdata)) + rdata
    parsed = scanner._parse_udp_reply(53, header + question + answer)
    assert parsed["service"] == "DNS"
    assert parsed["version"] == "9.18.28-0ubuntu0.24.04.1-Ubuntu"


def test_mongodb_unauth_and_auth_fallback() -> None:
    # 无认证：buildInfo 直接返回精确版本
    s1 = _SeqStream([_mongo_reply([("version", "7.0.12"), ("ok", 1)], resp_to=1)])
    fp1 = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 27017, s1, s1, 1.0))
    assert fp1["service"] == "MongoDB"
    assert fp1["protocol"] == "MongoDB"
    assert fp1["version"] == "7.0.12"

    # 开启认证：buildInfo 返回 Unauthorized，自动回退 hello 拿 wireVersion -> 7.0 (需认证)
    s2 = _SeqStream([
        _mongo_reply([("ok", 0), ("code", 13), ("errmsg", "Unauthorized")], resp_to=1),
        _mongo_reply([("maxWireVersion", 21), ("ok", 1)], resp_to=2),
    ])
    fp2 = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 27017, s2, s2, 1.0))
    assert fp2["service"] == "MongoDB"
    assert fp2["version"] == "7.0 (需认证)"


def test_zookeeper_stat_version() -> None:
    reply = (
        b"Zookeeper version: 3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on 2024-02-12\n"
        b"Latency min/avg/max: 0/0/1\nMode: standalone\n"
    )
    s = _SeqStream([reply])
    fp = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 2181, s, s, 1.0))
    assert s.sent == [b"stat"]
    assert fp["service"] == "ZooKeeper"
    assert fp["protocol"] == "ZooKeeper"
    assert fp["version"].startswith("3.8.4")


def test_influxdb_grafana_prometheus_http_probes() -> None:
    # 8086 InfluxDB /ping 响应头
    inf_raw = b"HTTP/1.1 204 No Content\r\nX-Influxdb-Build: OSS\r\nX-Influxdb-Version: v2.7.6\r\nContent-Length: 0\r\n\r\n"
    s_inf = _SeqStream([inf_raw])
    fp_inf = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 8086, s_inf, s_inf, 1.0))
    assert fp_inf["service"] == "InfluxDB"
    assert fp_inf["version"] == "2.7.6"

    # 3000 Grafana /api/health JSON
    g_body = json.dumps({"commit": "abc123", "database": "ok", "version": "10.4.2"}).encode()
    g_raw = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(g_body)}\r\n\r\n".encode() + g_body
    s_g = _SeqStream([g_raw])
    fp_g = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 3000, s_g, s_g, 1.0))
    assert fp_g["service"] == "Grafana"
    assert fp_g["version"] == "10.4.2"

    # 3000 上运行普通 Node/Express 服务时不误判成 Grafana
    n_raw = b"HTTP/1.1 404 Not Found\r\nX-Powered-By: Express\r\nContent-Length: 9\r\n\r\nNot Found"
    s_n = _SeqStream([n_raw])
    fp_n = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 3000, s_n, s_n, 1.0))
    assert fp_n["service"] == "Express"

    # 9090 Prometheus /api/v1/status/buildinfo JSON
    p_body = json.dumps({"status": "success", "data": {"version": "2.53.0", "goVersion": "go1.22.4"}}).encode()
    p_raw = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(p_body)}\r\n\r\n".encode() + p_body
    s_p = _SeqStream([p_raw])
    fp_p = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 9090, s_p, s_p, 1.0))
    assert fp_p["service"] == "Prometheus"
    assert fp_p["version"] == "2.53.0"


def test_smb_oracle_postgresql_kafka_ajp_probes() -> None:
    # 445 SMB2/3 Negotiate -> SMB 3.1.1 (0x0311)
    smb_reply = struct.pack(">I", 72) + b"\xfeSMB" + b"\x00" * 64 + struct.pack("<H", 0x0311) + b"\x00" * 2
    s_smb = _SeqStream([smb_reply])
    fp_smb = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 445, s_smb, s_smb, 1.0))
    assert fp_smb["service"] == "SMB"
    assert fp_smb["version"] == "SMB 3.1.1"

    # 1521 Oracle TNS Refuse 带 VSNNUM=318767104 (19.0.0.0.0)
    tns_body = b"(DESCRIPTION=(ERR=12514)(VSNNUM=318767104)(ERROR_STACK=(ERROR=(CODE=12514))))"
    tns_reply = struct.pack(">HHBBH", 8 + len(tns_body), 0, 4, 0, 0) + tns_body
    s_ora = _SeqStream([tns_reply])
    fp_ora = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 1521, s_ora, s_ora, 1.0))
    assert fp_ora["service"] == "Oracle"
    assert fp_ora["version"] == "19.0.0.0.0"

    # 5432 PostgreSQL SSLRequest -> 'S'
    s_pg = _SeqStream([b"S"])
    fp_pg = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 5432, s_pg, s_pg, 1.0))
    assert fp_pg["service"] == "PostgreSQL"
    assert fp_pg["protocol"] == "PostgreSQL"
    assert "TLS" in fp_pg["detail"]

    # 9092 Kafka ApiVersionsResponse -> 42 APIs
    kafka_reply = struct.pack(">IIHI", 30, 1, 0, 42) + b"\x00" * 20
    s_kf = _SeqStream([kafka_reply])
    fp_kf = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 9092, s_kf, s_kf, 1.0))
    assert fp_kf["service"] == "Kafka"
    assert fp_kf["version"] == "Kafka Protocol (42 APIs)"

    # 8009 Tomcat AJP13 CPing -> CPong
    s_ajp = _SeqStream([b"AB\x00\x01\x09"])
    fp_ajp = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 8009, s_ajp, s_ajp, 1.0))
    assert fp_ajp["service"] == "Tomcat AJP"
    assert fp_ajp["protocol"] == "AJP13"


def test_mail_and_ftp_banners() -> None:
    s_ftp = _SeqStream([b"220 (vsFTPd 3.0.5)\r\n"])
    fp_ftp = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 21, s_ftp, s_ftp, 1.0))
    assert fp_ftp["service"] == "vsFTPd"
    assert fp_ftp["version"] == "3.0.5"

    s_smtp = _SeqStream([b"220 mail.corp.local ESMTP Exim 4.97\r\n"])
    fp_smtp = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 587, s_smtp, s_smtp, 1.0))
    assert fp_smtp["service"] == "Exim"
    assert fp_smtp["version"] == "4.97"
    assert fp_smtp["protocol"] == "SMTP"

    s_imap = _SeqStream([b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n"])
    fp_imap = asyncio.run(scanner._fingerprint_tcp_stream("10.0.0.1", 143, s_imap, s_imap, 1.0))
    assert fp_imap["service"] == "Dovecot IMAP"
    assert fp_imap["protocol"] == "IMAP"

    # TLS 内的 IMAPS Banner 解析
    imaps = scanner._parse_mail_banner(993, "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", is_tls=True)
    assert imaps is not None
    assert imaps["service"] == "Dovecot IMAP"
    assert imaps["protocol"] == "IMAPS"
