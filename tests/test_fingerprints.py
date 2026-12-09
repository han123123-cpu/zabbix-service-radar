"""协议指纹增强（HTTPS / MySQL 8.0 / Redis / Memcached / RabbitMQ / ES / SQL Server / Zabbix Agent）测试。"""
from __future__ import annotations

import asyncio
import json
import struct

from backend import scanner, service


async def _run_against_mock_tcp(port_hint: int, handler) -> dict:
    """启动本地临时 TCP 服务，并用 _fingerprint_tcp_stream 以指定端口号逻辑探测。"""
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    real_port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", real_port)
        return await scanner._fingerprint_tcp_stream("127.0.0.1", port_hint, reader, writer, 1.5)


def test_tls_protocol_format_no_duplicate_prefix() -> None:
    assert scanner._format_tls_protocol("TLSv1.3", is_http=False) == "TLSv1.3"
    assert scanner._format_tls_protocol("TLSv1.3", is_http=True) == "HTTPS (TLSv1.3)"
    assert scanner._format_tls_protocol("1.3", is_http=False) == "TLS 1.3"
    assert scanner._format_tls_protocol("", is_http=True) == "HTTPS"


def test_parse_http_headers_extracts_nginx_on_https() -> None:
    raw = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\nContent-Type: text/html\r\n\r\n"
    parsed = scanner._parse_http_headers(raw, 443, is_tls=True)
    assert parsed["service"] == "nginx"
    assert parsed["version"] == "1.18.0 (Ubuntu)"
    assert parsed["detail"] == "HTTP/1.1 200 OK"


def test_mysql8_nonstandard_port_and_error_packet() -> None:
    async def mysql8_handler(reader, writer):
        # 4-byte header + protocol 0x0a + version\0 + tail containing caching_sha2_password
        body = b"\x0a8.0.36-0ubuntu0.22.04.1\x00" + b"\x00" * 20 + b"caching_sha2_password\x00"
        hdr = len(body).to_bytes(3, "little") + b"\x00"
        writer.write(hdr + body)
        await writer.drain()
        writer.close()

    res = asyncio.run(_run_against_mock_tcp(3307, mysql8_handler))
    assert res["service"] == "MySQL"
    assert res["protocol"] == "MySQL"
    assert res["version"] == "8.0.36-0ubuntu0.22.04.1"

    async def mysql_err_handler(reader, writer):
        body = b"\xff\x6a\x04Host '1.2.3.4' is not allowed to connect to this MySQL server"
        hdr = len(body).to_bytes(3, "little") + b"\x00"
        writer.write(hdr + body)
        await writer.drain()
        writer.close()

    err_res = asyncio.run(_run_against_mock_tcp(3306, mysql_err_handler))
    assert err_res["service"] == "MySQL"
    assert err_res["version"] == ""
    assert "not allowed" in err_res["detail"]


def test_redis_noauth_and_unauthenticated() -> None:
    async def redis_auth_handler(reader, writer):
        await reader.read(64)
        writer.write(b"-NOAUTH Authentication required.\r\n")
        await writer.drain()
        writer.close()

    res_auth = asyncio.run(_run_against_mock_tcp(6379, redis_auth_handler))
    assert res_auth["service"] == "Redis"
    assert res_auth["protocol"] == "RESP"
    assert res_auth["version"] == ""
    assert "认证" in res_auth["detail"]

    async def redis_open_handler(reader, writer):
        await reader.read(64)
        writer.write(b"+PONG\r\n")
        await writer.drain()
        await reader.read(64)
        writer.write(b"$120\r\n# Server\r\nredis_version:7.2.4\r\n")
        await writer.drain()
        writer.close()

    res_open = asyncio.run(_run_against_mock_tcp(6379, redis_open_handler))
    assert res_open["service"] == "Redis"
    assert res_open["version"] == "7.2.4"


def test_memcached_version_probe() -> None:
    async def mc_handler(reader, writer):
        req = await reader.read(64)
        if b"version" in req:
            writer.write(b"VERSION 1.6.22\r\n")
            await writer.drain()
        writer.close()

    res = asyncio.run(_run_against_mock_tcp(11211, mc_handler))
    assert res["service"] == "Memcached"
    assert res["version"] == "1.6.22"
    assert res["protocol"] == "Memcached"


def test_elasticsearch_json_version_and_401() -> None:
    async def es_open_handler(reader, writer):
        await reader.read(256)
        body = json.dumps({"cluster_name": "es-prod", "version": {"number": "8.13.4"}}).encode()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)
        await writer.drain()
        writer.close()

    res = asyncio.run(_run_against_mock_tcp(9200, es_open_handler))
    assert res["service"] == "Elasticsearch"
    assert res["version"] == "8.13.4"

    async def es_auth_handler(reader, writer):
        await reader.read(256)
        writer.write(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"security\"\r\n\r\n")
        await writer.drain()
        writer.close()

    res_401 = asyncio.run(_run_against_mock_tcp(9200, es_auth_handler))
    assert res_401["service"] == "Elasticsearch"
    assert res_401["version"] == ""
    assert "401" in res_401["detail"]


def test_amqp_rabbitmq_connection_start_parser() -> None:
    def _str_entry(k: str, v: str) -> bytes:
        kb, vb = k.encode(), v.encode()
        return bytes([len(kb)]) + kb + b"S" + struct.pack(">I", len(vb)) + vb

    table = _str_entry("product", "RabbitMQ") + _str_entry("version", "3.13.2") + _str_entry("platform", "Erlang/OTP 26")
    payload = struct.pack(">HHBB", 10, 10, 0, 9) + struct.pack(">I", len(table)) + table
    frame = b"\x01\x00\x00" + struct.pack(">I", len(payload)) + payload + b"\xce"

    async def amqp_handler(reader, writer):
        hdr = await reader.read(8)
        if hdr == b"AMQP\x00\x00\x09\x01":
            writer.write(frame)
            await writer.drain()
        writer.close()

    res = asyncio.run(_run_against_mock_tcp(5672, amqp_handler))
    assert res["service"] == "RabbitMQ"
    assert res["version"] == "3.13.2"
    assert res["protocol"] == "AMQP"


def test_tds_sqlserver_prelogin_parser() -> None:
    # Build minimal TDS response: 8-byte header + option(VERSION offset=6, len=6) + 0xFF + version(16, 0, 4125)
    ver_bytes = bytes([16, 0]) + struct.pack(">H", 4125) + b"\x00\x00"
    payload = struct.pack(">BHH", 0x00, 6, 6) + b"\xff" + ver_bytes
    header = struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(payload), 0, 1, 0)

    async def tds_handler(reader, writer):
        await reader.read(64)
        writer.write(header + payload)
        await writer.drain()
        writer.close()

    res = asyncio.run(_run_against_mock_tcp(1433, tds_handler))
    assert res["service"] == "SQL Server"
    assert res["version"] == "16.0.4125"
    assert res["protocol"] == "TDS"


def test_zabbix_agent_legacy_protocol_fallback(monkeypatch) -> None:
    """Zabbix 5.x/6.x Agent 不支持 7.0 JSON 协议时，自动回退经典纯文本协议。"""
    async def fake_exchange(host: str, payload: bytes, timeout: float) -> bytes:
        if payload.startswith(b"{"):
            # 模拟 5.0 Agent 拒绝 7.0 JSON 请求（返回空或非 JSON）
            return b""
        if payload == b"agent.version":
            return b"5.0.17"
        if payload == b"system.uname":
            return b"Linux ubuntu-1 5.15.0"
        return b"ZBX_NOTSUPPORTED\x00Unsupported item key."

    monkeypatch.setattr(scanner, "_zbx_agent_exchange", fake_exchange)
    fp = asyncio.run(scanner._fingerprint_zabbix_agent("203.0.113.10", 2.0))
    assert fp is not None
    assert fp["service"] == "Zabbix Agent"
    assert fp["version"] == "5.0.17"
    assert fp["agent"]["uname"] == "Linux ubuntu-1 5.15.0"


def test_zabbix_api_fallback_enriches_agent_10050(monkeypatch) -> None:
    """当 10050 直连未取到版本（如 Active Agent / 白名单限制）时，复用 Zabbix API 已有监控项。"""
    class FakeZbx:
        def call(self, method: str, params: dict):
            assert method == "item.get"
            assert params["hostids"] == ["10700"]
            return [
                {"key_": "agent.version", "lastvalue": "5.0.17", "status": "0", "state": "0"},
                {"key_": "system.uname", "lastvalue": "Linux ubuntu-1 5.15.0", "status": "0", "state": "0"},
                {"key_": "system.uptime", "lastvalue": "86400", "status": "0", "state": "0"},
            ]

    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    services = [
        {"proto": "tcp", "port": 10050, "state": "open", "service": "Zabbix Agent", "version": "", "detail": "", "protocol": "Zabbix"},
        {"proto": "tcp", "port": 80, "state": "open", "service": "nginx", "version": "1.18.0", "detail": "", "protocol": "HTTP/1.1"},
    ]
    service._enrich_agent_from_zabbix_api("10700", services)
    assert services[0]["version"] == "5.0.17"
    assert "Linux ubuntu-1" in services[0]["detail"]
    assert services[0]["agent"]["uptime"] == "86400"
    assert services[1]["version"] == "1.18.0"


def test_enrich_zabbix_server_version_from_api(monkeypatch) -> None:
    """10051 开放但无版本时，只读复用该主机自身的 zabbix[version] 监控项。"""
    class _FakeZbx:
        def call(self, method, params):
            assert method == "item.get"
            assert params["hostids"] == ["10084"]
            assert "zabbix[version]" in params["filter"]["key_"]
            return [{"key_": "zabbix[version]", "lastvalue": "7.0.32", "status": "0", "state": "0"}]

    monkeypatch.setattr(service, "zbx", lambda: _FakeZbx())
    services = [
        {"proto": "tcp", "port": 10051, "state": "open", "service": "Zabbix Server", "protocol": "Zabbix", "version": ""},
    ]
    service._enrich_agent_from_zabbix_api("10084", services)
    assert services[0]["version"] == "7.0.32"
    assert services[0]["detail"] == "Zabbix Server 7.0.32"


def test_service_radar_self_header_fingerprint() -> None:
    """Service Radar 自身 HTTP 响应头（含经 Nginx 反代透传）可精准识别服务名与版本。"""
    direct = (
        "HTTP/1.1 200 OK\r\n"
        "server: uvicorn\r\n"
        "x-service-radar: Service Radar/1.0.0\r\n"
        "\r\n"
    )
    res1 = scanner._parse_http_headers(direct, 8080, is_tls=False)
    assert res1["service"] == "Service Radar"
    assert res1["version"] == "1.0.0"
    assert res1["protocol"] == "HTTP/1.1"

    proxied = (
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx/1.18.0 (Ubuntu)\r\n"
        "X-Service-Radar: Service Radar/1.0.0\r\n"
        "\r\n"
    )
    res2 = scanner._parse_http_headers(proxied, 443, is_tls=True)
    assert res2["service"] == "Service Radar"
    assert res2["version"] == "1.0.0"
    assert res2["protocol"] == "HTTPS"


def test_ollama_11434_http_fingerprint() -> None:
    """11434 端口通过只读 GET /api/version 识别 Ollama 与版本号。"""
    body = '{"version":"0.6.2"}'
    reply = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
    ).encode()

    async def _run():
        async def _handler(reader, writer):
            await reader.read(1024)
            writer.write(reply)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            return await scanner._fingerprint_tcp_stream("127.0.0.1", 11434, reader, writer, 1.5)

    res = asyncio.run(_run())
    assert res["service"] == "Ollama"
    assert res["version"] == "0.6.2"
    assert res["protocol"] == "HTTP/1.1"


def test_custom_port_http_fallback_and_bound_ip_retry(monkeypatch) -> None:
    """1) 换到非常用端口 19080 的 HTTP / Service Radar 通过兜底 HEAD 正常识别；
       2) 生产禁写 0.0.0.0 仅绑具体网卡 IP 时，探测 127.0.0.1 失败自动回退试连实际绑定 IP。"""
    reply = (
        b"HTTP/1.1 200 OK\r\nServer: uvicorn\r\n"
        b"X-Service-Radar: Service Radar/1.0.0\r\nConnection: close\r\n\r\n"
    )

    async def _run_http():
        async def _handler(reader, writer):
            data = await reader.read(1024)
            if data.startswith(b"HEAD /"):
                writer.write(reply)
                await writer.drain()
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(_handler, "127.0.0.1", 0)
        real_port = srv.sockets[0].getsockname()[1]
        async with srv:
            reader, writer = await asyncio.open_connection("127.0.0.1", real_port)
            return await scanner._fingerprint_tcp_stream("127.0.0.1", 19080, reader, writer, 1.5)

    fp = asyncio.run(_run_http())
    assert fp["service"] == "Service Radar"
    assert fp["version"] == "1.0.0"

    # 测试 Agent 发现端口绑在具体网卡 IP 10.20.30.40，默认扫 127.0.0.1 失败时自动回退试连 10.20.30.40
    async def _fake_inv(_host, timeout=1.5):
        return {"tcp": {18088: ["10.20.30.40"]}, "udp": {}}

    async def _fake_os(_host, timeout=2.0):
        return None

    probed_targets = []

    async def _fake_tcp_probe(ip, port, timeout, sem, jitter_ms=0.0, fingerprint=True):
        probed_targets.append((ip, port))
        if ip == "10.20.30.40" and port == 18088:
            return {
                "port": 18088, "proto": "tcp", "state": "open", "rt_ms": 0.4,
                "service": "Service Radar", "version": "1.0.0", "detail": "HTTP/1.1 200 OK", "protocol": "HTTP/1.1",
            }
        return {"port": port, "proto": "tcp", "state": "closed", "rt_ms": None}

    monkeypatch.setattr(scanner, "_agent_proc_inventory", _fake_inv)
    monkeypatch.setattr(scanner, "collect_host_os_info", _fake_os)
    monkeypatch.setattr(scanner, "_tcp_probe", _fake_tcp_probe)

    out = asyncio.run(scanner.scan_host("127.0.0.1", [80], ["tcp"], use_agent_discovery=True))
    assert ("127.0.0.1", 18088) in probed_targets
    assert ("10.20.30.40", 18088) in probed_targets
    assert len(out["services"]) == 1
    assert out["services"][0]["service"] == "Service Radar"
    assert out["services"][0]["version"] == "1.0.0"
