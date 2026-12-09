"""扫描加固（代理熔断 / 连接复用 / UDP 收敛 / 异常计数一致 / 失联清理）回归测试。"""
from __future__ import annotations

import asyncio
import pytest

from backend import config, scanner, service, store


def test_default_port_spec_avoids_contiguous_1_1024() -> None:
    """默认端口清单不再连续扫描 1-1024，且保留常见核心业务端口。"""
    spec = config.DEFAULT_SETTINGS["port_spec"]
    assert "1-1024" not in spec
    ports = set(scanner.parse_ports(spec))
    assert 30 <= len(ports) <= 80
    for must in (22, 53, 80, 161, 443, 3306, 6379, 8080, 10050, 10051):
        assert must in ports


def test_proxy_trap_aborts_scan_before_touching_business_ports(monkeypatch) -> None:
    """3 个冷门高端口均秒通且无 Banner 时，应直接中止扫描且不发业务端口探测。"""
    probed_ports: list[int] = []

    async def fake_canary(host: str, port: int, timeout: float):
        return True, False

    async def fake_tcp_probe(host: str, port: int, *args, **kwargs):
        probed_ports.append(port)
        return {"port": port, "proto": "tcp", "state": "open", "rt_ms": 0.4}

    monkeypatch.setattr(scanner, "_probe_canary_port", fake_canary)
    monkeypatch.setattr(scanner, "_tcp_probe", fake_tcp_probe)

    ports = list(range(1, 25))
    outcome = asyncio.run(scanner.scan_host("203.0.113.10", ports, ["tcp"], detect_proxy=True))
    assert outcome["aborted"] is True
    assert "透明代理" in outcome["abort_reason"]
    assert outcome["services"] == []
    assert probed_ports == []


def test_loopback_skips_proxy_trap_detection(monkeypatch) -> None:
    """回环地址不触发代理金丝雀检测。"""
    canary_called = False

    async def fake_canary(*args, **kwargs):
        nonlocal canary_called
        canary_called = True
        return True, False

    async def fake_tcp_probe(host: str, port: int, *args, **kwargs):
        return {"port": port, "proto": "tcp", "state": "closed", "rt_ms": None}

    monkeypatch.setattr(scanner, "_probe_canary_port", fake_canary)
    monkeypatch.setattr(scanner, "_tcp_probe", fake_tcp_probe)

    outcome = asyncio.run(scanner.scan_host("127.0.0.1", list(range(1, 20)), ["tcp"], detect_proxy=True))
    assert outcome["aborted"] is False
    assert canary_called is False


def test_fake_open_storm_aborts_and_preserves_existing_services(fresh_db, monkeypatch) -> None:
    """扫后发现大量无指纹假开放端口时熔断，绝不污染既有 svc 表。"""
    host = {
        "hostid": "h1", "host": "test-host", "name": "测试主机", "ip": "198.51.100.10",
        "groups": [{"groupid": "42", "name": "AgentGroup"}], "managed": True, "enabled": True,
        "reachable": True,
    }
    fresh_db.upsert_service("h1", "tcp", 80, "open", "nginx", "1.18.0", 20.0, "normal", "HTTP/1.1 200 OK", protocol="HTTP/1.1")
    fresh_db.set_host_state("h1", True, 1, 0, 0)

    async def fake_inv(*args, **kwargs):
        return None

    async def fake_canary(*args, **kwargs):
        return False, False

    async def fake_tcp_probe(host_ip: str, port: int, *args, **kwargs):
        # 模拟 100 个无指纹假开放端口
        return {"port": port, "proto": "tcp", "state": "open", "rt_ms": 0.4,
                "service": "未知服务", "version": "", "detail": "", "protocol": "TCP"}

    monkeypatch.setattr(scanner, "_agent_proc_inventory", fake_inv)
    monkeypatch.setattr(scanner, "_probe_canary_port", fake_canary)
    monkeypatch.setattr(scanner, "_tcp_probe", fake_tcp_probe)
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    fresh_db.update_settings({"port_spec": "1-100", "protos": "tcp"})
    res = service.run_scan("h1", actor="admin", triggered_by="manual")
    assert res["ok"] is False
    assert res["aborted"] is True
    assert "假响应" in res["message"]
    # 既有 80 端口完好保留，未被 100 个假端口污染
    svcs = fresh_db.list_services("h1")
    assert len(svcs) == 1
    assert svcs[0]["port"] == 80 and svcs[0]["status"] == "normal"


def test_udp_scan_restricted_to_known_probed_ports(monkeypatch) -> None:
    """整机扫描 UDP 只探测 UDP_PROBED_PORTS；单端口重测时放开限制。"""
    seen_udp: list[int] = []

    async def fake_udp_probe(host: str, port: int, *args, **kwargs):
        seen_udp.append(port)
        return None

    monkeypatch.setattr(scanner, "_udp_probe", fake_udp_probe)

    asyncio.run(scanner.scan_host("127.0.0.1", [22, 53, 80, 161, 8080], ["udp"], restrict_udp=True))
    assert sorted(seen_udp) == [53, 161]

    seen_udp.clear()
    asyncio.run(scanner.scan_host("127.0.0.1", [8080], ["udp"], restrict_udp=False))
    assert seen_udp == [8080]


def test_tcp_probe_reuses_single_connection_for_banner() -> None:
    """普通 TCP 开放端口应在同一次建连上完成指纹读取，不再重复建连。"""
    async def scenario():
        connections = 0

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal connections
            connections += 1
            writer.write(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-test\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            outcome = await scanner.scan_host("127.0.0.1", [port], ["tcp"], detect_proxy=False)
        return connections, outcome

    connections, outcome = asyncio.run(scenario())
    assert connections == 1
    assert outcome["reachable"] is True
    assert len(outcome["services"]) == 1
    svc = outcome["services"][0]
    assert svc["state"] == "open"
    assert svc["service"] == "OpenSSH"
    assert "9.6p1" in svc["version"]


def test_persistent_abnormal_ports_stay_counted_in_host_state(fresh_db, monkeypatch) -> None:
    """连续多轮扫描仍未恢复的失联端口，host_state.abnormal_ports 与返回值不得归零。"""
    host = {
        "hostid": "h1", "host": "h1", "name": "测试主机", "ip": "127.0.0.1",
        "groups": [{"groupid": "1", "name": "g1"}], "managed": True, "enabled": True,
        "reachable": True,
    }
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)
    fresh_db.update_settings({"port_spec": "80,81", "protos": "tcp"})

    # 第 1 轮：80、81 都开放
    async def round1(*args, **kwargs):
        return {
            "reachable": True, "aborted": False,
            "services": [
                {"port": 80, "proto": "tcp", "state": "open", "rt_ms": 5.0, "service": "nginx", "version": "1.18", "detail": "", "protocol": "HTTP/1.1"},
                {"port": 81, "proto": "tcp", "state": "open", "rt_ms": 5.0, "service": "HTTP", "version": "", "detail": "", "protocol": "HTTP"},
            ],
        }

    monkeypatch.setattr(service.scanner, "scan_host", round1)
    r1 = service.run_scan("h1", "admin", "manual")
    assert (r1["open_ports"], r1["abnormal_ports"]) == (2, 0)

    # 第 2 轮：81 超时无响应（首次失联）
    async def round2(*args, **kwargs):
        return {
            "reachable": True, "aborted": False,
            "services": [
                {"port": 80, "proto": "tcp", "state": "open", "rt_ms": 5.0, "service": "nginx", "version": "1.18", "detail": "", "protocol": "HTTP/1.1"},
            ],
        }

    monkeypatch.setattr(service.scanner, "scan_host", round2)
    r2 = service.run_scan("h1", "admin", "manual")
    assert (r2["open_ports"], r2["abnormal_ports"]) == (1, 1)
    assert fresh_db.host_states()["h1"]["abnormal_ports"] == 1

    # 第 3 轮：81 依然失联 —— 此前这里会误算成 0
    r3 = service.run_scan("h1", "admin", "manual")
    assert (r3["open_ports"], r3["abnormal_ports"]) == (1, 1)
    assert fresh_db.host_states()["h1"]["abnormal_ports"] == 1
    assert fresh_db.counts_by_host()["h1"]["abnormal"] == 1


def test_remove_single_and_clear_abnormal_services(fresh_db, monkeypatch) -> None:
    """支持单端口移除与一键清理全部失联端口，联动清理历史并刷新 host_state。"""
    host = {
        "hostid": "h1", "host": "h1", "name": "web-prod-01", "ip": "203.0.113.10",
        "groups": [{"groupid": "42", "name": "AgentGroup"}], "managed": True, "enabled": True,
        "reachable": True,
    }
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    fresh_db.upsert_service("h1", "tcp", 80, "open", "nginx", "1.18", 20.0, "normal", "", protocol="HTTP/1.1")
    fresh_db.upsert_service("h1", "tcp", 81, "closed", "HTTP", "", None, "abnormal", "失联", protocol="HTTP")
    fresh_db.upsert_service("h1", "tcp", 82, "closed", "未知服务", "", None, "abnormal", "失联", protocol="TCP")
    fresh_db.upsert_service("h1", "tcp", 83, "closed", "未知服务", "", None, "abnormal", "失联", protocol="TCP")
    fresh_db.save_card_order("h1", [{"proto": "tcp", "port": p} for p in (80, 81, 82, 83)])
    fresh_db.set_host_state("h1", True, 1, 3, 0)
    before_scan_ts = fresh_db.host_states()["h1"]["last_scan"]

    # 单项移除 81
    r_one = service.remove_service("h1", "tcp", 81, actor="alice")
    assert r_one["ok"] is True
    assert r_one["counts"]["abnormal"] == 2
    assert fresh_db.service_history("h1", "tcp", 81) == []
    assert fresh_db.host_states()["h1"]["abnormal_ports"] == 2
    assert fresh_db.host_states()["h1"]["last_scan"] == before_scan_ts

    # 批量清理剩余失联端口（82、83）
    r_all = service.clear_abnormal_services("h1", actor="alice")
    assert r_all["ok"] is True
    assert r_all["removed"] == 2
    assert r_all["counts"] == {"total": 1, "open": 1, "abnormal": 0, "unreachable": 0, "warning": 0}
    assert [s["port"] for s in fresh_db.list_services("h1")] == [80]
    assert fresh_db.service_history("h1", "tcp", 82) == []
    assert fresh_db.host_states()["h1"]["abnormal_ports"] == 0

    # 再次清理幂等返回 0
    assert service.clear_abnormal_services("h1", actor="alice")["removed"] == 0

    # 非法参数校验
    with pytest.raises(ValueError):
        service.remove_service("h1", "icmp", 80)
    with pytest.raises(ValueError):
        service.remove_service("h1", "tcp", 99999)
    with pytest.raises(ValueError):
        service.remove_service("h1", "tcp", 81)
