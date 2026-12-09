"""原生 Zabbix Agent /proc/net 零扫发现 + 自动回退单元测试。"""
from __future__ import annotations

import asyncio

from backend import scanner, service


SAMPLE_PROC_TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100
   1: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 101
   2: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102
   3: 00000000:0BB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 103
   4: 00000000:C350 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 104
   5: 00000000:0050 01020304:9999 01 00000000:00000000 00:00000000 00000000     0        0 105
"""

SAMPLE_PROC_TCP6 = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 200
   1: 00000000000000000000000001000000:00A1 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 201
"""


def test_parse_proc_net_ipv4_and_ipv6() -> None:
    tcp4 = scanner._parse_proc_net(SAMPLE_PROC_TCP, ipv6=False, states={"0A"})
    assert tcp4[22] == {"0.0.0.0"}
    assert tcp4[53] == {"127.0.0.53"}
    assert tcp4[80] == {"0.0.0.0"}
    assert tcp4[3001] == {"0.0.0.0"}
    assert tcp4[50000] == {"0.0.0.0"}
    # st=01 (ESTABLISHED) 不应被当成 LISTEN
    assert len(tcp4) == 5

    tcp6 = scanner._parse_proc_net(SAMPLE_PROC_TCP6, ipv6=True, states={"0A"})
    assert tcp6 == {22: {"::"}}

    udp6 = scanner._parse_proc_net(SAMPLE_PROC_TCP6, ipv6=True, states={"07"})
    assert udp6 == {161: {"::1"}}


def test_scan_host_uses_agent_proc_discovery_and_classifies_reachability(monkeypatch) -> None:
    """原生 Agent 零扫发现：外网可达抓指纹、防火墙隔离标注外部不可达、纯回环免外探、高端口过滤。"""
    probed: list[int] = []

    async def fake_inv(host: str, timeout: float = 2.0):
        return {
            "tcp": {
                22: ["0.0.0.0", "::"],
                53: ["127.0.0.53"],
                80: ["0.0.0.0"],
                3001: ["0.0.0.0"],
                50000: ["0.0.0.0"],  # 动态临时高端口，未在 ports 显式指定应过滤
                9999: ["0.0.0.0"],   # 在 blacklist 中应过滤
            },
            "udp": {53: ["127.0.0.53"]},
        }

    async def fake_tcp_probe(host: str, port: int, *args, **kwargs):
        probed.append(port)
        if port == 80:
            return {"port": 80, "proto": "tcp", "state": "open", "rt_ms": 18.0,
                    "service": "nginx", "version": "1.18.0", "detail": "HTTP/1.1 200 OK", "protocol": "HTTP/1.1"}
        return None  # 22 和 3001 被安全组拦截

    monkeypatch.setattr(scanner, "_agent_proc_inventory", fake_inv)
    monkeypatch.setattr(scanner, "_tcp_probe", fake_tcp_probe)

    outcome = asyncio.run(scanner.scan_host(
        "203.0.113.10", [80, 443], ["tcp", "udp"],
        use_agent_discovery=True, blacklist={9999},
    ))
    assert outcome["discovery"] == "agent_proc"
    assert outcome["reachable"] is True
    # 53 仅回环，不应发外部探测；50000 临时高端口过滤；9999 黑名单过滤；只对 22/80/3001 发了 3 次精准探测
    assert sorted(probed) == [22, 80, 3001]
    by_port = {s["port"]: s for s in outcome["services"]}
    assert set(by_port) == {22, 53, 80, 3001}
    assert by_port[80]["service"] == "nginx" and by_port[80]["version"] == "1.18.0"
    assert "仅本机监听" in by_port[53]["version"]
    assert "外部不可达" in by_port[22]["version"]
    assert "外部不可达" in by_port[3001]["version"]


def test_scan_host_falls_back_to_network_when_agent_unavailable(monkeypatch) -> None:
    """无 Agent / Windows / 10050 不可达时，自动无缝回退网络扫描。"""
    probed: list[int] = []

    async def fake_inv(host: str, timeout: float = 2.0):
        return None

    async def fake_tcp_probe(host: str, port: int, *args, **kwargs):
        probed.append(port)
        return {"port": port, "proto": "tcp", "state": "open", "rt_ms": 5.0,
                "service": "HTTP", "version": "", "detail": "", "protocol": "HTTP"}

    monkeypatch.setattr(scanner, "_agent_proc_inventory", fake_inv)
    monkeypatch.setattr(scanner, "_tcp_probe", fake_tcp_probe)

    outcome = asyncio.run(scanner.scan_host(
        "127.0.0.1", [80, 443], ["tcp"], use_agent_discovery=True,
    ))
    assert outcome["discovery"] == "network"
    assert sorted(probed) == [80, 443]


def test_agent_discovered_custom_port_becomes_abnormal_when_stopped(fresh_db, monkeypatch) -> None:
    """Agent 发现的非标端口（如 3001，不在 port_spec 中）后续停服后应转为 abnormal 而不是被误删。"""
    host = {
        "hostid": "h1", "host": "web-prod-01", "name": "web-prod-01", "ip": "203.0.113.10",
        "agent_ip": "203.0.113.10", "groups": [{"groupid": "42", "name": "AgentGroup"}],
        "managed": True, "enabled": True, "reachable": True,
    }
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)
    fresh_db.update_settings({"port_spec": "80,443", "protos": "tcp"})

    async def round1(*args, **kwargs):
        return {
            "reachable": True, "aborted": False, "discovery": "agent_proc",
            "services": [
                {"port": 80, "proto": "tcp", "state": "open", "rt_ms": 20.0, "service": "nginx", "version": "1.18", "detail": "", "protocol": "HTTP/1.1"},
                {"port": 3001, "proto": "tcp", "state": "open", "rt_ms": None, "service": "未知服务", "version": "本机监听（外部不可达）", "detail": "", "protocol": "TCP"},
            ],
        }

    monkeypatch.setattr(service.scanner, "scan_host", round1)
    r1 = service.run_scan("h1", "admin", "manual")
    assert r1["discovery"] == "agent_proc"
    assert (r1["open_ports"], r1["abnormal_ports"]) == (2, 0)

    # 第二轮 3001 停服，从 /proc/net/tcp 消失
    async def round2(*args, **kwargs):
        return {
            "reachable": True, "aborted": False, "discovery": "agent_proc",
            "services": [
                {"port": 80, "proto": "tcp", "state": "open", "rt_ms": 20.0, "service": "nginx", "version": "1.18", "detail": "", "protocol": "HTTP/1.1"},
            ],
        }

    monkeypatch.setattr(service.scanner, "scan_host", round2)
    r2 = service.run_scan("h1", "admin", "manual")
    assert (r2["open_ports"], r2["abnormal_ports"]) == (1, 1)
    svcs = {s["port"]: s for s in fresh_db.list_services("h1")}
    assert 3001 in svcs and svcs[3001]["status"] == "abnormal"
