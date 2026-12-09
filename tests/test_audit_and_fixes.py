"""全平台巡检发现的问题回归测试：Zabbix RLock 防死锁、扫描互斥锁、演示主机保护、分组 404 与回环端口分类。"""
from __future__ import annotations

import asyncio
import json
import threading

import pytest
from fastapi import HTTPException

from backend import api, scanner, service
from backend.zabbix_api import ZabbixClient


def test_zabbix_client_session_expired_retry_does_not_deadlock() -> None:
    """P0 回归：会话失效时 call() 内部重登并递归重试，RLock 不得死锁。"""
    client = ZabbixClient("http://127.0.0.1:1/dummy", "Admin", "secret")
    client._token = "expired-token"
    calls: list[str] = []

    def fake_post(payload: dict) -> dict:
        method = payload["method"]
        calls.append(method)
        if method == "user.login":
            return {"jsonrpc": "2.0", "result": "fresh-token", "id": 1}
        if client._token == "expired-token":
            return {"jsonrpc": "2.0", "error": {"message": "Invalid params.", "data": "Not authorized."}, "id": 2}
        return {"jsonrpc": "2.0", "result": [{"hostid": "1"}], "id": 2}

    client._post = fake_post  # type: ignore[method-assign]
    result_holder: list = []

    def worker() -> None:
        result_holder.append(client.call("host.get", {}))

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout=3.0)
    assert not t.is_alive(), "ZabbixClient.call() 在重登重试时发生死锁"
    assert result_holder == [[{"hostid": "1"}]]
    assert calls == ["host.get", "user.login", "host.get"]


def test_run_scan_rejects_concurrent_scan_on_same_host(fresh_db, monkeypatch) -> None:
    """同一主机扫描进行中时，并发触发应直接返回 busy 而不双扫竞争写库。"""
    host = {
        "hostid": "h1", "host": "h1", "name": "h1", "ip": "127.0.0.1",
        "groups": [{"groupid": "1", "name": "g1"}], "managed": True, "enabled": True,
        "reachable": True, "cfg_source": "host",
    }
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    service._SCANNING_HOSTS.add("h1")
    try:
        res = service.run_scan("h1", "admin", "manual")
        assert res["ok"] is False
        assert res.get("busy") is True
    finally:
        service._SCANNING_HOSTS.discard("h1")


def test_demo_host_cannot_be_scanned_or_written_to_zabbix(fresh_db, monkeypatch) -> None:
    """本地虚拟演示主机不允许发起实网探测，也不允许走 Zabbix 管理写接口。"""
    demo = {
        "hostid": "demo-agent-01", "host": "demo-agent-01", "name": "演示主机",
        "ip": "10.20.0.11", "groups": [{"groupid": "demo-agents", "name": "演示"}],
        "managed": True, "enabled": True, "reachable": True, "cfg_source": "demo",
    }
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [demo])

    res = service.run_scan("demo-agent-01", "admin", "manual")
    assert res["ok"] is False
    assert "演示主机" in res["message"]

    with pytest.raises(HTTPException) as exc_info:
        api._manage_host_or_404("demo-agent-01")
    assert exc_info.value.status_code == 400


def test_group_config_save_404_and_json_audit(fresh_db, monkeypatch) -> None:
    """不存在主机组返回 404；合法保存的审计明细应为标准 JSON 以便前端中文化渲染。"""
    class DummyReq:
        class State:
            actor = "tester"
        state = State()
        client = None

    class FakeZbx:
        def all_hostgroups(self):
            return [{"groupid": "42", "name": "AgentGroup"}]

    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [])
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    with pytest.raises(HTTPException) as exc_info:
        api.group_config_save("99999", DummyReq(), {"interval": 300})
    assert exc_info.value.status_code == 404

    res = api.group_config_save("42", DummyReq(), {"interval": 600})
    assert res["ok"] is True
    logs = fresh_db.list_audit(limit=5)
    assert logs
    parsed = json.loads(logs[0]["detail"])
    assert parsed == {"interval": 600}


def test_loopback_target_classifies_other_loopback_bind_as_local_only(monkeypatch) -> None:
    """目标为 127.0.0.1 时，绑定在 127.0.0.53 的端口应直接标为仅本机监听而非外部不可达。"""
    probed: list[int] = []

    async def fake_inv(host: str, timeout: float = 2.0):
        return {"tcp": {53: ["127.0.0.53"], 80: ["::"]}, "udp": {}}

    async def fake_tcp_probe(host: str, port: int, *args, **kwargs):
        probed.append(port)
        return {"port": port, "proto": "tcp", "state": "open", "rt_ms": 0.2,
                "service": "Apache httpd", "version": "2.4.58", "detail": "", "protocol": "HTTP/1.1"}

    monkeypatch.setattr(scanner, "_agent_proc_inventory", fake_inv)
    monkeypatch.setattr(scanner, "_tcp_probe", fake_tcp_probe)

    outcome = asyncio.run(scanner.scan_host("127.0.0.1", [80], ["tcp"], use_agent_discovery=True))
    assert probed == [80]
    by_port = {s["port"]: s for s in outcome["services"]}
    assert "仅本机监听 (127.0.0.53)" == by_port[53]["version"]
