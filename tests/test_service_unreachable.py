"""整机不可达时的扫描分支。

回归点：不可达分支必须在“未出现端口判定异常”之前执行，
否则 open 行会先被改成 abnormal，unreachable 永远为 0。
"""
from __future__ import annotations

from backend import service


def test_unreachable_marks_offline_not_abnormal(monkeypatch):
    host = {
        "hostid": "h1", "host": "h1", "name": "h1", "ip": "192.0.2.99",
        "groups": [{"groupid": "1", "name": "g1"}], "managed": True, "enabled": True,
        "reachable": True,
    }
    rows = [
        {"hostid": "h1", "proto": "tcp", "port": 80, "state": "open", "status": "normal",
         "service": "http", "version": "1", "protocol": "HTTP/1.1", "rt_ms": 1.0},
        {"hostid": "h1", "proto": "tcp", "port": 443, "state": "open", "status": "normal",
         "service": "https", "version": "1", "protocol": "TLS", "rt_ms": 1.0},
    ]
    upserts: list[tuple] = []
    state: dict = {}

    async def fake_scan(*args, **kwargs):
        return {"reachable": False, "services": []}

    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service.scanner, "scan_host", fake_scan)
    monkeypatch.setattr(service.store, "effective_cfg", lambda *args: {
        "port_spec": "80,443", "protos": "tcp", "enabled": 1, "interval": 300,
        "whitelist": "", "blacklist": "",
    })
    monkeypatch.setattr(service.store, "get_settings", lambda: {
        "scan_mode": "gentle", "scan_concurrency": 4, "warn_rt": 800,
        "whitelist": "", "blacklist": "",
    })
    monkeypatch.setattr(service.store, "list_services", lambda hostid: list(rows))
    monkeypatch.setattr(service.store, "delete_service", lambda *args: None)
    monkeypatch.setattr(service.store, "upsert_service", lambda *args, **kwargs: upserts.append(args))
    monkeypatch.setattr(service.store, "set_host_state", lambda *args, **kwargs: state.update(
        {"reachable": args[1], "open": args[2], "abnormal": args[3], "warning": args[4]}
    ))
    monkeypatch.setattr(service.store, "add_scan_log", lambda *args, **kwargs: None)
    monkeypatch.setattr(service.store, "add_audit", lambda *args, **kwargs: None)
    monkeypatch.setattr(service.store, "trim_history", lambda *args, **kwargs: 0)
    monkeypatch.setattr(service, "sync_zabbix", lambda *args, **kwargs: 0)
    monkeypatch.setattr(service, "_push_values", lambda *args, **kwargs: (True, ""))
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    result = service.run_scan("h1", "tester", "manual")

    assert result["ok"] is True
    assert "主机不可达" in result["message"]
    assert state == {"reachable": False, "open": 0, "abnormal": 0, "warning": 0}
    assert len(upserts) == 2
    assert all(call[7] == "offline" for call in upserts)
    assert all(call[7] != "abnormal" for call in upserts)
