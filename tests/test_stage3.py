"""阶段三回归：排序/审计边界校验、公开健康面收敛。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from backend import api, service


@pytest.fixture()
def req():
    return SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )


@pytest.fixture()
def one_host(monkeypatch):
    monkeypatch.setattr(service, "host_catalog",
                        lambda force=False, include_demo=False: [{"hostid": "h1"}])


# ---------------------------------------------------------------- 健康面

def test_health_public_minimal():
    assert api.health() == {"portal": "ok"}


def test_diagnostics_keeps_details(fresh_db, monkeypatch):
    fake = SimpleNamespace(version=lambda: "7.0.0", hosts=lambda: [1, 2], hostgroups=lambda: [1])
    monkeypatch.setattr(service, "zbx", lambda: fake)
    info = api.diagnostics()
    assert info["zabbix_version"] == "7.0.0"
    assert info["hosts"] == 2 and info["groups"] == 1
    assert "db" in info


# ---------------------------------------------------------------- 排序边界

def test_save_order_rejects_unknown_host(fresh_db, monkeypatch, req):
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: [])
    with pytest.raises(HTTPException) as ei:
        api.save_order(req, {"hostid": "ghost", "items": [{"proto": "tcp", "port": 80}]})
    assert ei.value.status_code == 404


@pytest.mark.parametrize("item", [
    {"proto": "icmp", "port": 80},
    {"proto": "tcp", "port": 0},
    {"proto": "tcp", "port": 70000},
    {"proto": "tcp", "port": "abc"},
    {"proto": "udp"},
    "junk",
])
def test_save_order_rejects_bad_items(fresh_db, one_host, req, item):
    with pytest.raises(HTTPException) as ei:
        api.save_order(req, {"hostid": "h1", "items": [item]})
    assert ei.value.status_code == 400
    rows = fresh_db.query("SELECT * FROM card_order WHERE hostid='h1'")
    assert rows == []  # 非法请求不落库


def test_save_order_rejects_oversized(fresh_db, one_host, req):
    items = [{"proto": "tcp", "port": p} for p in range(1, 2002)]
    with pytest.raises(HTTPException) as ei:
        api.save_order(req, {"hostid": "h1", "items": items})
    assert ei.value.status_code == 400


def test_save_order_valid_persists(fresh_db, one_host, req):
    res = api.save_order(req, {"hostid": "h1", "items": [
        {"proto": "tcp", "port": 443}, {"proto": "udp", "port": 161},
    ]})
    assert res["ok"] is True
    rows = fresh_db.query("SELECT proto, port, pos FROM card_order WHERE hostid='h1' ORDER BY pos")
    assert [(r["proto"], r["port"], r["pos"]) for r in rows] == [("tcp", 443, 0), ("udp", 161, 1)]


# ---------------------------------------------------------------- 列表边界

def test_audit_limit_clamped(fresh_db, monkeypatch):
    seen = {}
    monkeypatch.setattr(
        api.store,
        "query_audit",
        lambda limit, offset=0, keyword="", category="all", days=0: (
            seen.update(limit=limit, offset=offset) or {"items": [], "total": 0, "offset": offset, "limit": limit, "counts": {}}
        ),
    )
    api.audit_list(limit=99999)
    assert seen["limit"] == 500
    api.audit_list(limit=-3)
    assert seen["limit"] == 1
    api.audit_list(limit=50, offset=-10)
    assert seen["limit"] == 50
    assert seen["offset"] == 0


def test_scan_logs_limit_clamped(fresh_db, monkeypatch):
    seen = {}
    monkeypatch.setattr(api.store, "list_scan_log",
                        lambda limit, include_demo=False: seen.update(limit=limit) or [])
    api.scan_logs(limit=10 ** 9)
    assert seen["limit"] == 200
    api.scan_logs(limit=0)
    assert seen["limit"] == 1