"""批量启停/告警必须返回逐台真实结果，禁止“0 台生效仍报成功”。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from backend import api, service


HOSTS = [
    {"hostid": "h1", "host": "h1", "name": "managed-no-cfg", "ip": "192.0.2.1",
     "managed": True, "status": "0", "interfaces": [], "groups": [{"groupid": "g1", "name": "g1"}]},
    {"hostid": "h2", "host": "h2", "name": "not-managed", "ip": "192.0.2.2",
     "managed": False, "status": "0", "interfaces": [], "groups": [{"groupid": "g1", "name": "g1"}]},
]


@pytest.fixture()
def batch_env(fresh_db, monkeypatch):
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: HOSTS)
    request = SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )
    return fresh_db, request


def test_disable_creates_cfg_for_managed_host_without_cfg(batch_env):
    db, request = batch_env
    assert db.get_host_cfg("h1") is None

    result = api.host_batch_state(request, {"hostids": ["h1"], "enabled": False, "confirm": True})

    assert result["succeeded"] == 1
    assert result["failed"] == 0
    cfg = db.get_host_cfg("h1")
    assert cfg is not None and cfg["enabled"] == 0


def test_batch_state_reports_per_host_failures(batch_env):
    db, request = batch_env

    result = api.host_batch_state(request, {"hostids": ["h1", "h2", "ghost"], "enabled": True, "confirm": True})

    assert result["succeeded"] == 1
    assert result["failed"] == 2
    reasons = {r["hostid"]: r.get("reason") for r in result["results"] if not r["ok"]}
    assert "未纳管" in reasons["h2"]
    assert "不存在" in reasons["ghost"]


def test_batch_alert_creates_cfg_and_reports_sync_truth(batch_env):
    db, request = batch_env
    db.update_settings({"zabbix_port_items": "0"})

    result = api.host_batch_alert(request, {"hostids": ["h1", "h2"], "alert_duration": 600, "alert_severity": 5})

    assert result["succeeded"] == 1
    assert result["failed"] == 1
    assert result["zabbix_writeback"] is False
    assert result["trigger_synced"] == 0
    cfg = db.get_host_cfg("h1")
    assert cfg["alert_duration"] == 600 and cfg["alert_severity"] == 5
    ok_item = next(r for r in result["results"] if r["hostid"] == "h1")
    assert ok_item["trigger_synced"] == 0


def test_batch_alert_rejects_non_numeric_payload(batch_env):
    _, request = batch_env
    with pytest.raises(ValueError):
        api.host_batch_alert(request, {"hostids": ["h1"], "alert_duration": "abc"})
