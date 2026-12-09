"""配置强校验与调度兜底：非法值不落库、调度线程不静默死亡、空范围不清库。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend import api, scheduler, service, store, validation


@pytest.fixture()
def req():
    return SimpleNamespace(state=SimpleNamespace(actor="tester"), client=SimpleNamespace(host="127.0.0.1"))


@pytest.mark.parametrize("patch", [
    {"interval": "abc"},
    {"interval": -1},
    {"interval": 0},
    {"interval": 59},
    {"interval": 86401},
    {"refresh_interval": 0},
    {"scan_concurrency": 0},
    {"scan_concurrency": 999999},
    {"warn_rt": -100},
    {"alert_duration": -30},
    {"alert_severity": 99},
    {"protos": "tcp,invalid"},
    {"protos": ""},
    {"sshd_mode": "bogus"},
    {"port_spec": "not-a-port"},
    {"port_spec": "0"},
    {"port_spec": "70000"},
    {"port_spec": "90-80"},
    {"port_spec": ""},
    {"system_ports": "abc"},
])
def test_invalid_settings_rejected_and_not_persisted(fresh_db, req, patch):
    before = fresh_db.get_settings()
    with pytest.raises(validation.ConfigError):
        api.settings_put(req, patch)
    after = fresh_db.get_settings()
    for key in patch:
        assert after.get(key) == before.get(key)


def test_mixed_patch_is_all_or_nothing(fresh_db, req):
    before = fresh_db.get_settings()
    with pytest.raises(validation.ConfigError):
        api.settings_put(req, {"interval": 600, "warn_rt": -1})
    assert fresh_db.get_settings()["interval"] == before["interval"]


def test_host_config_rejects_bad_ip_and_keeps_old_value(fresh_db, req, monkeypatch):
    db = fresh_db
    hosts = [{"hostid": "h1", "host": "h1", "name": "h1", "ip": "192.0.2.1",
              "managed": True, "enabled": True, "groups": [{"groupid": "g1"}]}]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)
    db.save_host_cfg("h1", {"host": "h1", "ip": "192.0.2.1", "source": "host"})
    with pytest.raises(validation.ConfigError):
        api.host_config_save("h1", req, {"ip": "999.1.1.1", "interval": 600})
    cfg = db.get_host_cfg("h1")
    assert cfg["ip"] == "192.0.2.1"
    assert cfg["interval"] is None  # 整体拒绝，合法字段也不得部分落库


def test_valid_settings_normalized(fresh_db, req):
    result = api.settings_put(req, {"interval": "600", "protos": "TCP, udp,tcp", "blacklist": ""})
    assert result["settings"]["interval"] == "600"
    assert result["settings"]["protos"] == "tcp,udp"
    assert result["settings"]["blacklist"] == ""


def test_scheduler_survives_bad_interval(fresh_db, monkeypatch):
    db = fresh_db
    # 模拟历史脏数据绕过校验直接进库。
    db.execute("INSERT INTO settings(key,value) VALUES('interval','abc') ON CONFLICT(key) DO UPDATE SET value='abc'")
    hosts = [{"hostid": "h1", "name": "h1", "managed": True, "groups": [{"groupid": "g1"}]}]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)
    monkeypatch.setattr(service, "run_scan", lambda *a, **k: {"ok": True})

    errors = scheduler._tick()  # 单台配置异常被隔离，不向上抛
    assert errors == 1
    assert "h1" in scheduler._heartbeat["last_error"]

    # 脏数据修复后恢复正常。
    db.update_settings({"interval": "300"})
    assert scheduler._tick() == 0


def test_due_clamps_legacy_negative_interval(fresh_db):
    cfg = {"enabled": 1, "interval": -1}
    from datetime import datetime, timezone
    just_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert scheduler._due({}, cfg, just_now) is False


def test_empty_scan_scope_keeps_existing_services(fresh_db, monkeypatch):
    db = fresh_db
    db.upsert_service("h1", "tcp", 22, "open", "OpenSSH", "9.0", 1.0, "normal", "")
    hosts = [{"hostid": "h1", "host": "h1", "name": "h1", "ip": "192.0.2.1",
              "managed": True, "enabled": True, "groups": [{"groupid": "g1"}]}]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)
    # 历史脏数据：端口范围解析为空。
    db.update_settings({"port_spec": "1-1024"})
    db.execute("UPDATE settings SET value='not-a-port' WHERE key='port_spec'")

    result = service.run_scan("h1", "tester", "manual")

    assert result["ok"] is False
    assert "保留既有服务" in result["message"]
    assert db.list_services("h1"), "空范围扫描不得删除既有服务卡"
