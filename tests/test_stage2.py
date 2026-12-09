"""阶段二回归：筛选计数全量口径、无 IP 纳管闭环、分组下发显式化。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend import api, service


def make_host(hostid, name, ip="192.0.2.1", managed=True, source="",
              agent="online", reachable=True, last_scan=None,
              abnormal=0, unreachable=0, groupid="g1"):
    return {
        "hostid": hostid, "host": hostid, "name": name, "ip": ip,
        "managed": managed, "cfg_source": source, "status": "0",
        "interfaces": [], "groups": [{"groupid": groupid, "name": groupid}],
        "agent": {"code": agent}, "reachable": reachable, "last_scan": last_scan,
        "abnormal_ports": abnormal, "unreachable_ports": unreachable,
        "warning_ports": 0, "open_ports": 0, "enabled": True,
    }


@pytest.fixture()
def req():
    return SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )


# ---------------------------------------------------------------- 2.1 计数口径

def test_counts_stay_full_scope_when_filtered(fresh_db, monkeypatch):
    hosts = [
        make_host("h1", "web-01", abnormal=1),
        make_host("h2", "web-02", agent="offline"),
        make_host("h3", "db-01"),
    ]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)
    monkeypatch.setattr(service, "problem_map", lambda force=False: {})

    assert service.host_overview("g1", q="不存在的搜索词") == []
    assert [r["hostid"] for r in service.host_overview("g1", status="abnormal")] == ["h1"]
    counts = service.host_overview_counts("g1")
    assert counts == {"all": 3, "abnormal": 1, "normal": 2, "offline": 1}


def test_offline_includes_scanned_unreachable(fresh_db, monkeypatch):
    hosts = [make_host("h1", "web-01", reachable=False, last_scan="2026-12-04 00:00:00")]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)
    monkeypatch.setattr(service, "problem_map", lambda force=False: {})
    assert service.host_overview_counts("g1")["offline"] == 1


# ---------------------------------------------------------------- 2.2 无 IP 闭环

def test_enroll_without_ip_succeeds_but_skips_scan(fresh_db, monkeypatch, req):
    host = make_host("h1", "dns-resolver", ip="")
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: [host])

    def no_scan(*a, **k):
        raise AssertionError("无 IP 主机不应触发扫描")

    monkeypatch.setattr(service, "run_scan", no_scan)
    result = api.host_enroll("h1", req)
    assert result["ok"] is True and result["needs_ip"] is True
    assert result["scan"] is None
    assert "IP" in result["message"]
    assert fresh_db.get_host_cfg("h1") is not None


def test_enroll_with_ip_scans_once(fresh_db, monkeypatch, req):
    host = make_host("h1", "web-01")
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: [host])
    calls = []
    monkeypatch.setattr(service, "run_scan", lambda *a, **k: calls.append(a[0]) or {"ok": True})
    result = api.host_enroll("h1", req)
    assert result["needs_ip"] is False and calls == ["h1"]


def test_host_config_ip_validation(fresh_db, monkeypatch, req):
    host = make_host("h1", "dns-resolver", ip="")
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: [host])

    res = api.host_config_save("h1", req, {"ip": "10.0.0.9"})
    assert res["config"]["ip"] == "10.0.0.9"

    with pytest.raises(ValueError):
        api.host_config_save("h1", req, {"ip": "999.1.1.1"})
    with pytest.raises(ValueError):
        api.host_config_save("h1", req, {"ip": "not an ip !!"})
    # 非法请求不得污染已保存的合法 IP
    assert fresh_db.get_host_cfg("h1")["ip"] == "10.0.0.9"


# ---------------------------------------------------------------- 2.4 分组下发

def test_apply_group_config_only_managed_without_override(fresh_db, monkeypatch):
    hosts = [
        make_host("h1", "plain", managed=True),
        make_host("h2", "overridden", managed=True, source="host"),
        make_host("h3", "unmanaged", managed=False),
    ]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)
    fresh_db.save_host_cfg("h2", {"host": "overridden", "source": "host", "interval": 900})

    result = service.apply_group_config("g1", {"interval": 300}, "tester")

    assert result["hosts"] == 1
    assert fresh_db.get_host_cfg("h1")["source"] == "group"
    assert fresh_db.get_host_cfg("h2")["interval"] == 900  # 主机级覆盖不被冲掉
    assert fresh_db.get_host_cfg("h3") is None             # 未纳管主机不被偷偷建配置


def test_group_save_without_apply_flag_does_not_touch_hosts(fresh_db, monkeypatch, req):
    hosts = [make_host("h1", "plain", managed=True)]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: hosts)

    res = api.group_config_save("g1", req, {"interval": 300, "apply_to_hosts": False})
    assert res["apply"] is None
    assert fresh_db.get_host_cfg("h1") is None

    res = api.group_config_save("g1", req, {"interval": 300, "apply_to_hosts": True})
    assert res["apply"]["hosts"] == 1