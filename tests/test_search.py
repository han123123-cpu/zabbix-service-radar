"""跨主机服务检索：范围（全部/勾选组）、关键字、协议、状态过滤与全量计数。"""
from __future__ import annotations

import pytest

from backend import service, store


HOSTS = [
    {"hostid": "h1", "name": "主机一", "ip": "10.0.0.1", "managed": True,
     "groups": [{"groupid": "g1", "name": "组一"}]},
    {"hostid": "h2", "name": "主机二", "ip": "10.0.0.2", "managed": True,
     "groups": [{"groupid": "g2", "name": "组二"}]},
    {"hostid": "h3", "name": "未纳管", "ip": "10.0.0.3", "managed": False,
     "groups": [{"groupid": "g1", "name": "组一"}]},
]


@pytest.fixture()
def env(fresh_db, monkeypatch):
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: HOSTS)
    store.upsert_service("h1", "tcp", 3306, "open", "MySQL", "8.0", 1.0, "normal", "", protocol="MySQL")
    store.upsert_service("h1", "tcp", 8081, "closed", "HTTP", "", None, "abnormal", "", protocol="HTTP/1.1")
    store.upsert_service("h2", "tcp", 3306, "open", "MySQL", "5.7", 2.0, "normal", "", protocol="MySQL")
    store.upsert_service("h3", "tcp", 3306, "open", "MySQL", "9.0", 1.0, "normal", "", protocol="MySQL")
    return fresh_db


def test_search_all_scope_excludes_unmanaged(env):
    res = service.service_search()
    assert res["matched"] == 3  # h1:3306+8081, h2:3306；h3 未纳管排除
    assert res["counts"]["all"] == 3
    assert {r["hostid"] for r in res["rows"]} == {"h1", "h2"}


def test_search_keyword_matches_service_version_port(env):
    assert service.service_search(q="mysql")["matched"] == 2
    assert service.service_search(q="8.0")["matched"] == 1
    assert service.service_search(q="8081")["matched"] == 1
    assert service.service_search(q="不存在")["matched"] == 0


def test_search_group_scope(env):
    res = service.service_search(groupids=["g2"])
    assert res["matched"] == 1 and res["rows"][0]["ip"] == "10.0.0.2"
    assert res["counts"]["all"] == 1  # 计数随范围变化
    assert service.service_search(groupids=["g1", "g2"])["matched"] == 3


def test_search_status_and_proto(env):
    res = service.service_search(status="abnormal")
    assert res["matched"] == 1 and res["rows"][0]["port"] == 8081
    assert res["counts"]["all"] == 3  # 状态筛选不缩水计数
    assert service.service_search(proto="udp")["matched"] == 0
    assert service.service_search(proto="tcp")["matched"] == 3


def test_search_counts_stable_under_query(env):
    base = service.service_search()["counts"]
    assert service.service_search(q="mysql", status="normal")["counts"] == base


def test_search_row_fields(env):
    row = next(r for r in service.service_search(q="8081")["rows"])
    assert row["ip"] == "10.0.0.1" and row["host_name"] == "主机一"
    assert row["service"] == "HTTP" and row["protocol"] == "HTTP/1.1"
    assert row["status"] == "abnormal" and row["groups"][0]["name"] == "组一"


class _NoZbx:
    def hosts(self, force=False):
        return []


def test_demo_overlay_gated_by_include_demo(fresh_db, monkeypatch):
    """本地虚拟演示主机只在 include_demo 时并入检索，且版本互不相同；删除联动清理 svc。"""
    monkeypatch.setattr(service, "zbx", lambda: _NoZbx())
    store.save_demo_host("d1", "d1", "演示一", "10.9.0.1", "dg", "演示组")
    store.save_demo_host("d2", "d2", "演示二", "10.9.0.2", "dg", "演示组")
    store.upsert_service("d1", "tcp", 10050, "open", "Zabbix Agent", "6.0.30", 1.0, "normal", "", protocol="Zabbix")
    store.upsert_service("d2", "tcp", 10050, "open", "Zabbix Agent", "6.4.16", 1.0, "normal", "", protocol="Zabbix")
    assert service.service_search(q="agent")["matched"] == 0  # 演示关闭不泄漏
    res = service.service_search(q="agent", include_demo=True)
    assert res["matched"] == 2
    assert sorted(r["version"] for r in res["rows"]) == ["6.0.30", "6.4.16"]
    assert all(r["groups"][0]["groupid"] == "dg" for r in res["rows"])
    store.remove_demo_host("d1")
    assert service.service_search(q="agent", include_demo=True)["matched"] == 1
    assert store.list_services("d1") == []