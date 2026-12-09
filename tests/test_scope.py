"""两级纳管范围：组是候选，主机才真正纳管。"""
from __future__ import annotations

from types import SimpleNamespace

from backend import api, service


def test_scope_group_is_only_candidate_and_hosts_are_explicit(fresh_db):
    db = fresh_db
    assert db.scope_configured() is False
    assert db.scope_managed_hostids() == set()

    db.set_scope_group("g1", True, ["h1", "h2"], "tester")

    assert db.scope_configured() is True
    assert db.scope_selected_groupids() == {"g1"}
    assert db.scope_hostids_for_group("g1") == {"h1", "h2"}
    assert db.scope_managed_hostids() == {"h1", "h2"}


def test_unselecting_group_pauses_without_losing_host_checks(fresh_db):
    db = fresh_db
    db.set_scope_group("g1", True, ["h1", "h2"], "tester")

    # 只改组开关，保留组内勾选：主机仍在表里，但不再进入调度。
    db.set_scope_group("g1", False, None, "tester")
    assert db.scope_hostids_for_group("g1") == {"h1", "h2"}
    assert db.scope_managed_hostids() == set()

    # 重新勾选该组，原来的主机勾选自动恢复。
    db.set_scope_group("g1", True, None, "tester")
    assert db.scope_managed_hostids() == {"h1", "h2"}


def test_host_in_two_groups_stays_managed_when_one_group_is_unselected(fresh_db):
    db = fresh_db
    db.set_scope_group("g1", True, ["h1"], "tester")
    db.set_scope_group("g2", True, ["h1", "h2"], "tester")
    assert db.scope_managed_hostids() == {"h1", "h2"}

    db.set_scope_group("g1", False, None, "tester")
    # h1 仍被 g2 勾选，不能因为取消 g1 就掉出纳管。
    assert db.scope_managed_hostids() == {"h1", "h2"}

    db.set_scope_group("g2", False, None, "tester")
    assert db.scope_managed_hostids() == set()


def test_scope_replaces_hosts_only_for_the_saved_group(fresh_db):
    db = fresh_db
    db.set_scope_group("g1", True, ["h1", "h2"], "tester")
    db.set_scope_group("g2", True, ["h2", "h3"], "tester")

    db.set_scope_group("g1", True, ["h1"], "tester")
    assert db.scope_hostids_for_group("g1") == {"h1"}
    assert db.scope_hostids_for_group("g2") == {"h2", "h3"}
    assert db.scope_managed_hostids() == {"h1", "h2", "h3"}


def test_host_catalog_uses_scope_after_it_is_configured(fresh_db, monkeypatch):
    db = fresh_db
    db.save_host_cfg("h1", {"host": "h1", "ip": "192.0.2.1", "source": "host", "enabled": 1})

    hosts = [
        {"hostid": "h1", "host": "h1", "name": "h1", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.1", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
        {"hostid": "h2", "host": "h2", "name": "h2", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.2", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
    ]

    class FakeZbx:
        def hosts(self, force=False):
            return hosts

    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(db, "host_states", lambda: {})
    monkeypatch.setattr(db, "counts_by_host", lambda: {})

    # 未配置范围时兼容旧行为：有 host_cfg 就算纳管。
    assert {h["hostid"]: h["managed"] for h in service.host_catalog()} == {"h1": True, "h2": False}

    # 保存 g1 只勾 h2 后，h1 的旧配置不再自动等于纳管。
    db.set_scope_group("g1", True, ["h2"], "tester")
    assert {h["hostid"]: h["managed"] for h in service.host_catalog()} == {"h1": False, "h2": True}


def test_group_overview_only_counts_selected_groups_and_hosts(fresh_db, monkeypatch):
    db = fresh_db
    hosts = [
        {"hostid": "h1", "host": "h1", "name": "h1", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.1", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
        {"hostid": "h2", "host": "h2", "name": "h2", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.2", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
        {"hostid": "h3", "host": "h3", "name": "h3", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.3", "available": "1"}],
         "hostgroups": [{"groupid": "g2", "name": "g2"}]},
    ]

    class FakeZbx:
        def hosts(self, force=False):
            return hosts

        def hostgroups(self, force=False):
            return [{"groupid": "g1", "name": "g1"}, {"groupid": "g2", "name": "g2"}]

    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "problem_map", lambda force=False: {})
    monkeypatch.setattr(db, "host_states", lambda: {})
    monkeypatch.setattr(db, "counts_by_host", lambda: {})

    # 只选 g1，且只勾 h1；g2 不应出现在总览，g1 的统计也只算 h1。
    db.set_scope_group("g1", True, ["h1"], "tester")
    service.invalidate_overview_cache()
    rows = service.group_overview()
    assert [r["groupid"] for r in rows] == ["g1"]
    assert rows[0]["host_total"] == 1
    assert rows[0]["host_scope_total"] == 2
    assert rows[0]["host_managed"] == 1


def test_selected_group_without_host_checks_auto_enrolls_all(fresh_db, monkeypatch):
    db = fresh_db
    hosts = [
        {"hostid": "h1", "host": "h1", "name": "h1", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.1", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
        {"hostid": "h2", "host": "h2", "name": "h2", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.2", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
    ]

    class FakeZbx:
        def hosts(self, force=False):
            return hosts

        def hostgroups(self, force=False):
            return [{"groupid": "g1", "name": "g1"}]

    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    request = SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )

    for payload in ({"selected": True}, {"selected": True, "hostids": None}):
        db.set_scope_group("g1", False, [], "tester")
        result = api.scope_group_save("g1", request, payload)
        assert result["hostids"] == ["h1", "h2"]
        assert db.scope_hostids_for_group("g1") == {"h1", "h2"}
        assert db.scope_managed_hostids() == {"h1", "h2"}


def test_explicit_empty_host_list_does_not_re_add_last_host(fresh_db, monkeypatch):
    db = fresh_db
    hosts = [
        {"hostid": "h1", "host": "h1", "name": "h1", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.1", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
    ]

    class FakeZbx:
        def hosts(self, force=False):
            return hosts

        def hostgroups(self, force=False):
            return [{"groupid": "g1", "name": "g1"}]

    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    request = SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )
    db.set_scope_group("g1", True, ["h1"], "tester")

    result = api.scope_group_save("g1", request, {"selected": True, "hostids": []})

    assert result["hostids"] == []
    assert db.scope_selected_groupids() == {"g1"}
    assert db.scope_hostids_for_group("g1") == set()
    assert db.scope_managed_hostids() == set()


def test_auto_enroll_toggle_and_exclusion_guard(fresh_db, monkeypatch):
    """验证全局 auto_enroll 开关：
    1) 默认关闭时不自动纳管 Zabbix 新增主机；
    2) 开启开关时对历史未选主机打基线（不拉回）；
    3) 开启后已选组新增主机自动纳管并审计，未选组新增主机不受影响；
    4) 人工取消勾选的主机不会再次被自动拉回。
    """
    db = fresh_db
    hosts = [
        {"hostid": "h1", "host": "h1", "name": "h1", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.1", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
        {"hostid": "h2", "host": "h2", "name": "h2", "status": "0",
         "interfaces": [{"type": "1", "ip": "192.0.2.2", "available": "1"}],
         "hostgroups": [{"groupid": "g1", "name": "g1"}]},
    ]

    class FakeZbx:
        def hosts(self, force=False):
            return list(hosts)

        def hostgroups(self, force=False):
            return [{"groupid": "g1", "name": "g1"}, {"groupid": "g2", "name": "g2"}]

    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    request = SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )

    # 仅纳管 g1 下的 h1，未选 h2；g2 未选
    db.set_scope_group("g1", True, ["h1"], "tester")

    # 1. 默认 auto_enroll=0：即使 Zabbix 给 g1 加了 h3 也不会自动纳管
    hosts.append({
        "hostid": "h3", "host": "h3", "name": "h3", "status": "0",
        "interfaces": [{"type": "1", "ip": "192.0.2.3", "available": "1"}],
        "hostgroups": [{"groupid": "g1", "name": "g1"}],
    })
    assert service.sync_auto_enroll(actor="scheduler") == []
    assert db.scope_managed_hostids() == {"h1"}

    # 2. 手动开启 auto_enroll=1：此时已存在的未选旧主机 h2/h3 被记为基线，不被强行拉入
    api.settings_put(request, {"auto_enroll": 1})
    assert db.get_settings()["auto_enroll"] == "1"
    assert db.scope_managed_hostids() == {"h1"}

    # 3. 开启后 Zabbix 在已选组 g1 新增 h4，在未选组 g2 新增 h5
    hosts.append({
        "hostid": "h4", "host": "h4", "name": "h4-new", "status": "0",
        "interfaces": [{"type": "1", "ip": "192.0.2.4", "available": "1"}],
        "hostgroups": [{"groupid": "g1", "name": "g1"}],
    })
    hosts.append({
        "hostid": "h5", "host": "h5", "name": "h5-other", "status": "0",
        "interfaces": [{"type": "1", "ip": "192.0.2.5", "available": "1"}],
        "hostgroups": [{"groupid": "g2", "name": "g2"}],
    })
    enrolled = service.sync_auto_enroll(actor="scheduler")
    assert [e["hostid"] for e in enrolled] == ["h4"]
    assert db.scope_managed_hostids() == {"h1", "h4"}
    assert any(a["action"] == "自动纳管新增主机" and a["target"] == "h4-new" for a in db.list_audit(limit=10))

    # 4. 人工在纳管范围取消勾选 h4 后，即使 auto_enroll=1 也不会被重新拉回
    api.scope_group_save("g1", request, {"selected": True, "hostids": ["h1"]})
    assert db.scope_managed_hostids() == {"h1"}
    assert service.sync_auto_enroll(actor="scheduler") == []
    assert db.scope_managed_hostids() == {"h1"}



