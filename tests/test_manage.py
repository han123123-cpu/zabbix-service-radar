"""主机/主机组管理接口：校验、Zabbix 直写、看板侧联动清理与审计。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from backend import api, service


class FakeZbx:
    def __init__(self):
        self.groups = {
            "g1": {"groupid": "g1", "name": "组一", "hosts": [{"hostid": "h1", "name": "主机一"}]},
            "g2": {"groupid": "g2", "name": "空组", "hosts": []},
        }
        self.created_hosts = []
        self.renamed = []
        self.deleted = []
        self.moved = None
        self.seq = 100

    def all_hostgroups(self):
        return list(self.groups.values())

    def create_hostgroup(self, name):
        self.seq += 1
        gid = f"g{self.seq}"
        self.groups[gid] = {"groupid": gid, "name": name, "hosts": []}
        return gid

    def rename_hostgroup(self, groupid, name):
        self.groups[groupid]["name"] = name

    def delete_hostgroup(self, groupid):
        del self.groups[groupid]

    def create_host(self, host, name, group_ids, ip=""):
        self.seq += 1
        hid = f"h{self.seq}"
        self.created_hosts.append({"hostid": hid, "host": host, "name": name, "groups": list(group_ids), "ip": ip})
        return hid

    def rename_host(self, hostid, name):
        self.renamed.append((hostid, name))

    def update_host_groups(self, hostid, group_ids):
        self.moved = (hostid, list(group_ids))

    def delete_host(self, hostid):
        self.deleted.append(hostid)


CATALOG = [
    {"hostid": "h1", "host": "tech-1", "name": "主机一", "ip": "192.0.2.1",
     "groups": [{"groupid": "g1", "name": "组一"}], "managed": True},
]


@pytest.fixture()
def env(fresh_db, monkeypatch):
    fake = FakeZbx()
    monkeypatch.setattr(service, "zbx", lambda: fake)
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: CATALOG)
    request = SimpleNamespace(
        state=SimpleNamespace(actor="tester"),
        client=SimpleNamespace(host="127.0.0.1"),
    )
    return fresh_db, fake, request


# ---------------------------------------------------------------- 主机组

def test_group_system_flag(env):
    db, fake, req = env
    from backend.zabbix_api import ZabbixClient
    builtin_uuid = next(iter(ZabbixClient.BUILTIN_GROUP_UUIDS))
    fake.groups["g1"]["uuid"] = builtin_uuid
    fake.groups["g2"]["flags"] = "4"  # 自动发现组也算系统
    fake.groups["g3"] = {"groupid": "g3", "name": "自建组", "hosts": []}
    res = api.manage_groups()
    flags = {g["groupid"]: g["system"] for g in res["groups"]}
    assert flags == {"g1": True, "g2": True, "g3": False}


def test_group_create_and_duplicate(env):
    db, fake, req = env
    res = api.manage_group_create(req, {"name": "新组"})
    assert res["ok"] and res["groupid"] in fake.groups
    with pytest.raises(HTTPException) as ei:
        api.manage_group_create(req, {"name": "新组"})
    assert ei.value.status_code == 400
    with pytest.raises(HTTPException):
        api.manage_group_create(req, {"name": "   "})
    with pytest.raises(HTTPException):
        api.manage_group_create(req, {"name": "x" * 256})


def test_group_rename(env):
    db, fake, req = env
    api.manage_group_rename("g2", req, {"name": "空组改"})
    assert fake.groups["g2"]["name"] == "空组改"
    with pytest.raises(HTTPException) as ei:
        api.manage_group_rename("ghost", req, {"name": "x"})
    assert ei.value.status_code == 404
    with pytest.raises(HTTPException) as ei:
        api.manage_group_rename("g2", req, {"name": "组一"})
    assert ei.value.status_code == 400


def test_group_delete_guards_and_purge(env):
    db, fake, req = env
    with pytest.raises(HTTPException) as ei:
        api.manage_group_delete("g1", req)
    assert ei.value.status_code == 400 and "1 台主机" in ei.value.detail

    db.save_group_cfg("g2", {"interval": 300})
    db.execute("INSERT INTO scope_group(groupid, selected, updated_at, updated_by) VALUES('g2',1,'t','tester')")
    res = api.manage_group_delete("g2", req)
    assert res["ok"] and "g2" not in fake.groups
    assert db.get_group_cfg("g2") is None
    assert db.query("SELECT * FROM scope_group WHERE groupid='g2'") == []
    audits = db.list_audit(limit=10)
    assert any(a["action"] == "删除主机组" for a in audits)


# ---------------------------------------------------------------- 主机

def test_host_create_with_and_without_ip(env):
    db, fake, req = env
    res = api.manage_host_create(req, {"host": "tech-new", "name": "新主机", "groupids": ["g2"], "ip": "10.0.0.9"})
    assert res["ok"]
    created = fake.created_hosts[-1]
    assert created["ip"] == "10.0.0.9" and created["name"] == "新主机"

    api.manage_host_create(req, {"host": "tech-bare", "groupids": ["g2"]})
    created2 = fake.created_hosts[-1]
    assert created2["ip"] == "" and created2["name"] == "tech-bare"  # 可视化名称缺省回退技术名


def test_host_create_validation(env):
    db, fake, req = env
    with pytest.raises(HTTPException):
        api.manage_host_create(req, {"host": "", "groupids": ["g2"]})
    with pytest.raises(HTTPException):
        api.manage_host_create(req, {"host": "tech-x", "groupids": []})
    with pytest.raises(HTTPException):
        api.manage_host_create(req, {"host": "tech-x", "groupids": ["ghost"]})
    with pytest.raises(HTTPException):
        api.manage_host_create(req, {"host": "tech-1", "groupids": ["g2"]})  # 技术名重复
    with pytest.raises(ValueError):
        api.manage_host_create(req, {"host": "tech-x", "groupids": ["g2"], "ip": "999.1.1.1"})
    assert fake.created_hosts == []  # 非法请求一律不落地


def test_host_rename_only_visible_name(env):
    db, fake, req = env
    api.manage_host_rename("h1", req, {"name": "改个名字"})
    assert fake.renamed == [("h1", "改个名字")]
    with pytest.raises(HTTPException) as ei:
        api.manage_host_rename("ghost", req, {"name": "x"})
    assert ei.value.status_code == 404
    with pytest.raises(HTTPException):
        api.manage_host_rename("h1", req, {"name": " "})


def test_host_delete_purges_portal_rows(env):
    db, fake, req = env
    db.save_host_cfg("h1", {"host": "tech-1", "ip": "192.0.2.1", "source": "host"})
    db.upsert_service("h1", "tcp", 80, "open", "HTTP", "1.0", 3.0, "normal", "")
    db.execute("INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) VALUES('h1','g1',1,'t','tester')")

    res = api.manage_host_delete("h1", req)
    assert res["ok"] and fake.deleted == ["h1"]
    assert db.get_host_cfg("h1") is None
    assert db.query("SELECT * FROM svc WHERE hostid='h1'") == []
    assert db.query("SELECT * FROM scope_host WHERE hostid='h1'") == []
    audits = db.list_audit(limit=10)
    assert any(a["action"] == "删除主机" for a in audits)


def test_host_move_groups_and_scope_cleanup(env):
    db, fake, req = env
    db.execute("INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) VALUES('h1','g1',1,'t','tester')")
    res = api.manage_host_move("h1", req, {"groupids": ["g2"]})
    assert res["ok"] and fake.moved == ("h1", ["g2"])
    assert db.query("SELECT * FROM scope_host WHERE hostid='h1' AND groupid='g1'") == []
    assert any(a["action"] == "调整主机分组" for a in db.list_audit(limit=10))
    # 未变化时直接返回，不写 Zabbix
    fake.moved = None
    res2 = api.manage_host_move("h1", req, {"groupids": ["g1"]})
    assert res2.get("unchanged") and fake.moved is None


def test_host_move_validation(env):
    db, fake, req = env
    with pytest.raises(HTTPException) as ei:
        api.manage_host_move("h1", req, {"groupids": []})
    assert ei.value.status_code == 400
    with pytest.raises(HTTPException) as ei:
        api.manage_host_move("h1", req, {"groupids": ["ghost"]})
    assert ei.value.status_code == 400
    with pytest.raises(HTTPException) as ei:
        api.manage_host_move("h1", req, {"groupids": ["g1", "g1"]})
    assert ei.value.status_code == 400
    with pytest.raises(HTTPException) as ei:
        api.manage_host_move("ghost", req, {"groupids": ["g1"]})
    assert ei.value.status_code == 404
    assert fake.moved is None


def test_manage_group_order_save_and_cleanup(env):
    db, _fake, req = env
    res = api.manage_group_order(req, {"groupids": ["g2", "g1"]})
    assert res["ok"] and res["groupids"] == ["g2", "g1"]
    listed = api.manage_groups()["groups"]
    assert [g["groupid"] for g in listed[:2]] == ["g2", "g1"]
    assert any(a["action"] == "调整主机组排序" for a in db.list_audit(limit=10))
    # 删除空组 g2 时自动从 group_order 中清理，不留僵尸 ID
    api.manage_group_delete("g2", req)
    assert db.get_group_order() == ["g1"]


def test_manage_group_order_validation(env):
    _db, _fake, req = env
    for bad in ({"groupids": []}, {"groupids": "g1"}, {"groupids": ["g1", "g1"]}, {"groupids": [""]}):
        with pytest.raises(HTTPException) as ei:
            api.manage_group_order(req, bad)
        assert ei.value.status_code == 400


def test_host_move_preserves_managed_scope_to_target_group(env):
    """源组已纳管的主机移到新组时，自动迁移纳管状态到目标组，且不影响其他主机。"""
    db, fake, req = env
    # 源组 g1 已纳管 h1，目标组 g2 原本未勾选
    db.set_scope_group("g1", True, ["h1"], "tester")
    assert "h1" in db.scope_managed_hostids()

    res = api.manage_host_move("h1", req, {"groupids": ["g2"]})
    assert res["ok"] is True and res["scope_migrated"] is True
    assert fake.moved == ("h1", ["g2"])
    # 源组 g1 的勾选已清理，目标组 g2 自动勾选并保持 h1 已纳管
    assert db.scope_hostids_for_group("g1") == set()
    assert "g2" in db.scope_selected_groupids()
    assert db.scope_hostids_for_group("g2") == {"h1"}
    assert "h1" in db.scope_managed_hostids()

