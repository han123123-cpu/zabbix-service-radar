"""验证采集策略三模式切换、Proxy/主被动识别、模板导入/防呆挂接/健康自检与检索筛选。"""
from __future__ import annotations

import json
import pytest
import yaml

from backend import service, store, validation
from backend.zabbix_api import ZabbixClient


def test_collect_mode_three_tier_inheritance(fresh_db) -> None:
    """collect_mode 支持 全局 -> 主机组 -> 单机 三级继承，组/单机传空字符串恢复继承。"""
    assert store.effective_cfg("h1", ["g1"])["collect_mode"] == "hybrid"

    store.update_settings({"collect_mode": "radar"})
    assert store.effective_cfg("h1", ["g1"])["collect_mode"] == "radar"

    store.save_group_cfg("g1", validation.validate_patch({"collect_mode": "zabbix"}, context="分组配置"))
    eff_g = store.effective_cfg("h1", ["g1"])
    assert eff_g["collect_mode"] == "zabbix"
    assert eff_g["sources"]["collect_mode"] == {"level": "group", "groupid": "g1"}

    store.save_host_cfg("h1", validation.validate_patch({"collect_mode": "hybrid"}, context="主机配置"))
    eff_h = store.effective_cfg("h1", ["g1"])
    assert eff_h["collect_mode"] == "hybrid"
    assert eff_h["sources"]["collect_mode"] == {"level": "host"}

    # 单机传空串恢复继承分组级 zabbix
    store.save_host_cfg("h1", validation.validate_patch({"collect_mode": ""}, context="主机配置"))
    assert store.effective_cfg("h1", ["g1"])["collect_mode"] == "zabbix"

    with pytest.raises(validation.ConfigError):
        validation.validate_patch({"collect_mode": "invalid"}, context="全局配置")
    with pytest.raises(validation.ConfigError):
        validation.validate_patch({"collect_mode": ""}, context="全局配置")


def test_run_scan_collect_mode_radar_only_skips_zabbix_fallback(fresh_db, monkeypatch) -> None:
    """仅 Service Radar 模式下，直连不可达也不消费 Zabbix 模板兜底。"""
    host = {
        "hostid": "301", "host": "radar-only-1", "name": "RadarOnly-1", "ip": "10.0.0.51",
        "agent_ip": "10.0.0.51", "groups": [{"groupid": "10", "name": "G1"}],
        "managed": True, "enabled": True, "reachable": False, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80", "protos": "tcp", "collect_mode": "radar"})

    async def unreachable_scan(*args, **kwargs):
        return {"reachable": False, "aborted": False, "discovery": "network", "services": []}

    called = {"zbx": False}
    monkeypatch.setattr(service.scanner, "scan_host", unreachable_scan)
    monkeypatch.setattr(service, "_collect_host_active_inventory_from_zabbix_api",
                        lambda *a, **kw: called.__setitem__("zbx", True) or None)
    monkeypatch.setattr(service, "_collect_host_os_from_zabbix_api", lambda ids: {})
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    res = service.run_scan("301", "admin", "manual")
    assert res["ok"] is True
    assert res["collect_mode"] == "radar"
    assert res["discovery"] == "network"
    assert called["zbx"] is False


def test_run_scan_collect_mode_zabbix_only_zero_network_packets(fresh_db, monkeypatch) -> None:
    """仅 Zabbix 模板模式（零网络发包）：绝不调用 scanner.scan_host，即使无 IP 也能采集。"""
    host = {
        "hostid": "302", "host": "zbx-only-1", "name": "ZabbixOnly-1", "ip": "",
        "agent_ip": "", "groups": [{"groupid": "20", "name": "Isolated"}],
        "managed": True, "enabled": True, "reachable": False, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80", "protos": "tcp", "collect_mode": "hybrid"})
    store.save_group_cfg("20", {"collect_mode": "zabbix"})

    async def forbidden_scan(*args, **kwargs):
        raise AssertionError("纯 Zabbix 模板模式禁止发起任何网络探测！")

    enhanced = json.dumps({
        "host": "zbx-only-1",
        "os": {"pretty_name": "Ubuntu 24.04 LTS", "id": "ubuntu", "version_id": "24.04", "arch": "x86_64"},
        "ports": [
            {"proto": "tcp", "port": 22, "bind": "0.0.0.0", "service": "OpenSSH", "version": "9.6p1", "process": "sshd", "source": "dpkg"},
        ],
    })

    class FakeZbx:
        def call(self, method: str, params: dict):
            return [{"hostid": "302", "key_": service._ZBX_ENHANCED_PORTS_FILE_KEY, "lastvalue": enhanced, "status": "0", "state": "0"}]

    monkeypatch.setattr(service.scanner, "scan_host", forbidden_scan)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    res = service.run_scan("302", "admin", "manual")
    assert res["ok"] is True
    assert res["collect_mode"] == "zabbix"
    assert res["discovery"] == "zabbix_active"
    assert res["open_ports"] == 1
    assert store.get_host_os_map()["302"]["pretty_name"] == "Ubuntu 24.04 LTS"


def test_hybrid_priority_enhanced_script_then_native_zero_scan(fresh_db, monkeypatch) -> None:
    """混合模式下：1) 有增强脚本优先用脚本且 Radar 不发包；2) 无脚本但有原生模板时用原生兜底且不发包。"""
    host = {
        "hostid": "303", "host": "agent-with-script", "name": "AgentWithScript", "ip": "10.0.0.66",
        "agent_ip": "10.0.0.66", "groups": [{"groupid": "30", "name": "Prod"}],
        "managed": True, "enabled": True, "reachable": True, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80,11434", "protos": "tcp", "collect_mode": "hybrid"})

    async def forbidden_scan(*args, **kwargs):
        raise AssertionError("已有 Zabbix 采集脚本/模板数据时，Radar 不应再向目标机发起探测！")

    enhanced_payload = json.dumps({
        "host": "agent-with-script",
        "ports": [
            {"proto": "tcp", "port": 11434, "bind": "0.0.0.0", "service": "Ollama", "version": "0.40.11", "process": "ollama", "source": "binary"},
        ],
    })
    native_tcp = '[{"port": 80, "bind": "0.0.0.0"}]'

    state = {"has_enhanced": True}

    class FakeZbx:
        def call(self, method: str, params: dict):
            rows = [{"hostid": "303", "key_": "vfs.file.contents[/proc/net/tcp]", "lastvalue": native_tcp, "status": "0", "state": "0"}]
            if state["has_enhanced"]:
                rows.append({"hostid": "303", "key_": service._ZBX_ENHANCED_PORTS_FILE_KEY, "lastvalue": enhanced_payload, "status": "0", "state": "0"})
            return rows

    monkeypatch.setattr(service.scanner, "scan_host", forbidden_scan)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    # 1. 同时存在增强脚本与原生模板 -> 优先用增强脚本（拿到 Ollama 0.40.11），绝不直扫
    r1 = service.run_scan("303", "admin", "manual")
    assert r1["ok"] is True and r1["collect_mode"] == "hybrid" and r1["discovery"] == "zabbix_active"
    svcs1 = {s["port"]: dict(s) for s in store.query("SELECT * FROM svc WHERE hostid=?", ("303",))}
    assert 11434 in svcs1 and svcs1[11434]["service"] == "Ollama" and svcs1[11434]["version"] == "0.40.11"

    # 2. 去掉增强脚本，保留普通原生模板 -> 自动用原生模板兜底（80 端口），同样绝不直扫
    state["has_enhanced"] = False
    r2 = service.run_scan("303", "admin", "manual")
    assert r2["ok"] is True and r2["discovery"] == "zabbix_active"
    svcs2 = {s["port"]: dict(s) for s in store.query("SELECT * FROM svc WHERE hostid=?", ("303",)) if s["state"] == "open"}
    assert 80 in svcs2 and 11434 not in svcs2


def test_render_template_yaml_custom_history_and_installer_interval() -> None:
    fname, yml = service.render_zabbix_template_yaml("native_passive", history="30d")
    assert fname == "template_service_radar_native_passive.yaml"
    doc = yaml.safe_load(yml)
    for it in doc["zabbix_export"]["templates"][0]["items"]:
        assert it["history"] == "30d"
        assert str(it["trends"]) == "0"

    script = service.render_agent_installer_script(interval=45)
    assert "INTERVAL_MIN=45" in script

    with pytest.raises(ValueError):
        service.render_zabbix_template_yaml("native_passive", history="0")
    with pytest.raises(ValueError):
        service.render_agent_installer_script(interval=0)


def test_import_and_auto_match_link_templates_active_vs_passive(fresh_db, monkeypatch) -> None:
    """验证自动导入（6.0/7.0 规则适配）、智能按主/被动防呆匹配挂接与解绑。"""
    calls: list[tuple[str, dict]] = []

    class FakeClient:
        def version(self):
            return "7.0.32"

        def version_tuple(self):
            return (7, 0)

        def import_template_yaml(self, yaml_source: str):
            calls.append(("import", {"len": len(yaml_source)}))
            return True

        def templates_by_names(self, names):
            return [
                {"templateid": "t-act", "host": "Service Radar Native Active Linux", "name": "Service Radar Native Active Linux", "hosts": []},
                {"templateid": "t-pas", "host": "Service Radar Native Passive Linux", "name": "Service Radar Native Passive Linux", "hosts": []},
            ]

        def link_template_hosts(self, tid, hids):
            calls.append(("link", {"templateid": tid, "hostids": list(hids)}))

        def unlink_template_hosts(self, tid, hids, clear=False):
            calls.append(("unlink", {"templateid": tid, "hostids": list(hids), "clear": clear}))

    catalog = [
        {"hostid": "h-act", "name": "ActiveHost", "ip": "10.0.0.1", "groups": [], "managed": True, "agent_mode": "active"},
        {"hostid": "h-pas", "name": "PassiveHost", "ip": "10.0.0.2", "groups": [], "managed": True, "agent_mode": "passive"},
    ]
    monkeypatch.setattr(service, "zbx", lambda: FakeClient())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: catalog)
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    imp = service.import_zabbix_templates(["native_active", "native_passive"], history="7d", actor="alice")
    assert imp["ok"] is True and imp["succeeded"] == 2 and imp["history"] == "7d"

    lnk = service.link_zabbix_templates(hostids=["h-act", "h-pas"], action="link", auto_match=True, tier="native", actor="alice")
    assert lnk["updated"] == 2
    assert ("link", {"templateid": "t-act", "hostids": ["h-act"]}) in calls
    assert ("link", {"templateid": "t-pas", "hostids": ["h-pas"]}) in calls

    unl = service.link_zabbix_templates(key="native_passive", hostids=["h-pas"], action="unlink", clear=True, actor="alice")
    assert unl["updated"] == 1
    assert ("unlink", {"templateid": "t-pas", "hostids": ["h-pas"], "clear": True}) in calls

    # 验证智能主/被动匹配同样支持批量自动解绑
    catalog[0]["sr_templates"] = ["native_active"]
    unl_auto = service.link_zabbix_templates(hostids=["h-act"], action="unlink", auto_match=True, tier="native", clear=False, actor="alice")
    assert unl_auto["updated"] == 1
    assert ("unlink", {"templateid": "t-act", "hostids": ["h-act"], "clear": False}) in calls


def test_auto_tier_prefers_enhanced_and_falls_back_to_native_without_script(fresh_db, monkeypatch) -> None:
    """自动挂主机（tier='auto'）：有脚本挂增强，无脚本自动切原生并清理误挂增强，不可直连主机双挂并在自检时自动收敛。"""
    calls: list[tuple[str, str, list[str]]] = []

    class FakeClient:
        def templates_by_names(self, names):
            return [
                {"templateid": "t-na", "host": "Service Radar Native Active Linux", "name": "Service Radar Native Active Linux"},
                {"templateid": "t-np", "host": "Service Radar Native Passive Linux", "name": "Service Radar Native Passive Linux"},
                {"templateid": "t-ea", "host": "Service Radar Agent Enhanced Active Linux", "name": "Service Radar Agent Enhanced Active Linux"},
                {"templateid": "t-ep", "host": "Service Radar Agent Enhanced Passive Linux", "name": "Service Radar Agent Enhanced Passive Linux"},
            ]

        def call(self, method: str, params: dict):
            return []

        def link_template_hosts(self, tid, hids):
            calls.append(("link", tid, list(hids)))

        def unlink_template_hosts(self, tid, hids, clear=False):
            calls.append(("unlink", tid, list(hids)))

    catalog = [
        {"hostid": "h-yes", "name": "WithScript", "ip": "10.0.0.1", "agent_ip": "10.0.0.1", "groups": [], "managed": True, "agent_mode": "passive", "sr_templates": []},
        {"hostid": "h-no", "name": "NoScript", "ip": "10.0.0.2", "agent_ip": "10.0.0.2", "groups": [], "managed": True, "agent_mode": "passive", "sr_templates": ["enhanced_passive"]},
        {"hostid": "h-iso", "name": "IsolatedActive", "ip": "10.0.0.3", "agent_ip": "10.0.0.3", "groups": [], "managed": True, "agent_mode": "active", "sr_templates": []},
    ]

    async def fake_probe(ip: str, timeout: float = 1.5):
        if ip == "10.0.0.1":
            return True
        if ip == "10.0.0.2":
            return False
        return None

    monkeypatch.setattr(service, "zbx", lambda: FakeClient())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: catalog)
    monkeypatch.setattr(service.scanner, "probe_zabbix_enhanced_script", fake_probe)
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    res = service.link_zabbix_templates(hostids=["h-yes", "h-no", "h-iso"], action="link", auto_match=True, tier="auto", actor="alice")
    assert res["updated"] == 3
    # 有脚本被动主机 -> 只挂增强被动
    assert ("link", "t-ep", ["h-yes"]) in calls
    # 无脚本被动主机 -> 自动切到原生被动，并顺手清理误挂的增强被动
    assert ("link", "t-np", ["h-no"]) in calls
    assert ("unlink", "t-ep", ["h-no"]) in calls
    # 不可直连探测的单向主动主机 -> 同时挂增强主动 + 原生主动
    assert ("link", "t-ea", ["h-iso"]) in calls
    assert ("link", "t-na", ["h-iso"]) in calls

    # 解绑 tier='auto' 自动解除该主机全部已关联内置模板
    catalog[0]["sr_templates"] = ["enhanced_passive"]
    calls.clear()
    res_unl = service.link_zabbix_templates(hostids=["h-yes"], action="unlink", auto_match=True, tier="auto", clear=True, actor="alice")
    assert res_unl["updated"] == 1
    assert ("unlink", "t-ep", ["h-yes"]) in calls


def test_zabbix_templates_health_summarizes_ok_pending_and_error(monkeypatch) -> None:
    fake_status = {
        "hosts": [
            {"hostid": "h1", "name": "OK-Host", "ip": "10.0.0.1", "proxy_name": "ProxyA", "agent_mode": "passive", "sr_templates": ["native_passive"]},
            {"hostid": "h2", "name": "Pend-Host", "ip": "10.0.0.2", "proxy_name": "", "agent_mode": "active", "sr_templates": ["native_active"]},
            {"hostid": "h3", "name": "Err-Host", "ip": "10.0.0.3", "proxy_name": "ProxyB", "agent_mode": "passive", "sr_templates": ["enhanced_passive"]},
        ],
    }

    class FakeZbx:
        def call(self, method: str, params: dict):
            return [
                {"hostid": "h1", "key_": "vfs.file.contents[/proc/net/tcp]", "name": "TCP", "status": "0", "state": "0", "error": "", "lastclock": "1765249000", "lastvalue": '[{"port":22,"bind":"0.0.0.0"}]'},
                {"hostid": "h2", "key_": "vfs.file.contents[/proc/net/tcp]", "name": "TCP", "status": "0", "state": "0", "error": "", "lastclock": "0", "lastvalue": ""},
                {"hostid": "h3", "key_": service._ZBX_ENHANCED_PORTS_FILE_KEY, "name": "Enhanced", "status": "0", "state": "1", "error": "Cannot open file: No such file or directory", "lastclock": "0", "lastvalue": ""},
            ]

    monkeypatch.setattr(service, "zabbix_templates_status", lambda: fake_status)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())

    res = service.zabbix_templates_health()
    assert res["summary"] == {"hosts_total": 3, "ok": 1, "pending": 1, "error": 1}
    # 错误主机排最前方便排障
    assert res["hosts"][0]["hostid"] == "h3" and res["hosts"][0]["health"] == "error"
    assert "No such file" in res["hosts"][0]["items"][0]["error"]


def test_search_and_inventory_filter_by_discovery_and_proxy(fresh_db, monkeypatch) -> None:
    catalog = [
        {"hostid": "h1", "host": "direct-1", "name": "Direct-1", "ip": "10.0.0.1", "managed": True,
         "groups": [{"groupid": "1", "name": "Prod"}], "discovery": "agent_proc", "proxy_id": "", "proxy_name": ""},
        {"hostid": "h2", "host": "proxy-1", "name": "Proxy-1", "ip": "10.0.0.2", "managed": True,
         "groups": [{"groupid": "1", "name": "Prod"}], "discovery": "zabbix_active", "proxy_id": "99", "proxy_name": "DMZ-Proxy"},
    ]
    store.upsert_service("h1", "tcp", 80, "open", "nginx", "1.24.0", 2.0, "normal", "", protocol="HTTP/1.1")
    store.upsert_service("h2", "tcp", 22, "open", "OpenSSH", "8.9p1", None, "normal", "", protocol="SSH-2.0")
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: catalog)
    monkeypatch.setattr(service, "_collect_host_os_from_zabbix_api", lambda ids: {})

    s_zbx = service.service_search(discovery="zabbix_active")
    assert len(s_zbx["rows"]) == 1 and s_zbx["rows"][0]["hostid"] == "h2"
    assert s_zbx["rows"][0]["proxy_name"] == "DMZ-Proxy"

    s_direct = service.service_search(proxy="direct")
    assert len(s_direct["rows"]) == 1 and s_direct["rows"][0]["hostid"] == "h1"

    inv_proxy = service.inventory_services(proxy="DMZ-Proxy")
    assert inv_proxy["total"] == 1
    assert inv_proxy["items"][0]["proxy_name"] == "DMZ-Proxy"
    assert inv_proxy["items"][0]["discovery"] == "zabbix_active"


def test_zabbix_client_proxy_and_agent_mode_compat_60_and_70(monkeypatch) -> None:
    """验证 Zabbix 6.0 (proxy_hostid) 与 7.0 (monitored_by/proxyid) 均能准确识别 Proxy 与主被动模式。"""
    c7 = ZabbixClient(url="http://mock", user="u", password="p")
    monkeypatch.setattr(c7, "version", lambda: "7.0.32")
    monkeypatch.setattr(c7, "call", lambda m, p=None: (
        [{"proxyid": "5", "name": "BJ-Proxy"}] if m == "proxy.get" else
        [{"hostid": "1", "host": "h1", "name": "H1", "monitored_by": "1", "proxyid": "5",
          "interfaces": [{"type": "1", "ip": "10.0.0.1"}],
          "parentTemplates": [{"templateid": "10", "name": "Linux by Zabbix agent active"}]}]
    ))
    h7 = c7.hosts(force=True)[0]
    assert h7["proxy_id"] == "5" and h7["proxy_name"] == "BJ-Proxy"
    assert service._infer_host_agent_mode(h7, h7["parentTemplates"]) == "active"

    c6 = ZabbixClient(url="http://mock", user="u", password="p")
    monkeypatch.setattr(c6, "version", lambda: "6.0.41")
    monkeypatch.setattr(c6, "call", lambda m, p=None: (
        [{"proxyid": "8", "host": "SH-Proxy"}] if m == "proxy.get" else
        [{"hostid": "2", "host": "h2", "name": "H2", "proxy_hostid": "8",
          "interfaces": [{"type": "1", "ip": "10.0.0.2"}],
          "parentTemplates": [{"templateid": "11", "name": "Linux by Zabbix agent"}]}]
    ))
    h6 = c6.hosts(force=True)[0]
    assert h6["proxy_id"] == "8" and h6["proxy_name"] == "SH-Proxy"
    assert service._infer_host_agent_mode(h6, h6["parentTemplates"]) == "passive"
