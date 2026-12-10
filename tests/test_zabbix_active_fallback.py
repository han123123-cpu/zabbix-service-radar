"""验证 Zabbix 原生 Active 模板与单向/Proxy 隔离主机兜底采集链路。"""
from __future__ import annotations

import json
import pathlib
import re

import yaml

from backend import scanner, service, store


def test_parse_zabbix_packages_json_and_text() -> None:
    """同时兼容 Zabbix 6.4/7.0 的 system.sw.packages.get (JSON) 与 6.0/7.0 的 system.sw.packages (文本)。"""
    raw_json = json.dumps([
        {"name": "openssh-server", "manager": "dpkg", "version": "1:9.6p1-3ubuntu13.14", "arch": "amd64"},
        {"name": "postgresql-16", "manager": "dpkg", "version": "16.4-0ubuntu0.24.04.2", "arch": "amd64"},
    ])
    raw_dpkg = "[dpkg] nginx 1.18.0-6ubuntu14.5, openssh-server 1:8.9p1-3ubuntu0.1, mysql-server-8.0 8.0.46-0ubuntu0.24.04.5"
    raw_rpm = "[rpm] mariadb-server-3:10.5.22-1.el9_2.x86_64, redis-6.2.7-1.el9.aarch64, httpd-2.4.57-8.el9.x86_64"

    pkgs = scanner.parse_zabbix_packages(raw_json=raw_json, raw_text=f"{raw_dpkg}\n{raw_rpm}")
    # JSON 优先级高于纯文本，且 epoch (1:) 与 rpm 架构后缀 (.x86_64/.aarch64) 均被清洗
    assert pkgs["openssh-server"] == "9.6p1-3ubuntu13.14"
    assert pkgs["postgresql-16"] == "16.4-0ubuntu0.24.04.2"
    assert pkgs["nginx"] == "1.18.0-6ubuntu14.5"
    assert pkgs["mysql-server-8.0"] == "8.0.46-0ubuntu0.24.04.5"
    assert pkgs["mariadb-server"] == "10.5.22-1.el9_2"
    assert pkgs["redis"] == "6.2.7-1.el9"
    assert pkgs["httpd"] == "2.4.57-8.el9"


def test_infer_service_from_packages_versions_and_prefixed_pkgs() -> None:
    pkgs = {
        "openssh-server": "9.6p1-3ubuntu13.14",
        "nginx-core": "1.24.0-2ubuntu7.1",
        "mysql-server-8.0": "8.0.46-0ubuntu0.24.04.5",
        "postgresql-16": "16.4-1.pgdg22.04+1",
        "redis-server": "7.0.15-1ubuntu0.24.04.1",
        "zabbix-agent2": "7.0.10-1+ubuntu22.04",
    }
    assert scanner.infer_service_from_packages(22, "tcp", pkgs) == ("OpenSSH", "9.6p1-3ubuntu13.14", "SSH-2.0")
    assert scanner.infer_service_from_packages(80, "tcp", pkgs) == ("nginx", "1.24.0-2ubuntu7.1", "HTTP")
    assert scanner.infer_service_from_packages(443, "tcp", pkgs) == ("nginx", "1.24.0-2ubuntu7.1", "HTTPS")
    assert scanner.infer_service_from_packages(3306, "tcp", pkgs) == ("MySQL", "8.0.46-0ubuntu0.24.04.5", "MySQL")
    assert scanner.infer_service_from_packages(5432, "tcp", pkgs) == ("PostgreSQL", "16.4-1.pgdg22.04+1", "PostgreSQL")
    assert scanner.infer_service_from_packages(6379, "tcp", pkgs) == ("Redis", "7.0.15-1ubuntu0.24.04.1", "Redis")
    # 10050 优先使用 Zabbix 原生 agent.version，缺失时回退软件包
    assert scanner.infer_service_from_packages(10050, "tcp", pkgs, agent_version="7.0.32") == ("Zabbix Agent", "7.0.32", "Zabbix")
    assert scanner.infer_service_from_packages(10050, "tcp", pkgs) == ("Zabbix Agent", "7.0.10-1+ubuntu22.04", "Zabbix")
    assert scanner.infer_service_from_packages(18888, "tcp", pkgs) is None


    # 同时验证 dpkg 无版本号包名列表也能用于识别服务类型
    bare_pkgs = scanner.parse_zabbix_packages(raw_text="[dpkg] apache2, mysql-server-8.0, openssh-server")
    assert scanner.infer_service_from_packages(80, "tcp", bare_pkgs) == ("Apache httpd", "", "HTTP")
    assert scanner.infer_service_from_packages(3306, "tcp", bare_pkgs) == ("MySQL", "", "MySQL")
    assert scanner.infer_service_from_packages(22, "tcp", bare_pkgs) == ("OpenSSH", "", "SSH-2.0")


_PROC_TCP_SAMPLE = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 00000000 100 0 0 10 0
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 00000000 100 0 0 10 0
   2: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1003 1 00000000 100 0 0 10 0
   3: 00000000:22B8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1004 1 00000000 100 0 0 10 0
   4: 00000000:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1005 1 00000000 100 0 0 10 0
   5: 00000000:C350 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1006 1 00000000 100 0 0 10 0
"""
# 端口对应：0016=22, 0050=80, 0CEA=3306 (127.0.0.1), 22B8=8888, 270F=9999(黑名单), C350=50000(临时高端口)

_PROC_UDP_SAMPLE = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:007B 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2001 2 00000000 0
   1: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2002 2 00000000 0
"""
# 端口对应：007B=123 (NTP/chrony), 14E9=5353 (WEAK_UDP 应过滤)


def test_run_scan_falls_back_to_zabbix_active_for_isolated_host(fresh_db, monkeypatch) -> None:
    """Proxy 隔离 / 单向 Active 主机直连不可达时，自动消费 Zabbix 原生 Active 监控项并输出标准 CPE 2.3。"""
    host = {
        "hostid": "201",
        "host": "dmz-active-01",
        "name": "DMZ-单向主机-01",
        "ip": "10.99.0.10",
        "agent_ip": "10.99.0.10",
        "groups": [{"groupid": "77", "name": "DMZ-Proxy"}],
        "managed": True,
        "enabled": True,
        "reachable": False,
        "discovery": "",
    }
    store.set_scope_group("77", True, ["201"], "admin")
    fresh_db.update_settings({"port_spec": "80,443", "protos": "tcp,udp", "blacklist": "9999"})

    # 模拟直连网络与被动 Agent 均不可达
    async def unreachable_scan(*args, **kwargs):
        return {"reachable": False, "aborted": False, "discovery": "network", "services": []}

    class FakeZbx:
        def call(self, method: str, params: dict):
            assert method == "item.get"
            return [
                {"key_": "vfs.file.contents[/proc/net/tcp]", "lastvalue": _PROC_TCP_SAMPLE, "status": "0", "state": "0"},
                {"key_": "vfs.file.contents[/proc/net/udp]", "lastvalue": _PROC_UDP_SAMPLE, "status": "0", "state": "0"},
                {"key_": "system.uname", "lastvalue": "Linux dmz-active-01 5.15.0-177-generic #187-Ubuntu SMP x86_64", "status": "0", "state": "0"},
                {
                    "key_": "vfs.file.contents[/etc/os-release]",
                    "lastvalue": 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nID=ubuntu\nVERSION_ID="22.04"\n',
                    "status": "0",
                    "state": "0",
                },
                {
                    "key_": "system.sw.packages",
                    "lastvalue": "[dpkg] openssh-server 1:9.6p1-3ubuntu13.14, nginx 1.18.0-6ubuntu14.5, mysql-server-8.0 8.0.46-0ubuntu0.24.04.5, chrony 4.2-2ubuntu2",
                    "status": "0",
                    "state": "0",
                },
                {"key_": "agent.version", "lastvalue": "6.0.32", "status": "0", "state": "0"},
            ]

    monkeypatch.setattr(service.scanner, "scan_host", unreachable_scan)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    res = service.run_scan("201", actor="admin", triggered_by="manual")
    assert res["ok"] is True
    assert res["discovery"] == "zabbix_active"
    assert res["open_ports"] == 5  # tcp: 22, 80, 3306, 8888 + udp: 123 (过滤 9999 黑名单、50000 临时口、5353 弱 UDP)

    # host_state 持久化 discovery 与 os_info
    hs = store.host_states()["201"]
    assert hs["reachable"] == 1
    assert hs["discovery"] == "zabbix_active"
    os_map = store.get_host_os_map()
    assert os_map["201"]["source"] == "zabbix_active"
    assert os_map["201"]["pretty_name"] == "Ubuntu 22.04.5 LTS"
    assert os_map["201"]["arch"] == "x86_64"

    # /api/inventory/services?only_with_version=true 自动输出干净版本与标准 CPE 2.3
    inv = service.inventory_services(only_with_version=True)
    by_port = {(i["proto"], i["port"]): i for i in inv["items"]}
    assert ("tcp", 22) in by_port
    assert by_port[("tcp", 22)]["service"] == "OpenSSH"
    assert by_port[("tcp", 22)]["version"] == "9.6p1"
    assert by_port[("tcp", 22)]["distro_patch"] == "3ubuntu13.14"
    assert by_port[("tcp", 22)]["cpe23"] == "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"

    assert by_port[("tcp", 80)]["service"] == "nginx"
    assert by_port[("tcp", 80)]["version"] == "1.18.0"
    assert by_port[("tcp", 80)]["cpe23"] == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"

    # 仅本机回环监听的 3306 通过软件包交叉匹配同样产出精确 MySQL 版本与 CPE 2.3
    assert by_port[("tcp", 3306)]["service"] == "MySQL"
    assert by_port[("tcp", 3306)]["version"] == "8.0.46"
    assert by_port[("tcp", 3306)]["cpe23"] == "cpe:2.3:a:oracle:mysql:8.0.46:*:*:*:*:*:*:*"

    assert by_port[("udp", 123)]["service"] == "chrony"
    assert by_port[("udp", 123)]["version"] == "4.2"
    assert by_port[("udp", 123)]["os"]["source"] == "zabbix_active"


def test_zabbix_active_stopped_port_becomes_abnormal(fresh_db, monkeypatch) -> None:
    """Active 上报的全量端口在下一轮消失时，应正确转为 abnormal 而不是被误删。"""
    host = {
        "hostid": "202", "host": "dmz-02", "name": "DMZ-02", "ip": "10.99.0.11",
        "agent_ip": "10.99.0.11", "groups": [{"groupid": "77", "name": "DMZ-Proxy"}],
        "managed": True, "enabled": True, "reachable": False, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80", "protos": "tcp"})

    async def unreachable_scan(*args, **kwargs):
        return {"reachable": False, "aborted": False, "discovery": "network", "services": []}

    tcp_round = [
        _PROC_TCP_SAMPLE,  # 第 1 轮有 22/80/3306/8888
        "\n".join(_PROC_TCP_SAMPLE.splitlines()[:2]) + "\n",  # 第 2 轮仅剩 22（80/3306/8888 停服）
    ]
    idx = {"n": 0}

    class FakeZbx:
        def call(self, method: str, params: dict):
            cur = tcp_round[idx["n"]]
            return [{"hostid": "202", "key_": "vfs.file.contents[/proc/net/tcp]", "lastvalue": cur, "status": "0", "state": "0"}]

    monkeypatch.setattr(service.scanner, "scan_host", unreachable_scan)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    r1 = service.run_scan("202", "admin", "manual")
    assert r1["open_ports"] == 5  # 22,80,3306,8888,9999（未设黑名单）
    idx["n"] = 1
    r2 = service.run_scan("202", "admin", "manual")
    assert r2["discovery"] == "zabbix_active"
    assert r2["open_ports"] == 1
    assert r2["abnormal_ports"] == 4


def test_hybrid_falls_back_to_direct_scan_when_no_zabbix_template_data(fresh_db, monkeypatch) -> None:
    """混合模式下，若 Zabbix 数据库里既无增强脚本也无原生模板数据，自动回退 Radar 直扫。"""
    host = {
        "hostid": "203", "host": "direct-01", "name": "Direct-01", "ip": "10.0.0.10",
        "agent_ip": "10.0.0.10", "groups": [{"groupid": "1", "name": "Prod"}],
        "managed": True, "enabled": True, "reachable": True, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80", "protos": "tcp"})

    async def reachable_scan(*args, **kwargs):
        return {
            "reachable": True,
            "aborted": False,
            "discovery": "network",
            "services": [
                {"port": 80, "proto": "tcp", "state": "open", "rt_ms": 1.2,
                 "service": "nginx", "version": "1.26.1", "detail": "HTTP/1.1 200 OK", "protocol": "HTTP/1.1"},
            ],
        }

    called = {"zbx_check": False}

    def no_zbx_data(*args, **kwargs):
        called["zbx_check"] = True
        return None

    monkeypatch.setattr(service.scanner, "scan_host", reachable_scan)
    monkeypatch.setattr(service, "_collect_host_active_inventory_from_zabbix_api", no_zbx_data)
    monkeypatch.setattr(service, "_collect_host_os_from_zabbix_api", lambda ids: {})
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    r = service.run_scan("203", "admin", "manual")
    assert called["zbx_check"] is True
    assert r["discovery"] == "network"
    assert store.host_states()["203"]["discovery"] == "network"


def test_active_and_passive_templates_yaml_valid_and_conflict_free() -> None:
    """导出的 Zabbix 主动/被动双模板必须均为合法 6.0 YAML、UUID 互不冲突且不与官方 Linux 模板冲突。"""
    zbx_dir = pathlib.Path(__file__).resolve().parents[1] / "config" / "zabbix"
    specs = [
        ("template_service_radar_native_active.yaml", "ZABBIX_ACTIVE"),
        ("template_service_radar_native_passive.yaml", "ZABBIX_PASSIVE"),
    ]
    all_tpl_and_item_uuids: list[str] = []
    for filename, expected_type in specs:
        tpl_path = zbx_dir / filename
        assert tpl_path.is_file()
        doc = yaml.safe_load(tpl_path.read_text(encoding="utf-8"))
        export = doc["zabbix_export"]
        assert export["version"] == "6.0"
        tpl = export["templates"][0]
        items = tpl["items"]
        assert len(items) == 6

        uuids = [export["groups"][0]["uuid"], tpl["uuid"]] + [i["uuid"] for i in items]
        assert len(set(uuids)) == len(uuids)
        for u in uuids:
            assert re.fullmatch(r"[0-9a-f]{32}", u), f"Invalid Zabbix UUID: {u}"
        all_tpl_and_item_uuids.extend([tpl["uuid"]] + [i["uuid"] for i in items])

        keys = {i["key"] for i in items}
        # 绝不重复定义官方模板已有的 system.uname / agent.version / 裸 system.sw.packages(.get)，防止叠加挂接冲突
        assert "system.uname" not in keys
        assert "agent.version" not in keys
        assert "system.sw.packages" not in keys
        assert "system.sw.packages.get" not in keys
        assert "vfs.file.contents[/proc/net/tcp]" in keys
        assert "vfs.file.contents[/etc/os-release]" in keys
        assert service._ZBX_SR_PACKAGES_KEY in keys
        for i in items:
            assert i["type"] == expected_type
            assert i["value_type"] == "TEXT"
            assert str(i["trends"]) == "0"
            if i["key"].startswith("vfs.file.contents["):
                prep = i.get("preprocessing") or []
                assert len(prep) == 1 and prep[0]["type"] == "JAVASCRIPT"
                js = prep[0]["parameters"][0]
                # 严守 Zabbix 6.0/7.0 Duktape ES5.1 规范：不使用 let/const/箭头函数
                assert "=>" not in js
                assert "const " not in js
                assert "let " not in js
    # 两份模板同时导入同一台 Zabbix Server 时，模板与监控项 UUID 不得重复
    assert len(set(all_tpl_and_item_uuids)) == len(all_tpl_and_item_uuids)


def test_run_scan_consumes_preprocessed_json_from_zabbix_template(fresh_db, monkeypatch) -> None:
    """验证后端无缝消费 Zabbix 模板 JS 预处理后写入数据库的干净 JSON（端口表 + os-release）。"""
    host = {
        "hostid": "204", "host": "proxy-json-01", "name": "Proxy-JSON-01", "ip": "10.88.0.10",
        "agent_ip": "10.88.0.10", "groups": [{"groupid": "88", "name": "ProxyZone"}],
        "managed": True, "enabled": True, "reachable": False, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80", "protos": "tcp,udp"})

    async def unreachable_scan(*args, **kwargs):
        return {"reachable": False, "aborted": False, "discovery": "network", "services": []}

    class FakeZbx:
        def call(self, method: str, params: dict):
            return [
                {"hostid": "204", "key_": "vfs.file.contents[/proc/net/tcp6]",
                 "lastvalue": '[{"port":22,"bind":"::"},{"port":80,"bind":"::"},{"port":3306,"bind":"127.0.0.1"}]',
                 "status": "0", "state": "0"},
                {"hostid": "204", "key_": "vfs.file.contents[/proc/net/udp6]",
                 "lastvalue": '[{"port":123,"bind":"::1"}]', "status": "0", "state": "0"},
                {"hostid": "204", "key_": "vfs.file.contents[/etc/os-release]",
                 "lastvalue": '{"PRETTY_NAME":"Kylin Linux Advanced Server V10","NAME":"Kylin Linux Advanced Server","ID":"kylin","VERSION_ID":"V10"}',
                 "status": "0", "state": "0"},
                {"hostid": "204", "key_": service._ZBX_SR_PACKAGES_KEY,
                 "lastvalue": "[rpm] openssh-server-8.2p1-9.p08.ky10.aarch64, nginx-1:1.21.5-2.ky10.aarch64, mariadb-server-3:10.3.9-9.ky10.aarch64",
                 "status": "0", "state": "0"},
            ]

    monkeypatch.setattr(service.scanner, "scan_host", unreachable_scan)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    res = service.run_scan("204", "admin", "manual")
    assert res["discovery"] == "zabbix_active"
    assert res["open_ports"] == 4
    inv = service.inventory_services(only_with_version=True)
    by_port = {(i["proto"], i["port"]): i for i in inv["items"]}
    assert by_port[("tcp", 22)]["service"] == "OpenSSH"
    assert by_port[("tcp", 22)]["version"] == "8.2p1"
    assert by_port[("tcp", 80)]["service"] == "nginx"
    assert by_port[("tcp", 80)]["version"] == "1.21.5"
    assert by_port[("tcp", 3306)]["service"] == "MariaDB"
    assert by_port[("tcp", 3306)]["version"] == "10.3.9"
    assert by_port[("tcp", 22)]["os"]["id"] == "kylin"
    assert by_port[("tcp", 22)]["os"]["pretty_name"] == "Kylin Linux Advanced Server V10"


def test_run_scan_prefers_enhanced_biz_ports_info_for_source_compiled_services(fresh_db, monkeypatch) -> None:
    """验证安装了 agent/install-linux.sh 的 Proxy/单向主机，能通过 biz.ports.info 精准产出源码编译服务版本与 CPE 2.3。"""
    host = {
        "hostid": "205", "host": "proxy-src-01", "name": "Proxy-源码机-01", "ip": "10.88.0.20",
        "agent_ip": "10.88.0.20", "groups": [{"groupid": "88", "name": "ProxyZone"}],
        "managed": True, "enabled": True, "reachable": False, "discovery": "",
    }
    fresh_db.update_settings({"port_spec": "80", "protos": "tcp"})

    async def unreachable_scan(*args, **kwargs):
        return {"reachable": False, "aborted": False, "discovery": "network", "services": []}

    enhanced_payload = json.dumps({
        "generated_at": 1765249000,
        "host": "proxy-src-01",
        "source": "zabbix-port-info/1",
        "truncated": False,
        "ports": [
            {"proto": "tcp", "port": 3306, "address": "::", "process": "mysqld", "service": "MySQL",
             "version": "8.0.36", "version_source": "binary", "container": ""},
            {"proto": "tcp", "port": 8088, "address": "0.0.0.0", "process": "nginx", "service": "nginx",
             "version": "1.24.0", "version_source": "binary", "container": "a1b2c3d4e5f6"},
            {"proto": "tcp", "port": 8080, "address": "0.0.0.0", "process": "java", "service": "Apache Tomcat",
             "version": "9.0.85", "version_source": "tomcat-home", "container": ""},
        ],
    })

    class FakeZbx:
        def call(self, method: str, params: dict):
            return [
                {"hostid": "205", "key_": service._ZBX_ENHANCED_PORTS_FILE_KEY, "lastvalue": enhanced_payload, "status": "0", "state": "0"},
                {"hostid": "205", "key_": "vfs.file.contents[/etc/os-release]",
                 "lastvalue": '{"PRETTY_NAME":"Kylin Linux Advanced Server V10","ID":"kylin","VERSION_ID":"V10"}',
                 "status": "0", "state": "0"},
            ]

    monkeypatch.setattr(service.scanner, "scan_host", unreachable_scan)
    monkeypatch.setattr(service, "zbx", lambda: FakeZbx())
    monkeypatch.setattr(service, "host_catalog", lambda **kwargs: [host])
    monkeypatch.setattr(service, "invalidate_overview_cache", lambda: None)

    res = service.run_scan("205", "admin", "manual")
    assert res["discovery"] == "zabbix_active"
    assert res["open_ports"] == 3

    inv = service.inventory_services(only_with_version=True)
    by_port = {(i["proto"], i["port"]): i for i in inv["items"]}
    assert by_port[("tcp", 3306)]["service"] == "MySQL"
    assert by_port[("tcp", 3306)]["version"] == "8.0.36"
    assert by_port[("tcp", 3306)]["cpe23"] == "cpe:2.3:a:oracle:mysql:8.0.36:*:*:*:*:*:*:*"
    # 即使源码编译的 nginx 跑在非标端口 8088，也能精准识别出服务与版本！
    assert by_port[("tcp", 8088)]["service"] == "nginx"
    assert by_port[("tcp", 8088)]["version"] == "1.24.0"
    assert by_port[("tcp", 8088)]["cpe23"] == "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    assert by_port[("tcp", 8080)]["service"] == "Apache Tomcat"
    assert by_port[("tcp", 8080)]["version"] == "9.0.85"


def test_enhanced_templates_yaml_valid_and_uuids_unique() -> None:
    """全部 4 份 Zabbix 模板（2 原生 + 2 增强）的模板与监控项 UUID 全局唯一且合法。"""
    zbx_dir = pathlib.Path(__file__).resolve().parents[1] / "config" / "zabbix"
    all_files = [
        ("template_service_radar_native_active.yaml", "ZABBIX_ACTIVE", 6),
        ("template_service_radar_native_passive.yaml", "ZABBIX_PASSIVE", 6),
        ("template_service_radar_agent_enhanced_active.yaml", "ZABBIX_ACTIVE", 1),
        ("template_service_radar_agent_enhanced_passive.yaml", "ZABBIX_PASSIVE", 1),
    ]
    seen_uuids: list[str] = []
    for filename, expected_type, expected_count in all_files:
        doc = yaml.safe_load((zbx_dir / filename).read_text(encoding="utf-8"))
        assert doc["zabbix_export"]["version"] == "6.0"
        tpl = doc["zabbix_export"]["templates"][0]
        items = tpl["items"]
        assert len(items) == expected_count
        seen_uuids.append(tpl["uuid"])
        for it in items:
            assert it["type"] == expected_type
            assert re.fullmatch(r"[0-9a-f]{32}", it["uuid"])
            seen_uuids.append(it["uuid"])
    assert len(set(seen_uuids)) == len(seen_uuids)


def test_single_file_agent_installer_embedded_script_synced() -> None:
    """单文件 agent/install-linux.sh 内嵌的采集脚本必须与 agent/zabbix_port_info.py 保持一致，且不重启任何服务。"""
    root = pathlib.Path(__file__).resolve().parents[1]
    sh_text = (root / "agent" / "install-linux.sh").read_text(encoding="utf-8")
    py_text = (root / "agent" / "zabbix_port_info.py").read_text(encoding="utf-8")
    if not py_text.endswith("\n"):
        py_text += "\n"
    m = re.search(r"<<'__SR_PORT_INFO_PY__'\n(.*?)__SR_PORT_INFO_PY__\n", sh_text, re.S)
    assert m is not None
    assert m.group(1) == py_text
    assert "systemctl restart" not in sh_text
    assert "/etc/zabbix/" not in sh_text
    assert "--uninstall" in sh_text
