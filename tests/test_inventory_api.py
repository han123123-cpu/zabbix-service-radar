"""漏洞匹配专用资产导出接口 /api/inventory/services 单元测试。"""
from __future__ import annotations

import pytest

from backend import api, main, scanner, service, store


@pytest.mark.parametrize(
    "svc_name,raw,exp_vendor,exp_product,exp_ver,exp_patch,exp_cpe",
    [
        (
            "OpenSSH",
            "9.6p1 Ubuntu-3ubuntu13.20",
            "openbsd",
            "openssh",
            "9.6p1",
            "Ubuntu-3ubuntu13.20",
            "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*",
        ),
        (
            "MySQL",
            "8.0.46-0ubuntu0.24.04.5",
            "oracle",
            "mysql",
            "8.0.46",
            "0ubuntu0.24.04.5",
            "cpe:2.3:a:oracle:mysql:8.0.46:*:*:*:*:*:*:*",
        ),
        (
            "nginx",
            "1.18.0 (Ubuntu)",
            "f5",
            "nginx",
            "1.18.0",
            "Ubuntu",
            "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
        ),
        (
            "Apache httpd",
            "2.4.58 (Ubuntu)",
            "apache",
            "http_server",
            "2.4.58",
            "Ubuntu",
            "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
        ),
        (
            "Zabbix Agent",
            "7.0.32",
            "zabbix",
            "zabbix",
            "7.0.32",
            "",
            "cpe:2.3:a:zabbix:zabbix:7.0.32:*:*:*:*:*:*:*",
        ),
        (
            "Kubernetes API",
            "v1.29.3",
            "kubernetes",
            "kubernetes",
            "1.29.3",
            "",
            "cpe:2.3:a:kubernetes:kubernetes:1.29.3:*:*:*:*:*:*:*",
        ),
        (
            "Ollama",
            "0.6.2",
            "ollama",
            "ollama",
            "0.6.2",
            "",
            "cpe:2.3:a:ollama:ollama:0.6.2:*:*:*:*:*:*:*",
        ),
        (
            "Service Radar",
            "1.0.0",
            "service_radar",
            "service_radar",
            "1.0.0",
            "",
            "cpe:2.3:a:service_radar:service_radar:1.0.0:*:*:*:*:*:*:*",
        ),
    ],
)
def test_normalize_vuln_component_valid(
    svc_name, raw, exp_vendor, exp_product, exp_ver, exp_patch, exp_cpe
) -> None:
    res = service._normalize_vuln_component(svc_name, raw)
    assert res["vendor"] == exp_vendor
    assert res["product"] == exp_product
    assert res["version"] == exp_ver
    assert res["distro_patch"] == exp_patch
    assert res["cpe23"] == exp_cpe
    assert res["version_raw"] == raw


@pytest.mark.parametrize(
    "svc_name,raw",
    [
        ("DNS", "仅本机监听 (127.0.0.53)"),
        ("SSH", "本机监听（外部不可达）"),
        ("HTTPS", "TLS_AES_256_GCM_SHA384"),
        ("SNMP", "Linux app-node-01 5.15.0-generic x86_64"),
        ("HTTP", "HTTP/1.1 200 OK"),
        ("未知服务", ""),
    ],
)
def test_normalize_vuln_component_filters_non_versions(svc_name, raw) -> None:
    """状态提示、TLS 套件名、SNMP 系统描述等不得误报为软件版本或 CPE。"""
    res = service._normalize_vuln_component(svc_name, raw)
    assert res["version"] == ""
    assert res["cpe23"] == ""
    assert res["version_raw"] == raw


def test_inventory_api_auth_filtering_pagination_and_incremental(fresh_db, monkeypatch) -> None:
    # 1. /api/inventory/services 命中 SENSITIVE_GET，受统一令牌中间件保护
    assert main.SENSITIVE_GET.match("/api/inventory/services") is not None

    catalog = [
        {
            "hostid": "101",
            "host": "web-01",
            "name": "Web-01",
            "ip": "10.0.0.10",
            "managed": True,
            "groups": [{"groupid": "10", "name": "ProdWeb"}],
        },
        {
            "hostid": "102",
            "host": "db-01",
            "name": "DB-01",
            "ip": "10.0.0.20",
            "managed": True,
            "groups": [{"groupid": "20", "name": "ProdDB"}],
        },
        {
            "hostid": "103",
            "host": "unmanaged-01",
            "name": "Unmanaged",
            "ip": "10.0.0.30",
            "managed": False,
            "groups": [{"groupid": "10", "name": "ProdWeb"}],
        },
    ]
    # 开启显式纳管范围，验证未纳管主机 103 会被严格排除
    store.set_scope_group("10", True, "admin")
    store.set_scope_group("20", True, "admin")
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: catalog)

    # 写入测试服务记录（含不同时间、状态与脏版本串）
    def _put(hostid, proto, port, state, svc, ver, status, ts):
        store.execute(
            """INSERT INTO svc(hostid,proto,port,state,service,protocol,version,rt_ms,status,first_seen,last_seen,last_checked,detail)
               VALUES(?,?,?,?,?,?,?,1.0,?,?,?,?,?)""",
            (hostid, proto, port, state, svc, "TCP", ver, status, ts, ts, ts, ""),
        )

    _put("101", "tcp", 80, "open", "nginx", "1.18.0 (Ubuntu)", "normal", "2026-12-08T01:00:00+00:00")
    _put("101", "tcp", 53, "open", "DNS", "仅本机监听 (127.0.0.53)", "normal", "2026-12-08T01:00:00+00:00")
    _put("101", "tcp", 8080, "closed", "Service Radar", "1.0.0", "abnormal", "2026-12-08T01:00:00+00:00")
    _put("102", "tcp", 3306, "open", "MySQL", "8.0.46-0ubuntu0.24.04.5", "normal", "2026-12-08T02:00:00+00:00")
    _put("103", "tcp", 22, "open", "OpenSSH", "9.6p1", "normal", "2026-12-08T02:00:00+00:00")

    # 101 已有 Agent 采集的完整 uname + os-release；102 走 Zabbix API 兜底补齐
    store.set_host_os_info("101", {
        **scanner.parse_uname_info("Linux web-01 5.15.0-177-generic #187-Ubuntu SMP x86_64"),
        **scanner.parse_os_release('PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nID=ubuntu\nVERSION_ID="22.04"\n'),
        "source": "agent",
        "collected_at": "2026-12-08T10:00:00+08:00",
    })
    monkeypatch.setattr(
        service,
        "_collect_host_os_from_zabbix_api",
        lambda hostids: {
            "102": {
                **scanner.parse_uname_info("Linux db-01 4.19.90-24.4.v2101.ky10.aarch64 #1 SMP aarch64"),
                **scanner.parse_os_release('PRETTY_NAME="Kylin Linux Advanced Server V10"\nID="kylin"\nVERSION_ID="V10"\n'),
                "source": "zabbix_api",
                "collected_at": "2026-12-08T10:05:00+08:00",
            }
        } if "102" in hostids else {},
    )

    # 2. 默认只返回在管 + open 的服务（不含 unmanaged-01 与 closed 端口），所有时间戳统一为 +08:00
    body = api.inventory_services(state="open", limit=1000, offset=0)
    assert body["generated_at"].endswith("+08:00")
    assert body["total"] == 3
    assert body["has_more"] is False
    assert [(i["hostid"], i["port"]) for i in body["items"]] == [("101", 53), ("101", 80), ("102", 3306)]
    assert body["items"][0]["last_checked"] == "2026-12-08T09:00:00+08:00"
    assert body["items"][2]["last_checked"] == "2026-12-08T10:00:00+08:00"
    # 每条记录均附带完整内核 uname -a 与 os-release
    os_101 = body["items"][1]["os"]
    assert os_101["kernel_release"] == "5.15.0-177-generic"
    assert os_101["arch"] == "x86_64"
    assert os_101["id"] == "ubuntu"
    assert os_101["version_id"] == "22.04"
    assert os_101["os_release"]["PRETTY_NAME"] == "Ubuntu 22.04.5 LTS"
    assert "ID=ubuntu" in os_101["os_release_raw"]
    os_102 = body["items"][2]["os"]
    assert os_102["arch"] == "aarch64"
    assert os_102["id"] == "kylin"
    assert os_102["source"] == "zabbix_api"

    # 3. only_with_version=True 自动剔除 DNS 的"仅本机监听"伪版本
    r2 = api.inventory_services(state="open", only_with_version=True, limit=1000, offset=0)
    items = r2["items"]
    assert len(items) == 2
    assert items[0]["cpe23"] == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
    assert items[1]["cpe23"] == "cpe:2.3:a:oracle:mysql:8.0.46:*:*:*:*:*:*:*"
    assert items[1]["distro_patch"] == "0ubuntu0.24.04.5"

    # 4. state=all 包含已失联端口；groupids 限定主机组
    r_all = api.inventory_services(state="all", limit=1000, offset=0)
    assert r_all["total"] == 4
    r_grp = api.inventory_services(groupids="20", state="open", limit=1000, offset=0)
    assert [i["hostid"] for i in r_grp["items"]] == ["102"]

    # 5. updated_since 同时兼容 +08:00 与 Z（UTC）格式
    r_inc_cn = api.inventory_services(state="open", updated_since="2026-12-08T09:30:00+08:00", limit=1000, offset=0)
    r_inc_utc = api.inventory_services(state="open", updated_since="2026-12-08T01:30:00Z", limit=1000, offset=0)
    assert [i["port"] for i in r_inc_cn["items"]] == [3306]
    assert [i["port"] for i in r_inc_utc["items"]] == [3306]

    # 6. 分页 limit/offset
    p1 = api.inventory_services(state="open", limit=2, offset=0)
    p2 = api.inventory_services(state="open", limit=2, offset=2)
    assert len(p1["items"]) == 2 and p1["has_more"] is True
    assert len(p2["items"]) == 1 and p2["has_more"] is False

    # 7. 非法时间抛出 ValueError（FastAPI 全局处理器转为 400）
    with pytest.raises(ValueError):
        api.inventory_services(state="open", updated_since="not-a-time", limit=1000, offset=0)


def test_parse_uname_and_os_release_parsers() -> None:
    u = scanner.parse_uname_info(
        "Linux node-arm 4.19.90-52.22.v2207.ky10.aarch64 #1 SMP Tue Mar 14 12:19:10 CST 2023 aarch64 GNU/Linux"
    )
    assert u["kernel_name"] == "Linux"
    assert u["kernel_release"] == "4.19.90-52.22.v2207.ky10.aarch64"
    assert u["arch"] == "aarch64"

    o = scanner.parse_os_release(
        '# comment\nPRETTY_NAME="openEuler 22.03 (LTS-SP3)"\nNAME="openEuler"\n'
        'VERSION_ID="22.03"\nID="openEuler"\nVERSION="22.03 (LTS-SP3)"\n'
    )
    assert o["pretty_name"] == "openEuler 22.03 (LTS-SP3)"
    assert o["id"] == "openEuler"
    assert o["version_id"] == "22.03"
    assert o["os_release"]["NAME"] == "openEuler"


def test_query_token_only_allowed_for_inventory_get(monkeypatch) -> None:
    """仅 GET /api/inventory/services 允许 URL ?token=，写接口与其他接口严格禁止。"""
    import asyncio
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from backend import config

    monkeypatch.setattr(config, "PORTAL_TOKEN", "my-secret")
    monkeypatch.setattr(config, "PORTAL_TOKENS", "")

    async def _invoke(method: str, path: str, query: str = ""):
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "query_string": query.encode(),
            "headers": [],
        }
        req = Request(scope)

        async def _ok(_req):
            return JSONResponse({"ok": True})

        return await main._require_token(req, _ok)

    # 1. GET /api/inventory/services 带正确 ?token= -> 200 且附带 no-store / no-referrer
    r_ok = asyncio.run(_invoke("GET", "/api/inventory/services", "only_with_version=true&token=my-secret"))
    assert r_ok.status_code == 200
    assert r_ok.headers.get("cache-control") == "no-store"
    assert r_ok.headers.get("referrer-policy") == "no-referrer"

    # 2. 错误 token -> 401
    r_bad = asyncio.run(_invoke("GET", "/api/inventory/services", "token=wrong"))
    assert r_bad.status_code == 401

    # 3. 其他 GET 与所有写接口绝不接受 URL ?token= -> 401
    assert asyncio.run(_invoke("GET", "/api/settings", "token=my-secret")).status_code == 401
    assert asyncio.run(_invoke("POST", "/api/hosts/10084/scan", "token=my-secret")).status_code == 401


def test_inventory_fresh_install_without_scope_exports_scanned_hosts(fresh_db, monkeypatch) -> None:
    """全新安装尚未配置「纳管范围」时，已扫描主机与看板口径一致，正常导出而非返回 total=0。"""
    assert store.scope_configured() is False
    catalog = [
        {
            "hostid": "10084",
            "host": "Zabbix server",
            "name": "Zabbix server",
            "ip": "127.0.0.1",
            "managed": False,  # 未配置 scope 且无 host_cfg 时 host_catalog 标为 False
            "groups": [{"groupid": "4", "name": "Zabbix servers"}],
        }
    ]
    monkeypatch.setattr(service, "host_catalog", lambda force=False, include_demo=False: catalog)
    monkeypatch.setattr(service, "_collect_host_os_from_zabbix_api", lambda hostids: {})
    store.upsert_service("10084", "tcp", 80, "open", "nginx", "1.18.0 (Ubuntu)", 0.2, "normal", "", protocol="HTTP/1.1")

    res = api.inventory_services(state="open", only_with_version=True, limit=1000, offset=0)
    assert res["total"] == 1
    assert res["items"][0]["service"] == "nginx"
    assert res["items"][0]["version"] == "1.18.0"
