"""HTTP API：面向前端看板的全部只读视图与可视化配置动作。"""
from __future__ import annotations

import json
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from . import config, scanner, service, store, validation, zabbix_api

app = FastAPI(title="Zabbix 业务服务可视化运维看板", version=config.APP_VERSION)


@app.exception_handler(ValueError)
async def _value_error_handler(request: Request, exc: ValueError):
    """业务层校验失败返回 400，避免暴露成 500。"""
    return JSONResponse(status_code=400, content={"detail": str(exc)})


def actor_of(request: Request) -> str:
    """审计操作人：只认令牌映射结果。"""
    return getattr(request.state, "actor", None) or "system"


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _audit(request: Request, action: str, target: str, detail: str = "") -> None:
    store.add_audit(actor_of(request), action, target, detail, client_ip(request))


@app.get("/api/auth/check")
def auth_check(request: Request):
    """供页面校验令牌：能到这里说明中间件已放行。"""
    return {"ok": True, "actor": actor_of(request)}


@app.get("/api/health")
def health():
    # 公开端点只报存活，不泄露 DB 路径 / Zabbix 拓扑；细节走鉴权的 /api/diagnostics。
    return {"portal": "ok"}


@app.get("/api/diagnostics")
def diagnostics():
    info: dict[str, Any] = {
        "portal": "ok",
        "db": str(config.DB_PATH),
        "zabbix": "ok",
        "zabbix_frontend": config.ZABBIX_FRONTEND,
    }
    try:
        info["zabbix_version"] = service.zbx().version()
        info["hosts"] = len(service.zbx().hosts())
        info["groups"] = len(service.zbx().hostgroups())
        info["proxies"] = len(service.zbx().proxies())
        tpls = service.zbx().templates_by_names([s["name"] for s in service.ZABBIX_TEMPLATE_SPECS])
        info["sr_templates_imported"] = len(tpls)
    except Exception as exc:  # noqa: BLE001
        info["zabbix"] = f"error: {exc}"
    return info


@app.get("/api/scheduler/status")
def scheduler_status():
    from . import scheduler
    return scheduler.status()


@app.get("/api/overview")
def overview(
    q: str = "",
    status: str = Query("all", pattern="^(all|alert|ok)$"),
    include_demo: bool = False,
):
    groups = service.group_overview(q=q, status=status, include_demo=include_demo)
    summary = _summary(groups)
    for group in groups:
        group.pop("host_metrics", None)
    logs = store.list_scan_log(30, include_demo=include_demo)
    return {
        "groups": groups,
        "summary": summary,
        "counts": service.group_overview_counts(include_demo=include_demo),
        "settings": store.get_settings(),
        "scan_logs": logs[:6],
    }


@app.get("/api/summary")
def summary(include_demo: bool = False):
    """侧栏/顶栏 KPI 用的汇总；与 /api/overview 同一口径，但不返回分组明细。"""
    return _summary(service.group_overview(include_demo=include_demo))


def _summary(groups: list[dict]) -> dict:
    """按 hostid 去重汇总，避免同一主机跨组时被重复计数。

    组行里的 `host_total` / `service_*` 仍是“本组成员”的口径；
    顶部 KPI 必须按唯一主机聚合，否则 5 台主机会显示成 6 台。
    """
    metrics: dict[str, dict] = {}
    for group in groups:
        metrics.update(group.get("host_metrics") or {})
    if metrics:
        values = list(metrics.values())
        abnormal = sum(int(m.get("abnormal") or 0) for m in values)
        unreachable = sum(int(m.get("unreachable") or 0) for m in values)
        return {
            "group_total": len(groups),
            "host_total": len(metrics),
            "host_alert": sum(1 for m in values if m.get("alert")),
            "service_total": sum(int(m.get("open") or 0) for m in values),
            "service_abnormal": abnormal,
            "service_unreachable": unreachable,
            "service_fault": abnormal + unreachable,
            "service_warning": sum(int(m.get("warning") or 0) for m in values),
        }
    # 兼容没有 host_metrics 的旧调用/测试数据
    abnormal = sum(g["service_abnormal"] for g in groups)
    unreachable = sum(g.get("service_unreachable", 0) for g in groups)
    return {
        "group_total": len(groups),
        "host_total": sum(g["host_total"] for g in groups),
        "host_alert": sum(g["host_alert"] for g in groups),
        "service_total": sum(g["service_total"] for g in groups),
        "service_abnormal": abnormal,
        "service_unreachable": unreachable,
        "service_fault": abnormal + unreachable,
        "service_warning": sum(g["service_warning"] for g in groups),
    }


@app.get("/api/scope")
def scope_overview():
    """两级纳管：返回全部 Zabbix 主机组，以及每组当前候选/勾选状态。

    未配置范围表时按旧数据回显：有 host_cfg 的主机视为已纳管，
    保存任意一组后即进入显式范围模式。
    """
    groups = service.zbx().hostgroups(force=True)
    hosts = service.host_catalog(force=True)
    configured = store.scope_configured()
    selected_groups = store.scope_selected_groupids()
    selected_hosts = {r["hostid"] for r in store.scope_host_rows()}
    by_group: dict[str, list[dict]] = {}
    for host in hosts:
        for group in host["groups"]:
            by_group.setdefault(group["groupid"], []).append(host)
    rows = []
    for group in groups:
        members = by_group.get(group["groupid"], [])
        managed = [h for h in members if h["managed"]]
        selected = (group["groupid"] in selected_groups) if configured else bool(managed)
        rows.append({
            "groupid": group["groupid"],
            "name": group["name"],
            "host_total": len(members),
            "host_managed": len(managed),
            "host_selected": sum(1 for h in members if h["hostid"] in selected_hosts) if configured else len(managed),
            "selected": selected,
        })
    order_map = {gid: idx for idx, gid in enumerate(store.get_group_order())}
    if order_map:
        rows.sort(key=lambda r: (order_map.get(str(r["groupid"]), 999999), -r["host_managed"], -r["host_total"], r["name"]))
    else:
        rows.sort(key=lambda r: (-r["host_managed"], -r["host_total"], r["name"]))
    return {"configured": configured, "auto_enroll": service._auto_enroll_enabled(), "groups": rows}


@app.get("/api/scope/groups/{groupid}/hosts")
def scope_group_hosts(groupid: str):
    groups = {g["groupid"]: g for g in service.zbx().hostgroups(force=True)}
    if groupid not in groups:
        raise HTTPException(404, "主机组不存在")
    configured = store.scope_configured()
    selected_group = groupid in store.scope_selected_groupids() if configured else None
    selected_hosts = store.scope_hostids_for_group(groupid) if configured else set()
    members = [
        h for h in service.host_catalog(force=True)
        if any(g["groupid"] == groupid for g in h["groups"])
    ]
    rows = []
    for host in members:
        selected = (host["hostid"] in selected_hosts) if configured else host["managed"]
        rows.append({
            **host,
            "scope_selected": selected,
        })
    rows.sort(key=lambda h: (not h["scope_selected"], not h["managed"], h["name"]))
    return {
        "group": {
            "groupid": groupid,
            "name": groups[groupid]["name"],
            "selected": bool(selected_group) if configured else any(h["managed"] for h in members),
        },
        "configured": configured,
        "hosts": rows,
    }


@app.put("/api/scope/groups/{groupid}")
def scope_group_save(groupid: str, request: Request, payload: dict = Body(...)):
    groups = {g["groupid"]: g for g in service.zbx().hostgroups(force=True)}
    if groupid not in groups:
        raise HTTPException(404, "主机组不存在")
    raw_ids = payload.get("hostids")
    replace_hosts = raw_ids is not None
    if replace_hosts and not isinstance(raw_ids, list):
        raise HTTPException(400, "hostids 必须是数组")
    valid_ids = {
        h["hostid"] for h in service.host_catalog(force=True)
        if any(g["groupid"] == groupid for g in h["groups"])
    }
    hostids = None
    ignored = 0
    auto_all = False
    if replace_hosts:
        hostids = [str(h) for h in raw_ids if str(h) in valid_ids]
        ignored = len([h for h in raw_ids if str(h) not in valid_ids])
    selected = bool(payload.get("selected", True))
    # 只有“未提交主机清单”时才按整组纳管处理，供首次勾选组使用。
    # 显式提交空数组表示用户取消勾选了组内全部主机，必须尊重，否则
    # 保存后最后一台主机会被自动补回。
    if selected and hostids is None and not store.scope_hostids_for_group(groupid):
        hostids = sorted(valid_ids)
        auto_all = True
    excluded = sorted(valid_ids - set(hostids)) if hostids is not None else None
    store.set_scope_group(groupid, selected, hostids, actor_of(request), excluded_hostids=excluded)
    service.invalidate_overview_cache()
    _audit(
        request,
        "调整纳管范围",
        groups[groupid]["name"],
        f"{'候选' if selected else '移出候选'}" + (
            " · 组内无主机勾选，自动纳管全组"
            if auto_all else (
                f" · 勾选 {len(hostids)} 台" + (f" · 忽略 {ignored} 台非本组主机" if ignored else "")
                if hostids is not None else " · 保留组内已有勾选"
            )
        ),
    )
    return {
        "ok": True,
        "groupid": groupid,
        "selected": selected,
        "hostids": hostids,
        "ignored": ignored,
        "managed_total": len(store.scope_managed_hostids()),
    }


@app.get("/api/services/types")
def service_types():
    return service.service_types()


@app.get("/api/groups/{groupid}/hosts")
def group_hosts(groupid: str, q: str = "", status: str = "all", include_demo: bool = False):
    groups = {g["groupid"]: g for g in service.zbx().hostgroups()}
    if groupid not in groups:
        raise HTTPException(404, "主机组不存在")
    return {
        "group": {"groupid": groupid, "name": groups[groupid]["name"]},
        "hosts": service.host_overview(groupid, q=q, status=status, include_demo=include_demo),
        "counts": service.host_overview_counts(groupid, include_demo=include_demo),
        "group_config": store.get_group_cfg(groupid) or {},
    }


@app.get("/api/hosts/{hostid}/services")
def host_services(hostid: str):
    detail = service.host_detail(hostid)
    if not detail:
        raise HTTPException(404, "主机不存在")
    return detail


@app.delete("/api/hosts/{hostid}/services/abnormal")
def host_clear_abnormal_services(hostid: str, request: Request):
    """批量清理该主机全部已失联（abnormal）端口。"""
    return service.clear_abnormal_services(hostid, actor_of(request))


@app.delete("/api/hosts/{hostid}/services/{proto}/{port}")
def host_remove_service(hostid: str, proto: str, port: int, request: Request):
    """移除单条已下线/失联服务端口。"""
    return service.remove_service(hostid, proto, port, actor_of(request))


@app.get("/api/services/search")
def services_search(
    q: str = "",
    groupids: str = "",
    proto: str = Query("all", pattern="^(all|tcp|udp)$"),
    status: str = Query("all", pattern="^(all|normal|warning|abnormal|offline)$"),
    discovery: Annotated[str, Query(pattern="^(all|agent_proc|zabbix_active|network)$")] = "all",
    proxy: str = "all",
    include_demo: bool = False,
):
    """跨主机服务检索：groupids 为空表示全部在管主机组，支持按采集来源与 Proxy 筛选。"""
    ids = [g.strip() for g in groupids.split(",") if g.strip()] or None
    return service.service_search(
        q=q, groupids=ids, proto=proto, status=status,
        discovery=discovery, proxy=proxy or "all", include_demo=include_demo,
    )


@app.get("/api/inventory/services")
def inventory_services(
    groupids: str = "",
    state: str = Query("open", pattern="^(open|all)$"),
    only_with_version: bool = False,
    updated_since: str = "",
    discovery: Annotated[str, Query(pattern="^(all|agent_proc|zabbix_active|network)$")] = "all",
    proxy: str = "all",
    limit: int = Query(1000, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    include_demo: bool = False,
):
    """漏洞匹配 / CMDB 专用标准化资产清单：支持全量分页、增量同步、来源/Proxy 筛选、版本清洗与 CPE 2.3。"""
    ids = [g.strip() for g in groupids.split(",") if g.strip()] or None
    return service.inventory_services(
        groupids=ids,
        state=state,
        only_with_version=only_with_version,
        updated_since=updated_since or None,
        discovery=discovery,
        proxy=proxy or "all",
        limit=limit,
        offset=offset,
        include_demo=include_demo,
    )


@app.get("/api/hosts/{hostid}/history/{proto}/{port}")
def host_service_history(hostid: str, proto: str, port: int):
    if proto not in ("tcp", "udp"):
        raise HTTPException(400, "协议不合法")
    return service.history_for(hostid, proto, port)


# 注意：批量路由必须定义在 /api/hosts/{hostid}/scan 之前，
# 否则 "batch" 会被当作 hostid 匹配，导致全量扫描 500。
@app.post("/api/hosts/batch/scan")
def host_batch_scan(request: Request, payload: dict = Body(...)):
    hostids = payload.get("hostids") or []
    if not hostids:
        raise HTTPException(400, "未选择主机")
    results = service.bulk_scan(hostids, actor_of(request))
    return {"results": results}


@app.post("/api/hosts/{hostid}/scan")
def host_scan(hostid: str, request: Request, payload: dict | None = Body(default=None)):
    """整机扫描；body 带 ports/protos 时只重测指定端口（如 {ports:[8081],protos:["tcp"]}）。"""
    data = payload or {}
    ports = data.get("ports")
    protos = data.get("protos")
    if ports is not None and not isinstance(ports, (list, tuple)):
        ports = [ports]
    if protos is not None and not isinstance(protos, (list, tuple)):
        protos = [protos]
    return service.run_scan(hostid, actor_of(request), "manual", only_ports=ports, only_protos=protos)


@app.post("/api/hosts/{hostid}/enroll")
def host_enroll(hostid: str, request: Request):
    """把 Zabbix 原生主机纳入看板纳管；有 IP 时立即做一次服务端探测。

    无 IP 主机与「纳管范围」页策略一致：允许纳管，但提示补 IP 后才能扫描。
    """
    host = next((h for h in service.host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise HTTPException(404, "主机不存在")
    groupids = [g["groupid"] for g in host["groups"]]
    if groupids:
        store.enroll_host_scope(hostid, groupids, actor_of(request))
        service.invalidate_overview_cache()
    store.save_host_cfg(hostid, {"host": host["name"], "ip": host["ip"], "source": "host", "enabled": 1})
    _audit(request, "纳管主机", host["name"], host["ip"] or "无 IP")
    if not host["ip"]:
        return {"ok": True, "needs_ip": True,
                "message": "已纳管，但该主机没有 IP，无法扫描；请在扫描配置中补充 IP", "scan": None}
    result = service.run_scan(hostid, actor_of(request), "manual")
    return {"ok": True, "needs_ip": False, "scan": result}


@app.post("/api/hosts/batch/state")
def host_batch_state(request: Request, payload: dict = Body(...)):
    hostids = payload.get("hostids") or []
    enabled = 1 if payload.get("enabled") else 0
    if payload.get("confirm") is not True:
        raise HTTPException(400, "危险操作需要二次确认")
    outcome = service.set_monitoring(hostids, bool(enabled), actor_of(request))
    return {"ok": True, "updated": outcome["succeeded"], **outcome, "enabled": bool(enabled)}


@app.post("/api/hosts/batch/alert")
def host_batch_alert(request: Request, payload: dict = Body(...)):
    hostids = payload.get("hostids") or []
    rules = validation.validate_patch(
        {"alert_duration": payload.get("alert_duration") or 300,
         "alert_severity": payload.get("alert_severity") or 4},
        context="告警规则",
    )
    duration = rules["alert_duration"]
    severity = rules["alert_severity"]
    hosts = {h["hostid"]: h for h in service.host_catalog(include_demo=True)}
    results: list[dict] = []
    synced_total = 0
    for hostid in hostids:
        host = hosts.get(hostid)
        if not host:
            results.append({"hostid": hostid, "ok": False, "reason": "主机不存在"})
            continue
        cfg = store.get_host_cfg(hostid)
        if not cfg:
            if not host.get("managed"):
                results.append({"hostid": hostid, "ok": False, "reason": "主机未纳管，请先在「纳管范围」勾选"})
                continue
            cfg = {"host": host["name"], "ip": host.get("ip") or "", "source": "host"}
        store.save_host_cfg(hostid, {**cfg, "alert_duration": duration, "alert_severity": severity})
        item = {"hostid": hostid, "ok": True, "trigger_synced": 0}
        try:
            item["trigger_synced"] = service.refresh_alert_rules(hostid)
        except Exception as exc:  # noqa: BLE001
            item["sync_error"] = str(exc)
        synced_total += item["trigger_synced"]
        results.append(item)
    succeeded = sum(1 for r in results if r["ok"])
    failed = len(results) - succeeded
    writeback = store.get_settings().get("zabbix_port_items") == "1"
    _audit(request, "批量调整告警规则", f"{succeeded}/{len(results)} 台主机",
           f"失联 {duration}s / 级别 {severity} / 触发器同步 {synced_total} 条")
    service.invalidate_overview_cache()
    return {"ok": True, "updated": succeeded, "succeeded": succeeded, "failed": failed,
            "results": results, "trigger_synced": synced_total, "zabbix_writeback": writeback}


@app.get("/api/hosts/{hostid}/config")
def host_config(hostid: str):
    host = next((h for h in service.host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise HTTPException(404, "主机不存在")
    return {
        "host": host,
        "config": store.effective_cfg(hostid, [g["groupid"] for g in host["groups"]]),
        "own": store.get_host_cfg(hostid) or {},
        "settings": store.get_settings(),
    }


@app.put("/api/hosts/{hostid}/config")
def host_config_save(hostid: str, request: Request, payload: dict = Body(...)):
    host = next((h for h in service.host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise HTTPException(404, "主机不存在")
    data = {k: v for k, v in payload.items() if k in (
        "port_spec", "interval", "protos", "exclude_system", "sshd_mode",
        "collect_mode", "alert_duration", "alert_severity", "enabled", "ip")}
    data = validation.validate_patch(data, context="主机配置")
    cfg = store.save_host_cfg(hostid, {**data, "host": host["name"], "ip": data.get("ip", host["ip"]),
                                       "source": "host"})
    if "enabled" in data and service._zabbix_port_items_enabled():
        try:
            service.zbx().set_triggers_status(hostid, bool(int(data["enabled"])))
        except Exception:  # noqa: BLE001
            pass
    try:
        service.refresh_alert_rules(hostid)
    except Exception:  # noqa: BLE001
        pass
    _audit(request, "修改主机扫描配置", host["name"], json.dumps(data, ensure_ascii=False))
    return {"ok": True, "config": cfg}


@app.get("/api/groups/{groupid}/config")
def group_config(groupid: str):
    return {"config": store.get_group_cfg(groupid) or {}, "settings": store.get_settings()}


@app.put("/api/groups/{groupid}/config")
def group_config_save(groupid: str, request: Request, payload: dict = Body(...)):
    known_groups: dict[str, str] = {}
    for h in service.host_catalog(include_demo=True):
        for g in h.get("groups") or []:
            known_groups[str(g["groupid"])] = str(g.get("name") or g["groupid"])
    if groupid not in known_groups:
        for g in _zbx_guard(service.zbx().all_hostgroups):
            known_groups[str(g["groupid"])] = str(g.get("name") or g["groupid"])
    if groupid not in known_groups:
        raise HTTPException(404, "主机组不存在")
    data = {k: v for k, v in payload.items() if k in (
        "port_spec", "interval", "protos", "exclude_system", "sshd_mode",
        "collect_mode", "alert_duration", "alert_severity", "enabled")}
    global_patch = {k: v for k, v in payload.items() if k in ("blacklist", "whitelist", "system_ports")}
    # 先整体校验再写库：组字段与全局字段任何一个非法都不落库。
    data = validation.validate_patch(data, context="分组配置")
    global_patch = validation.validate_patch(global_patch, context="全局端口策略")
    if global_patch:
        store.update_settings(global_patch)
        _audit(request, "修改全局端口策略", "全局", json.dumps(global_patch, ensure_ascii=False))
    store.save_group_cfg(groupid, data)
    applied = None
    if payload.get("apply_to_hosts"):
        applied = service.apply_group_config(groupid, data, actor_of(request))
    service.invalidate_overview_cache()
    _audit(request, "修改分组扫描配置", known_groups[groupid], json.dumps(data, ensure_ascii=False))
    return {"ok": True, "config": store.get_group_cfg(groupid), "apply": applied}


@app.get("/api/settings")
def settings_get():
    return {"settings": store.get_settings(), "severity_labels": config.SEVERITY_LABELS}


@app.put("/api/settings")
def settings_put(request: Request, payload: dict = Body(...)):
    allowed = {
        "port_spec", "auto_scan", "auto_enroll", "interval", "protos", "exclude_system", "sshd_mode", "system_ports",
        "alert_duration", "alert_severity", "warn_rt", "blacklist", "whitelist",
        "auto_refresh", "refresh_interval", "actor", "scan_mode", "collect_mode", "scan_concurrency",
        "agent_enrich", "zabbix_port_items",
    }
    prev_auto_enroll = str(store.get_settings().get("auto_enroll", "0")).strip() == "1"
    patch = {k: v for k, v in payload.items() if k in allowed}
    patch = validation.validate_patch(patch, context="全局配置")
    if not prev_auto_enroll and str(patch.get("auto_enroll", "0")).strip() == "1":
        # 从关闭切换为开启时，先对已选主机组内当前未勾选的旧主机打 selected=0 基线，避免误拉入历史未选主机
        service.snapshot_unselected_scope_hosts(actor=actor_of(request))
    updated = store.update_settings(patch)
    service.invalidate_overview_cache()
    _audit(request, "修改全局配置", "全局", json.dumps(patch, ensure_ascii=False))
    return {"ok": True, "settings": updated}


@app.post("/api/order")
def save_order(request: Request, payload: dict = Body(...)):
    hostid = str(payload.get("hostid") or "")
    items = payload.get("items")
    if not hostid or not isinstance(items, list) or not items:
        raise HTTPException(400, "参数缺失")
    if not any(h["hostid"] == hostid for h in service.host_catalog(include_demo=True)):
        raise HTTPException(404, "主机不存在")
    if len(items) > 2000:
        raise HTTPException(400, "排序条目过多（上限 2000）")
    clean = []
    for item in items:
        if not isinstance(item, dict):
            raise HTTPException(400, "排序条目格式不合法")
        proto = str(item.get("proto") or "").lower()
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            raise HTTPException(400, "排序端口不合法")
        if proto not in ("tcp", "udp") or not (1 <= port <= 65535):
            raise HTTPException(400, "排序条目协议或端口不合法")
        clean.append({"proto": proto, "port": port})
    store.save_card_order(hostid, clean)
    _audit(request, "调整卡片排序", hostid, f"{len(clean)} 张卡片")
    return {"ok": True}


@app.get("/api/layout/{scope}")
def layout_get(scope: str):
    return {"scope": scope, "layout": store.get_layout(scope)}


@app.put("/api/layout/{scope}")
def layout_put(scope: str, request: Request, payload: dict = Body(...)):
    store.save_layout(scope, payload)
    _audit(request, "调整看板布局", scope, "")
    return {"ok": True, "layout": store.get_layout(scope)}


@app.get("/api/audit")
def audit_list(
    limit: int = 200,
    offset: int = 0,
    q: str = "",
    category: str = "all",
    days: int = 0,
):
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    days = max(0, min(days, 3650))
    return store.query_audit(limit=limit, offset=offset, keyword=q, category=category, days=days)


@app.get("/api/scan/logs")
def scan_logs(limit: int = 30, include_demo: bool = False):
    limit = max(1, min(limit, 200))
    return {"items": store.list_scan_log(limit, include_demo=include_demo)}


@app.get("/api/system/ports")
def system_ports():
    settings = store.get_settings()
    return {"system_ports": sorted(scanner.parse_ports(settings.get("system_ports", ""))),
            "default_spec": settings.get("port_spec")}


# ------------------------------------------------------------------ 主机 / 主机组管理（直写 Zabbix）

def _manage_name(value: Any, field: str, maxlen: int) -> str:
    text = str(value or "").strip()
    if not text:
        raise HTTPException(400, f"{field}不能为空")
    if len(text) > maxlen:
        raise HTTPException(400, f"{field}过长（上限 {maxlen} 字符）")
    return text


def _zbx_guard(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except service.ZabbixError as exc:
        raise HTTPException(502, f"Zabbix 操作失败：{exc}")


def _manage_groups_map() -> dict:
    return {g["groupid"]: g for g in _zbx_guard(service.zbx().all_hostgroups)}


def _manage_host_or_404(hostid: str) -> dict:
    host = next((h for h in service.host_catalog(force=True, include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise HTTPException(404, "主机不存在")
    if host.get("cfg_source") == "demo":
        raise HTTPException(400, "本地虚拟演示主机不支持通过 Zabbix 管理接口修改")
    return host


def _is_system_group(g: dict) -> bool:
    """出厂主机组 UUID 为官方固定常量（重命名不变）；自动发现组 flags=4 也算系统。"""
    return g.get("uuid") in zabbix_api.ZabbixClient.BUILTIN_GROUP_UUIDS or str(g.get("flags")) == "4"


@app.get("/api/manage/groups")
def manage_groups():
    groups = _zbx_guard(service.zbx().all_hostgroups)
    rows = [
        {"groupid": g["groupid"], "name": g["name"], "host_total": len(g.get("hosts", [])),
         "system": _is_system_group(g)}
        for g in groups
    ]
    order_map = {gid: idx for idx, gid in enumerate(store.get_group_order())}
    if order_map:
        rows.sort(key=lambda r: (order_map.get(str(r["groupid"]), 999999), r["name"].lower()))
    return {"groups": rows}


@app.put("/api/manage/groups/order")
def manage_group_order(request: Request, payload: dict = Body(...)):
    """保存主机组自定义拖拽排序（同时作用于资产管理与总览同级分组展示）。"""
    raw = payload.get("groupids")
    if not isinstance(raw, list) or not raw:
        raise HTTPException(400, "groupids 必须为非空数组")
    if len(raw) > 2000:
        raise HTTPException(400, "单次排序分组数不能超过 2000")
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, (str, int)):
            raise HTTPException(400, "groupids 元素必须为分组 ID")
        gid = str(item).strip()
        if not gid:
            raise HTTPException(400, "groupids 中存在空 ID")
        if gid in seen:
            raise HTTPException(400, f"groupids 存在重复 ID：{gid}")
        seen.add(gid)
        cleaned.append(gid)
    saved = store.save_group_order(cleaned)
    service.invalidate_overview_cache()
    _audit(request, "调整主机组排序", f"{len(saved)} 个分组", json.dumps(saved[:20], ensure_ascii=False))
    return {"ok": True, "groupids": saved}


@app.get("/api/manage/groups/{groupid}/hosts")
def manage_group_hosts(groupid: str):
    groups = _manage_groups_map()
    if groupid not in groups:
        raise HTTPException(404, "主机组不存在")
    hosts = [h for h in service.host_catalog(force=True, include_demo=True)
             if any(g["groupid"] == groupid for g in h["groups"])]
    return {"group": {"groupid": groupid, "name": groups[groupid]["name"]}, "hosts": hosts}


@app.post("/api/manage/groups")
def manage_group_create(request: Request, payload: dict = Body(...)):
    name = _manage_name(payload.get("name"), "主机组名称", 255)
    if any(g["name"] == name for g in _manage_groups_map().values()):
        raise HTTPException(400, f"主机组「{name}」已存在")
    groupid = _zbx_guard(service.zbx().create_hostgroup, name)
    service.invalidate_overview_cache()
    _audit(request, "新建主机组", name, groupid)
    return {"ok": True, "groupid": groupid}


@app.put("/api/manage/groups/{groupid}")
def manage_group_rename(groupid: str, request: Request, payload: dict = Body(...)):
    groups = _manage_groups_map()
    if groupid not in groups:
        raise HTTPException(404, "主机组不存在")
    name = _manage_name(payload.get("name"), "主机组名称", 255)
    old = groups[groupid]["name"]
    if name != old and any(g["name"] == name for g in groups.values()):
        raise HTTPException(400, f"主机组「{name}」已存在")
    _zbx_guard(service.zbx().rename_hostgroup, groupid, name)
    service.invalidate_overview_cache()
    _audit(request, "主机组改名", groupid, f"{old} → {name}")
    return {"ok": True}


@app.delete("/api/manage/groups/{groupid}")
def manage_group_delete(groupid: str, request: Request):
    groups = _manage_groups_map()
    if groupid not in groups:
        raise HTTPException(404, "主机组不存在")
    inside = groups[groupid].get("hosts", [])
    if inside:
        raise HTTPException(400, f"组内还有 {len(inside)} 台主机，请先删除或移出这些主机再删组")
    _zbx_guard(service.zbx().delete_hostgroup, groupid)
    purged = store.purge_group_rows(groupid)
    service.invalidate_overview_cache()
    _audit(request, "删除主机组", groups[groupid]["name"], json.dumps(purged, ensure_ascii=False))
    return {"ok": True, "purged": purged}


@app.post("/api/manage/hosts")
def manage_host_create(request: Request, payload: dict = Body(...)):
    host = _manage_name(payload.get("host"), "技术主机名", 128)
    name = _manage_name(payload.get("name") or host, "可视化名称", 128)
    groupids = payload.get("groupids") or []
    if not isinstance(groupids, list) or not groupids:
        raise HTTPException(400, "请至少选择一个主机组")
    groups = _manage_groups_map()
    missing = [str(g) for g in groupids if str(g) not in groups]
    if missing:
        raise HTTPException(400, f"主机组不存在：{', '.join(missing)}")
    ip = str(payload.get("ip") or "").strip()
    if ip:
        ip = validation.validate_patch({"ip": ip}, context="新建主机")["ip"]
    if any(h["host"] == host for h in service.host_catalog(force=True, include_demo=True)):
        raise HTTPException(400, f"技术主机名「{host}」已存在")
    hostid = _zbx_guard(service.zbx().create_host, host, name, [str(g) for g in groupids], ip)
    service.invalidate_overview_cache()
    _audit(request, "新建主机", name, json.dumps({"hostid": hostid, "host": host, "groupids": groupids, "ip": ip}, ensure_ascii=False))
    return {"ok": True, "hostid": hostid}


@app.put("/api/manage/hosts/{hostid}")
def manage_host_rename(hostid: str, request: Request, payload: dict = Body(...)):
    host = _manage_host_or_404(hostid)
    name = _manage_name(payload.get("name"), "可视化名称", 128)
    _zbx_guard(service.zbx().rename_host, hostid, name)
    service.invalidate_overview_cache()
    _audit(request, "主机改名", hostid, f"{host['name']} → {name}")
    return {"ok": True}


@app.delete("/api/manage/hosts/{hostid}")
def manage_host_delete(hostid: str, request: Request):
    host = _manage_host_or_404(hostid)
    _zbx_guard(service.zbx().delete_host, hostid)
    purged = store.purge_host_rows(hostid)
    service.invalidate_overview_cache()
    _audit(request, "删除主机", host["name"], json.dumps({"hostid": hostid, "purged": purged}, ensure_ascii=False))
    return {"ok": True, "purged": purged}


@app.put("/api/manage/hosts/{hostid}/groups")
def manage_host_move(hostid: str, request: Request, payload: dict = Body(...)):
    """全量替换主机所属主机组（拖拽换组 / 移动按钮）。

    移出的组同步清理该组纳管勾选；若主机在被移出的源组中原本已纳管，
    则自动将其纳管状态同步迁移到新加入的目标组（仅勾选该主机，不误纳管目标组其他主机）。
    """
    host = _manage_host_or_404(hostid)
    groupids = payload.get("groupids")
    if not isinstance(groupids, list) or not groupids:
        raise HTTPException(400, "主机至少需要属于一个主机组")
    groupids = [str(g) for g in groupids]
    if len(set(groupids)) != len(groupids):
        raise HTTPException(400, "主机组重复")
    groups = _manage_groups_map()
    missing = [g for g in groupids if g not in groups]
    if missing:
        raise HTTPException(400, f"主机组不存在：{', '.join(missing)}")
    old_ids = {g["groupid"] for g in host["groups"]}
    new_ids = set(groupids)
    if old_ids == new_ids:
        return {"ok": True, "unchanged": True}

    removed_ids = old_ids - new_ids
    added_ids = new_ids - old_ids
    was_managed_in_removed = False
    if removed_ids and added_ids and store.scope_configured():
        selected_groups = store.scope_selected_groupids()
        for gid in removed_ids:
            if gid in selected_groups and hostid in store.scope_hostids_for_group(gid):
                was_managed_in_removed = True
                break

    _zbx_guard(service.zbx().update_host_groups, hostid, groupids)
    for gid in removed_ids:
        store.execute("DELETE FROM scope_host WHERE hostid=? AND groupid=?", (hostid, gid))
    if was_managed_in_removed:
        actor = getattr(request.state, "actor", None) or "admin"
        ts = store.now()
        for gid in added_ids:
            store.execute(
                "INSERT INTO scope_group(groupid, selected, updated_at, updated_by) VALUES(?, 1, ?, ?)"
                " ON CONFLICT(groupid) DO UPDATE SET selected=1, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (gid, ts, actor),
            )
            store.execute(
                "INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) VALUES(?, ?, 1, ?, ?)"
                " ON CONFLICT(hostid, groupid) DO UPDATE SET selected=1, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (hostid, gid, ts, actor),
            )

    service.invalidate_overview_cache()
    _audit(request, "调整主机分组", host["name"],
           json.dumps({
               "hostid": hostid,
               "from": sorted(old_ids),
               "to": sorted(new_ids),
               "scope_migrated": was_managed_in_removed,
           }, ensure_ascii=False))
    return {"ok": True, "groupids": groupids, "scope_migrated": was_managed_in_removed}


# ------------------------------------------------------------------ Zabbix 采集模板管理与离线脚本下载
@app.get("/api/zabbix/templates")
def zabbix_templates_get():
    """查询 4 份内置采集模板的导入状态、关联主机数，以及主机 Proxy/主被动分布。"""
    return _zbx_guard(service.zabbix_templates_status)


@app.post("/api/zabbix/templates/import")
def zabbix_templates_import(request: Request, payload: dict | None = Body(default=None)):
    """一键安全导入或原地更新内置 Zabbix 采集模板（支持自定义 history 保留时长）。"""
    data = payload or {}
    keys = data.get("keys")
    if keys is not None and not isinstance(keys, list):
        raise HTTPException(400, "keys 必须是数组")
    history = str(data.get("history") or "1d")
    return _zbx_guard(service.import_zabbix_templates, keys=keys, history=history, actor=actor_of(request))


@app.post("/api/zabbix/templates/link")
def zabbix_templates_link(request: Request, payload: dict = Body(...)):
    """批量安全叠加挂接或解绑采集模板（支持 auto_match 按主机主/被动防呆匹配）。"""
    hostids = payload.get("hostids") or []
    if not isinstance(hostids, list) or not hostids:
        raise HTTPException(400, "请至少选择一台主机")
    return _zbx_guard(
        service.link_zabbix_templates,
        key=str(payload.get("key") or ""),
        hostids=hostids,
        action=str(payload.get("action") or "link"),
        auto_match=bool(payload.get("auto_match")),
        tier=str(payload.get("tier") or "auto"),
        clear=bool(payload.get("clear")),
        actor=actor_of(request),
    )


@app.get("/api/zabbix/templates/health")
def zabbix_templates_health():
    """巡检所有已关联内置采集模板主机的上报健康度（已上报 / 等待中 / 不支持与报错原因）。"""
    return _zbx_guard(service.zabbix_templates_health)


@app.get("/api/zabbix/templates/{key}/download")
def zabbix_template_download(key: str, history: str = "1d"):
    """下载指定内置模板 YAML（供 Zabbix 只读账号环境手动导入）。"""
    filename, yaml_text = service.render_zabbix_template_yaml(key, history=history)
    return PlainTextResponse(
        content=yaml_text,
        media_type="application/x-yaml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/agent/installer/linux")
def agent_installer_download(interval: Annotated[int, Query(ge=1, le=1440)] = 15):
    """下载单文件离线客户机采集安装脚本 install-linux.sh（可自定义刷新周期）。"""
    script = service.render_agent_installer_script(interval=interval)
    return PlainTextResponse(
        content=script,
        media_type="text/x-shellscript; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="install-linux.sh"'},
    )
