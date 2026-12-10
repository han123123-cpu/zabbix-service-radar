"""业务编排层：聚合 Zabbix 原生数据 + 本地扫描结果，提供看板所需视图。"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from . import config, scanner, store
from .zabbix_api import ZabbixClient, ZabbixError

logger = logging.getLogger(__name__)
_zbx: ZabbixClient | None = None
_OVERVIEW_CACHE: dict[tuple[str, str], tuple[float, list[dict]]] = {}
_OVERVIEW_TTL = 8.0
_trim_warned = False
# 主机级扫描互斥：避免手动点击「立即扫描」与后台调度并发双扫同一主机竞争写库
_SCAN_LOCK = threading.Lock()
_SCANNING_HOSTS: set[str] = set()


def invalidate_overview_cache() -> None:
    """扫描写入新结果后失效，避免总览 8 秒内继续拿旧计数。"""
    _OVERVIEW_CACHE.clear()


def _zabbix_port_items_enabled(settings: dict | None = None) -> bool:
    """默认关闭端口 item 回写：Zabbix 只提供主机组/主机清单。

    保留开关是为了兼容旧部署里已经存在的 trapper 告警；新环境不需要打开。
    """
    settings = settings if settings is not None else store.get_settings()
    return str(settings.get("zabbix_port_items", "0")).strip() == "1"


def _agent_enrich_enabled(settings: dict | None = None) -> bool:
    """默认关闭 Agent 补全；没有 Agent 操作权限时只跑网络扫描。"""
    settings = settings if settings is not None else store.get_settings()
    return str(settings.get("agent_enrich", "0")).strip() == "1"


def zbx() -> ZabbixClient:
    global _zbx
    if _zbx is None:
        _zbx = ZabbixClient()
    return _zbx


def _ip_of(host: dict, cfg: dict | None = None) -> str:
    if cfg is None:
        cfg = store.get_host_cfg(host["hostid"]) or {}
    if cfg.get("ip"):
        return cfg["ip"]
    for iface in host.get("interfaces", []):
        if iface.get("ip"):
            return iface["ip"]
    return ""


def _agent_status(host: dict) -> dict:
    if str(host.get("status")) == "1":
        return {"code": "disabled", "label": "监控已停用"}
    agent_ifaces = [i for i in host.get("interfaces", []) if str(i.get("type")) == "1"]
    if not agent_ifaces:
        return {"code": "none", "label": "Agent 未登记"}
    available = agent_ifaces[0].get("available", "0")
    if str(available) == "1":
        return {"code": "online", "label": "Agent 在线"}
    if str(available) == "2":
        return {"code": "offline", "label": "Agent 离线"}
    return {"code": "unknown", "label": "Agent 未知"}


def _agent_ip(host: dict) -> str:
    """返回 Zabbix 登记的 Agent 接口 IP；没有登记时由调用方回退到业务 IP。"""
    for iface in host.get("interfaces", []):
        if str(iface.get("type")) == "1" and iface.get("ip"):
            return str(iface["ip"])
    return ""


def _auto_enroll_enabled(settings: dict | None = None) -> bool:
    if settings is None:
        settings = store.get_settings()
    return str(settings.get("auto_enroll", "0")).strip() == "1"


def snapshot_unselected_scope_hosts(actor: str = "admin") -> int:
    """开启「自动纳管新增主机」时，把已选主机组内当前未勾选的旧主机记为 selected=0 基线，
    确保仅自动纳管此后真正新加入 Zabbix 的主机。
    """
    if not store.scope_configured():
        return 0
    selected_groups = store.scope_selected_groupids()
    if not selected_groups:
        return 0
    try:
        hosts = zbx().hosts(force=True)
    except ZabbixError:
        return 0
    known = store.scope_known_host_pairs()
    pairs: list[tuple[str, str]] = []
    for host in hosts:
        hid = str(host.get("hostid") or "")
        if not hid:
            continue
        for g in host.get("hostgroups", []):
            gid = str(g.get("groupid") or "")
            if gid in selected_groups and (hid, gid) not in known:
                pairs.append((hid, gid))
    return store.mark_scope_host_excluded(pairs, actor=actor)


def sync_auto_enroll(zbx_hosts: list[dict] | None = None, actor: str = "scheduler") -> list[dict]:
    """当开启 auto_enroll 且已配置纳管范围时，将已选主机组中真正新增的 Zabbix 主机自动纳管。"""
    if not _auto_enroll_enabled() or not store.scope_configured():
        return []
    selected_groups = store.scope_selected_groupids()
    if not selected_groups:
        return []
    if zbx_hosts is None:
        try:
            zbx_hosts = zbx().hosts(force=True)
        except ZabbixError:
            return []
    known = store.scope_known_host_pairs()
    cfgs = {c["hostid"]: c for c in store.list_host_cfg()}
    enrolled: list[dict] = []
    ts = store.now()
    for host in zbx_hosts:
        hid = str(host.get("hostid") or "")
        if not hid:
            continue
        if (cfgs.get(hid) or {}).get("env") == "demo":
            continue
        new_gids = [
            str(g.get("groupid") or "")
            for g in host.get("hostgroups", [])
            if str(g.get("groupid") or "") in selected_groups and (hid, str(g.get("groupid") or "")) not in known
        ]
        if not new_gids:
            continue
        for gid in new_gids:
            store.execute(
                "INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) VALUES(?,?,1,?,?) "
                "ON CONFLICT(hostid, groupid) DO UPDATE SET selected=1, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (hid, gid, ts, actor),
            )
            known.add((hid, gid))
        name = host.get("name") or host.get("host") or hid
        enrolled.append({"hostid": hid, "name": name, "groupids": new_gids})
        store.add_audit(
            actor,
            "自动纳管新增主机",
            name,
            json.dumps({"hostid": hid, "groupids": new_gids}, ensure_ascii=False),
            "",
        )
    if enrolled:
        invalidate_overview_cache()
    return enrolled


def host_catalog(force: bool = False, include_demo: bool = False) -> list[dict]:
    hosts = zbx().hosts(force=force)
    if _auto_enroll_enabled() and store.scope_configured():
        sync_auto_enroll(zbx_hosts=hosts, actor="auto_enroll")
    states = store.host_states()
    cfgs = {c["hostid"]: c for c in store.list_host_cfg()}
    counts = store.counts_by_host()  # 一次分组查询，避免每台主机再查 svc 表
    # 范围表是显式纳管开关；未配置过范围时兼容旧数据：有 host_cfg 即视为已纳管。
    scope_ready = store.scope_configured()
    scoped_ids = store.scope_managed_hostids() if scope_ready else set()
    result = []
    for host in hosts:
        cfg = cfgs.get(host["hostid"], {})
        if not include_demo and cfg.get("env") == "demo":
            continue
        state = states.get(host["hostid"], {})
        stat = counts.get(host["hostid"]) or store.blank_counts()
        managed = (host["hostid"] in scoped_ids) if scope_ready else bool(cfg)
        parent_tpls = host.get("parentTemplates") or []
        sr_tpl_keys = _extract_sr_template_keys(parent_tpls)
        agent_mode = _infer_host_agent_mode(host, parent_tpls)
        result.append({
            "hostid": host["hostid"],
            "host": host["host"],
            "name": host.get("name") or host["host"],
            "ip": _ip_of(host, cfg),
            "agent_ip": _agent_ip(host),
            "groups": [{"groupid": g["groupid"], "name": g["name"]} for g in host.get("hostgroups", [])],
            "agent": _agent_status(host),
            "agent_mode": agent_mode,
            "proxy_id": str(host.get("proxy_id") or ""),
            "proxy_name": str(host.get("proxy_name") or ""),
            "sr_templates": sr_tpl_keys,
            "monitored": str(host.get("status")) == "0",
            "reachable": bool(state.get("reachable")),
            "discovery": state.get("discovery") or "",
            "last_scan": state.get("last_scan"),
            "open_ports": stat["open"],
            "abnormal_ports": stat["abnormal"],
            "unreachable_ports": stat["unreachable"],
            "warning_ports": stat["warning"],
            "managed": managed,
            "cfg_source": cfg.get("source") or "",
            "enabled": bool(cfg.get("enabled", 1)) if cfg else True,
            "env": cfg.get("env") or "prod",
            "integration_status": "managed" if managed else "unmanaged",
        })
    if include_demo:
        # 本地虚拟演示主机：不在 Zabbix 中，仅演示开关打开时并入，视为已纳管。
        zids = {h["hostid"] for h in hosts}
        for d in store.list_demo_hosts():
            if d["hostid"] in zids:
                continue
            stat = counts.get(d["hostid"]) or store.blank_counts()
            result.append({
                "hostid": d["hostid"],
                "host": d["host"],
                "name": d["name"] or d["host"],
                "ip": d["ip"],
                "agent_ip": d["ip"],
                "groups": [{"groupid": d["groupid"], "name": d["group_name"]}],
                "agent": {"code": "online", "label": "Agent 在线"},
                "agent_mode": "passive",
                "proxy_id": "",
                "proxy_name": "",
                "sr_templates": [],
                "monitored": True,
                "reachable": True,
                "discovery": "demo",
                "last_scan": None,
                "open_ports": stat["open"],
                "abnormal_ports": stat["abnormal"],
                "unreachable_ports": stat["unreachable"],
                "warning_ports": stat["warning"],
                "managed": True,
                "cfg_source": "demo",
                "enabled": True,
                "env": "demo",
                "integration_status": "managed",
            })
    return result


def problem_map(force: bool = False) -> dict[str, list[dict]]:
    result: dict[str, list[dict]] = {}
    try:
        problems = zbx().problems(force=force)
    except ZabbixError:
        return result
    for problem in problems:
        for host in problem.get("hosts", []):
            result.setdefault(host["hostid"], []).append({
                "eventid": problem["eventid"],
                "name": problem["name"],
                "severity": int(problem["severity"]),
                "clock": int(problem["clock"]),
                "acknowledged": problem.get("acknowledged") == "1",
            })
    return result


def group_overview(q: str = "", status: str = "all", include_demo: bool = False) -> list[dict]:
    scope_ready = store.scope_configured()
    scope_groups = store.scope_selected_groupids() if scope_ready else None
    key = (q, status, bool(include_demo), scope_ready, tuple(sorted(scope_groups)) if scope_groups else None)
    cached = _OVERVIEW_CACHE.get(key)
    if cached and (time.monotonic() - cached[0]) < _OVERVIEW_TTL:
        return copy.deepcopy(cached[1])
    groups = zbx().hostgroups(force=True)
    hosts = host_catalog(force=True, include_demo=include_demo)
    problems = problem_map(force=True)
    by_group: dict[str, list[dict]] = {}
    for host in hosts:
        for group in host["groups"]:
            by_group.setdefault(group["groupid"], []).append(host)

    rows = []
    for group in groups:
        members = by_group.get(group["groupid"], [])
        if not members:
            continue
        # 显式范围启用后，未选中的组不进入看板；统计也只算真正勾选的主机。
        if scope_groups is not None and group["groupid"] not in scope_groups:
            continue
        scoped = [h for h in members if h["managed"]] if scope_groups is not None else members
        if not scoped:
            continue
        online = sum(1 for h in scoped if h["agent"]["code"] == "online" or h["reachable"])
        offline = sum(1 for h in scoped if h["last_scan"] and not h["reachable"])
        alert_hosts = sum(1 for h in scoped if problems.get(h["hostid"]) or h["abnormal_ports"] or h["unreachable_ports"] or (h["last_scan"] and not h["reachable"]))
        abnormal = sum(h["abnormal_ports"] for h in scoped)
        unreachable = sum(h["unreachable_ports"] for h in scoped)
        warning = sum(h["warning_ports"] for h in scoped)
        services = sum(h["open_ports"] for h in scoped)
        managed = len(scoped)
        last_scan = max([h["last_scan"] or "" for h in scoped], default="")
        # 供 /api/summary 去重：同一主机跨组时，组行仍算本组成员，汇总只算一次
        host_metrics = {
            h["hostid"]: {
                "open": h["open_ports"],
                "abnormal": h["abnormal_ports"],
                "unreachable": h["unreachable_ports"],
                "warning": h["warning_ports"],
                "alert": bool(problems.get(h["hostid"]) or h["abnormal_ports"] or h["unreachable_ports"]
                               or (h["last_scan"] and not h["reachable"])),
            }
            for h in scoped
        }
        row = {
            "groupid": group["groupid"],
            "name": group["name"],
            "host_total": len(scoped),
            "host_scope_total": len(members),
            "host_online": online,
            "host_offline": offline,
            "host_alert": alert_hosts,
            "host_managed": managed,
            "service_total": services,
            "service_abnormal": abnormal,
            "service_unreachable": unreachable,
            "service_fault": abnormal + unreachable,
            "service_warning": warning,
            "last_scan": last_scan or None,
            "health": "critical" if (abnormal or unreachable or offline) else ("warning" if (alert_hosts or warning) else "ok"),
            "host_metrics": host_metrics,
        }
        if q and q.lower() not in row["name"].lower():
            continue
        if status == "alert" and not (abnormal or alert_hosts):
            continue
        if status == "ok" and (abnormal or alert_hosts):
            continue
        rows.append(row)
    order_map = {gid: idx for idx, gid in enumerate(store.get_group_order())}
    if order_map:
        rows.sort(key=lambda r: (-r["service_abnormal"], -r["host_alert"], order_map.get(str(r["groupid"]), 999999), r["name"]))
    else:
        rows.sort(key=lambda r: (-r["service_abnormal"], -r["host_alert"], r["name"]))
    now = time.monotonic()
    for stale_key in [k for k, v in _OVERVIEW_CACHE.items() if now - v[0] >= _OVERVIEW_TTL]:
        _OVERVIEW_CACHE.pop(stale_key, None)
    while len(_OVERVIEW_CACHE) > 32:
        oldest = min(_OVERVIEW_CACHE, key=lambda k: _OVERVIEW_CACHE[k][0])
        _OVERVIEW_CACHE.pop(oldest, None)
    _OVERVIEW_CACHE[key] = (now, copy.deepcopy(rows))
    return rows


def group_overview_counts(include_demo: bool = False) -> dict:
    """总览筛选 chips 的全量计数：不随 q/status 缩水，口径与 alert/ok 过滤判定一致。"""
    rows = group_overview(q="", status="all", include_demo=include_demo)
    alert = sum(1 for r in rows if r["service_abnormal"] or r["host_alert"])
    return {"all": len(rows), "alert": alert, "ok": len(rows) - alert}


def _group_rows(groupid: str, include_demo: bool = False) -> list[dict]:
    hosts = [h for h in host_catalog(include_demo=include_demo) if any(g["groupid"] == groupid for g in h["groups"])]
    problems = problem_map()
    rows = []
    for host in hosts:
        alerts = problems.get(host["hostid"], [])
        rows.append({**host, "alert_count": len(alerts), "alerts": alerts[:5]})
    return rows


def host_overview_counts(groupid: str, include_demo: bool = False) -> dict:
    """组内全量状态计数：不随 q/status 筛选缩水，供筛选 chips 使用。"""
    rows = _group_rows(groupid, include_demo)
    abnormal = sum(1 for r in rows if r["abnormal_ports"] or r["unreachable_ports"] or r["alert_count"])
    offline = sum(1 for r in rows if r["agent"]["code"] == "offline" or (r["last_scan"] and not r["reachable"]))
    return {"all": len(rows), "abnormal": abnormal, "normal": len(rows) - abnormal, "offline": offline}


def host_overview(groupid: str, q: str = "", status: str = "all", include_demo: bool = False) -> list[dict]:
    rows = []
    for row in _group_rows(groupid, include_demo):
        if q:
            hay = f"{row['name']} {row['host']} {row['ip']}".lower()
            if q.lower() not in hay:
                continue
        if status == "abnormal" and not (row["abnormal_ports"] or row["unreachable_ports"] or row["alert_count"]):
            continue
        if status == "normal" and (row["abnormal_ports"] or row["unreachable_ports"] or row["alert_count"]):
            continue
        if status == "offline" and not (row["agent"]["code"] == "offline" or (row["last_scan"] and not row["reachable"])):
            continue
        rows.append(row)
    rows.sort(key=lambda r: (-(r["abnormal_ports"] + r["unreachable_ports"]), -r["alert_count"], r["name"]))
    return rows


def _companion_meta(svc: dict[str, Any], host_services: list[dict[str, Any]]) -> dict[str, Any]:
    """判定某服务是否为某主服务的附属/伴生端口，并关联同机主服务端口与版本。"""
    empty = {
        "is_companion": False,
        "companion_parent": "",
        "companion_parent_port": None,
        "companion_parent_present": False,
        "companion_parent_version": "",
        "companion_desc": "",
    }
    proto = str(svc.get("proto") or "").lower()
    if proto != "tcp":
        return empty
    port = int(svc.get("port") or 0)
    rule = config.COMPANION_PORTS.get(port)
    if not rule:
        svc_name = str(svc.get("service") or "").strip().lower()
        svc_proto = str(svc.get("protocol") or "").strip().lower()
        if svc_name == "mysql-x" or svc_proto == "mysql-x":
            rule = config.COMPANION_PORTS.get(33060)
    if not rule:
        return empty

    parent_ports = tuple(int(p) for p in (rule.get("parent_ports") or ()))
    parent_keywords = tuple(str(k).lower() for k in (rule.get("parent_keywords") or ()))
    parent_svc = None
    for other in host_services:
        if str(other.get("proto") or "").lower() != "tcp":
            continue
        other_port = int(other.get("port") or 0)
        if other_port == port:
            continue
        if other_port in parent_ports:
            parent_svc = other
            break
    if parent_svc is None and parent_keywords:
        for other in host_services:
            if str(other.get("proto") or "").lower() != "tcp":
                continue
            other_port = int(other.get("port") or 0)
            if other_port == port or other_port in config.COMPANION_PORTS:
                continue
            hay = f"{other.get('service') or ''} {other.get('protocol') or ''}".lower()
            if any(kw in hay for kw in parent_keywords):
                parent_svc = other
                break

    if rule.get("require_parent") and parent_svc is None:
        return empty

    default_parent = str(rule.get("parent_service") or "")
    if parent_svc is not None:
        cand_name = str(parent_svc.get("service") or "").strip()
        parent_name = (
            cand_name
            if cand_name and cand_name not in scanner.GENERIC_SERVICES
            else default_parent
        )
        parent_port = int(parent_svc.get("port") or 0) or (parent_ports[0] if parent_ports else None)
        parent_version = str(parent_svc.get("version") or "").strip()
        parent_present = True
    else:
        parent_name = default_parent
        parent_port = parent_ports[0] if parent_ports else None
        parent_version = ""
        parent_present = False

    return {
        "is_companion": True,
        "companion_parent": parent_name,
        "companion_parent_port": parent_port,
        "companion_parent_present": parent_present,
        "companion_parent_version": parent_version,
        "companion_desc": str(rule.get("desc") or ""),
    }


def host_detail(hostid: str) -> dict | None:
    host = next((h for h in host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        return None
    groupids = [g["groupid"] for g in host["groups"]]
    cfg = store.effective_cfg(hostid, groupids)
    settings = store.get_settings()
    services = store.list_services(hostid)
    system_ports = set(scanner.parse_ports(settings.get("system_ports", "")))
    problems = problem_map().get(hostid, [])

    enriched = []
    for svc in services:
        port = int(svc["port"])
        is_sshd = svc["proto"] == "tcp" and port in scanner.SSH_PORTS
        comp = _companion_meta(svc, services)
        enriched.append({
            **svc,
            **comp,
            "is_system": port in system_ports and not is_sshd and not comp["is_companion"],
            "is_sshd": is_sshd,
            "zabbix_item_key": f"biz.port.status[{svc['proto']},{port}]",
        })
    enriched.sort(key=lambda s: (
        0 if s["status"] == "abnormal" else 1 if s["status"] == "warning" else 2 if s["status"] == "normal" else 3,
        s.get("pos") if s.get("pos") is not None else 9999,
        s["port"],
    ))
    counts = store.counts_from_rows(enriched)
    counts.update({
        "normal": sum(1 for s in enriched if s["status"] == "normal"),
        "offline": counts["unreachable"],
        "tcp": sum(1 for s in enriched if s["proto"] == "tcp"),
        "udp": sum(1 for s in enriched if s["proto"] == "udp"),
        "sshd": sum(1 for s in enriched if s["is_sshd"]),
        "system": sum(1 for s in enriched if s["is_system"]),
        "companion": sum(1 for s in enriched if s["is_companion"]),
    })
    return {
        "host": host,
        "config": cfg,
        "settings": settings,
        "services": enriched,
        "counts": counts,
        "problems": problems,
        "system_ports": sorted(system_ports),
        # 跳转 Zabbix「最新数据」并按主机过滤；host.dashboard.view 在未配置主机仪表盘时是空页
        "zabbix_url": f"{config.ZABBIX_FRONTEND}/zabbix.php?action=latest.view&hostids%5B%5D={hostid}",
    }


def _match_host_filters(host: dict, discovery: str = "all", proxy: str = "all") -> bool:
    disc = (discovery or "all").strip().lower()
    if disc and disc != "all":
        h_disc = str(host.get("discovery") or "").strip().lower()
        if disc == "zabbix_active":
            if h_disc != "zabbix_active":
                return False
        elif h_disc != disc:
            return False
    px = (proxy or "all").strip()
    if px and px.lower() != "all":
        h_pid = str(host.get("proxy_id") or "")
        h_pname = str(host.get("proxy_name") or "")
        if px.lower() == "direct":
            if h_pid or h_pname:
                return False
        elif px.lower() == "proxy":
            if not (h_pid or h_pname):
                return False
        elif px != h_pid and px != h_pname:
            return False
    return True


def service_search(q: str = "", groupids: list[str] | None = None, proto: str = "all",
                   status: str = "all", discovery: str = "all", proxy: str = "all",
                   include_demo: bool = False) -> dict:
    """跨主机服务检索：在全部或勾选主机组的在管主机中，按服务名/协议/版本/端口/采集来源/Proxy 找服务。

    返回扁平服务行（含 IP/主机/组/端口/服务/版本/状态/延迟/采集来源/Proxy）与全量状态计数。
    计数只随范围（groupids/discovery/proxy）与协议（proto）变化，不随关键字 q 与状态筛选缩水。
    """
    sel = {str(g) for g in groupids} if groupids else None
    keyword = (q or "").strip().lower()
    base = []
    proxies_seen: dict[str, str] = {}
    for host in host_catalog(include_demo=include_demo):
        if not host["managed"]:
            continue
        if sel is not None and not ({g["groupid"] for g in host["groups"]} & sel):
            continue
        if host.get("proxy_name"):
            proxies_seen[str(host.get("proxy_id") or host["proxy_name"])] = str(host["proxy_name"])
        if not _match_host_filters(host, discovery=discovery, proxy=proxy):
            continue
        host_services = store.list_services(host["hostid"])
        for svc in host_services:
            if proto in ("tcp", "udp") and svc["proto"] != proto:
                continue
            comp = _companion_meta(svc, host_services)
            base.append({
                "hostid": host["hostid"],
                "host_name": host["name"],
                "ip": host["ip"],
                "groups": host["groups"],
                "discovery": host.get("discovery") or "",
                "proxy_name": host.get("proxy_name") or "",
                "proto": svc["proto"],
                "port": int(svc["port"]),
                "service": svc.get("service") or "",
                "protocol": svc.get("protocol") or "",
                "version": svc.get("version") or "",
                "rt_ms": svc.get("rt_ms"),
                "status": svc["status"],
                "state": svc["state"],
                "last_checked": svc.get("last_checked"),
                **comp,
            })

    counts = {"all": len(base)}
    for key in ("normal", "warning", "abnormal", "offline"):
        counts[key] = sum(1 for r in base if r["status"] == key)

    def match(row: dict) -> bool:
        if not keyword:
            return True
        haystack = f"{row['service']} {row['protocol']} {row['version']} {row['proto']} {row['port']} {row['proxy_name']}".lower()
        return keyword in haystack

    rows = [r for r in base if match(r) and (status == "all" or r["status"] == status)]
    order = {"abnormal": 0, "offline": 1, "warning": 2, "normal": 3}
    rows.sort(key=lambda r: (order.get(r["status"], 9), r["ip"] or "", r["port"]))
    matched = len(rows)
    return {
        "rows": rows[:2000],
        "matched": matched,
        "counts": counts,
        "scope_groups": sorted(sel) if sel else None,
        "proxies": [{"id": pid, "name": pname} for pid, pname in sorted(proxies_seen.items(), key=lambda x: x[1])],
    }


def service_types() -> list[str]:
    rows = store.query("SELECT DISTINCT service FROM svc WHERE service IS NOT NULL AND service != '' ORDER BY service")
    return [r["service"] for r in rows]


# --------------------------------------------------------------------- 漏洞匹配资产导出
# 主流组件名 -> NVD/CPE 2.3 标准 (vendor, product) 映射
_VULN_CPE_MAP: dict[str, tuple[str, str]] = {
    "openssh": ("openbsd", "openssh"),
    "nginx": ("f5", "nginx"),
    "apache httpd": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
    "microsoft-iis": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "apache tomcat": ("apache", "tomcat"),
    "tomcat": ("apache", "tomcat"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "mongodb": ("mongodb", "mongodb"),
    "redis": ("redis", "redis"),
    "memcached": ("memcached", "memcached"),
    "rabbitmq": ("vmware", "rabbitmq"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "zookeeper": ("apache", "zookeeper"),
    "kafka": ("apache", "kafka"),
    "influxdb": ("influxdata", "influxdb"),
    "grafana": ("grafana", "grafana"),
    "prometheus": ("prometheus", "prometheus"),
    "kubernetes api": ("kubernetes", "kubernetes"),
    "k8s api": ("kubernetes", "kubernetes"),
    "zabbix agent": ("zabbix", "zabbix"),
    "zabbix server": ("zabbix", "zabbix"),
    "oracle": ("oracle", "database_server"),
    "sql server": ("microsoft", "sql_server"),
    "mssql": ("microsoft", "sql_server"),
    "postfix": ("postfix", "postfix"),
    "exim": ("exim", "exim"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "dovecot imap": ("dovecot", "dovecot"),
    "dovecot pop3": ("dovecot", "dovecot"),
    "ollama": ("ollama", "ollama"),
    "service radar": ("service_radar", "service_radar"),
    "bind": ("isc", "bind"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "unbound": ("nlnetlabs", "unbound"),
    "openresty": ("openresty", "openresty"),
    "haproxy": ("haproxy", "haproxy"),
    "caddy": ("caddyserver", "caddy"),
    "chrony": ("tuxfamily", "chrony"),
    "samba": ("samba", "samba"),
    "sendmail": ("sendmail", "sendmail"),
    "uvicorn": ("encode", "uvicorn"),
}

_NON_VERSION_PATTERNS = (
    re.compile(r"(仅本机监听|外部不可达|未获取到版本|访问受限|需认证|CPong|协议插件)"),
    re.compile(r"^(?:TLS_|ECDHE-|DHE-|AES\d|CHACHA20|HTTP/\d|Linux\s|Windows\s|Darwin\s|FreeBSD\s)", re.I),
)
_CLEAN_VER_RE = re.compile(r"^v?(\d+(?:\.\d+)+(?:p\d+|(?:alpha|beta|rc)\d*)?)", re.I)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "_", (text or "").strip().lower()).strip("_")


def _parse_iso_ts(raw: str | None) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=config.CN_TZ)
    return dt.astimezone(config.CN_TZ)


def _normalize_vuln_component(service_name: str, version_raw: str) -> dict[str, str]:
    """将探测到的服务名与原始版本串清洗为适合 CVE/CPE 漏洞匹配的结构化字段。"""
    svc = (service_name or "").strip()
    raw = (version_raw or "").strip()
    mapped = _VULN_CPE_MAP.get(svc.lower())
    if mapped:
        vendor, product = mapped
    else:
        vendor, product = "", _slug(svc)

    # 过滤状态文案、TLS 套件名、SNMP 系统描述等非版本号内容
    if not raw or any(p.search(raw) for p in _NON_VERSION_PATTERNS):
        return {
            "vendor": vendor,
            "product": product,
            "version": "",
            "version_raw": raw,
            "distro_patch": "",
            "cpe23": "",
        }

    # 去掉前缀产品名（如 "nginx 1.18.0 (Ubuntu)" 或 "MySQL 8.0.46-0ubuntu0.24.04.5"）
    candidate = raw
    if svc and candidate.lower().startswith(svc.lower() + " "):
        candidate = candidate[len(svc):].strip()
    elif svc and candidate.lower().startswith(svc.lower() + "/"):
        candidate = candidate[len(svc) + 1:].strip()

    clean_ver = ""
    distro_patch = ""
    m = _CLEAN_VER_RE.match(candidate)
    if m:
        clean_ver = m.group(1)
        tail = candidate[m.end():].strip()
        if tail.startswith("-"):
            tail = tail[1:].strip()
        if tail.startswith("(") and tail.endswith(")"):
            tail = tail[1:-1].strip()
        distro_patch = tail[:80]

    cpe23 = ""
    if vendor and product and clean_ver:
        cpe23 = f"cpe:2.3:a:{vendor}:{product}:{clean_ver}:*:*:*:*:*:*:*"

    return {
        "vendor": vendor,
        "product": product,
        "version": clean_ver,
        "version_raw": raw,
        "distro_patch": distro_patch,
        "cpe23": cpe23,
    }


def _empty_os_info() -> dict[str, Any]:
    return {
        "uname": "",
        "kernel_name": "",
        "kernel_release": "",
        "arch": "",
        "name": "",
        "pretty_name": "",
        "id": "",
        "id_like": "",
        "version_id": "",
        "version": "",
        "codename": "",
        "os_release": {},
        "os_release_raw": "",
        "source": "",
        "collected_at": "",
    }


def _merge_os_info(raw: dict[str, Any] | None) -> dict[str, Any]:
    base = _empty_os_info()
    if isinstance(raw, dict):
        for k in base:
            if k in raw and raw[k] is not None:
                base[k] = raw[k]
        if base.get("collected_at"):
            base["collected_at"] = store.to_cn_iso(base["collected_at"]) or ""
    return base


def _collect_host_os_from_zabbix_api(hostids: list[str]) -> dict[str, dict[str, Any]]:
    """兜底：从 Zabbix Server 已有原生监控项批量读取 system.uname / system.sw.os / system.sw.arch。"""
    ids = [str(h) for h in hostids if str(h).strip()]
    if not ids:
        return {}
    try:
        items = zbx().call("item.get", {
            "hostids": ids,
            "output": ["hostid", "key_", "lastvalue", "status", "state"],
            "filter": {
                "key_": ["system.uname", "system.sw.os", "system.sw.os[name]", "system.sw.arch", "vfs.file.contents[/etc/os-release]"]
            },
        }) or []
    except Exception:  # noqa: BLE001
        return {}

    by_host: dict[str, dict[str, str]] = {}
    for it in items:
        if str(it.get("status", "0")) != "0":
            continue
        val = str(it.get("lastvalue") or "").strip()
        if not val or val.startswith("ZBX_NOTSUPPORTED"):
            continue
        hid = str(it.get("hostid") or "")
        if not hid:
            continue
        by_host.setdefault(hid, {})[str(it["key_"])] = val

    now_ts = store.now()
    result: dict[str, dict[str, Any]] = {}
    for hid, kv in by_host.items():
        u = scanner.parse_uname_info(kv.get("system.uname", ""))
        o = scanner.parse_os_release(kv.get("vfs.file.contents[/etc/os-release]", ""))
        if not u["arch"] and kv.get("system.sw.arch"):
            u["arch"] = kv["system.sw.arch"]
        if not o["pretty_name"]:
            o["pretty_name"] = kv.get("system.sw.os[name]") or kv.get("system.sw.os") or ""
        if not o["name"] and o["pretty_name"]:
            o["name"] = o["pretty_name"].split()[0]
        result[hid] = {
            **u,
            **o,
            "source": "zabbix_api",
            "collected_at": now_ts,
        }
    return result


def inventory_services(
    groupids: list[str] | None = None,
    state: str = "open",
    only_with_version: bool = False,
    updated_since: str | None = None,
    discovery: str = "all",
    proxy: str = "all",
    limit: int = 1000,
    offset: int = 0,
    include_demo: bool = False,
) -> dict:
    """面向漏洞匹配/CMDB 对接的全量标准化服务版本清单（含主机 uname -a、os-release、CPE 2.3、Proxy 与采集来源）。"""
    since_dt: datetime | None = None
    if updated_since:
        try:
            since_dt = _parse_iso_ts(updated_since)
        except ValueError as exc:
            raise ValueError(f"updated_since 时间格式不合法（请使用 ISO-8601，如 2026-12-08T00:00:00+08:00）: {exc}") from exc

    sel = {str(g) for g in groupids} if groupids else None
    scope_ready = store.scope_configured()
    target_hosts = []
    for host in host_catalog(include_demo=include_demo):
        # 与 group_overview 口径完全对齐：
        # - 已启用显式「纳管范围」时，严格只导出已纳管主机；
        # - 全新安装尚未配置过纳管范围时，看板默认展示全部主机，因此此处同样放行已有扫描记录的主机，避免导出为空。
        if scope_ready and not host["managed"]:
            continue
        if sel is not None and not ({g["groupid"] for g in host["groups"]} & sel):
            continue
        if not _match_host_filters(host, discovery=discovery, proxy=proxy):
            continue
        target_hosts.append(host)

    os_map = store.get_host_os_map()
    missing_os_ids = [
        str(h["hostid"]) for h in target_hosts
        if not os_map.get(str(h["hostid"])) or not os_map[str(h["hostid"])].get("uname")
    ]
    if missing_os_ids:
        api_os = _collect_host_os_from_zabbix_api(missing_os_ids)
        for hid, info in api_os.items():
            # 仅在本地无记录或无 uname 时用 Zabbix API 补齐，不覆盖已采集的完整 Agent os-release
            prev = os_map.get(hid) or {}
            merged = {**info, **{k: v for k, v in prev.items() if v}}
            os_map[hid] = merged

    rows: list[dict] = []
    for host in target_hosts:
        hid = str(host["hostid"])
        host_os = _merge_os_info(os_map.get(hid))
        host_services = store.list_services(hid)
        for svc in host_services:
            if state == "open" and svc.get("state") != "open":
                continue
            last_checked = svc.get("last_checked")
            if since_dt is not None:
                try:
                    checked_dt = _parse_iso_ts(last_checked)
                except ValueError:
                    checked_dt = None
                if checked_dt is None or checked_dt < since_dt:
                    continue
            norm = _normalize_vuln_component(svc.get("service") or "", svc.get("version") or "")
            if only_with_version and not norm["version"]:
                continue
            comp = _companion_meta(svc, host_services)
            rows.append({
                "hostid": host["hostid"],
                "host_name": host["name"],
                "ip": host["ip"],
                "groups": host["groups"],
                "proxy_name": host.get("proxy_name") or "",
                "discovery": host.get("discovery") or "",
                "os": host_os,
                "proto": svc["proto"],
                "port": int(svc["port"]),
                "state": svc["state"],
                "status": svc["status"],
                "service": svc.get("service") or "",
                "protocol": svc.get("protocol") or "",
                **norm,
                **comp,
                "last_seen": store.to_cn_iso(svc.get("last_seen")),
                "last_checked": store.to_cn_iso(last_checked),
            })

    rows.sort(key=lambda r: (r["ip"] or "", str(r["hostid"]), r["proto"], r["port"]))
    total = len(rows)
    limit = max(1, min(int(limit), 5000))
    offset = max(0, int(offset))
    page = rows[offset:offset + limit]
    return {
        "generated_at": datetime.now(config.CN_TZ).isoformat(timespec="seconds"),
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": (offset + len(page)) < total,
        "items": page,
    }


# --------------------------------------------------------------------- 扫描
def _filter_ports(spec: str, whitelist: str, blacklist: str) -> tuple[list[int], int]:
    """返回 (实际探测端口, 过滤后端口总数)；总数用于诚实地说明截断。"""
    ports = set(scanner.parse_ports(spec))
    white = set(scanner.parse_ports(whitelist))
    if white:
        ports = ports | white
    black = set(scanner.parse_ports(blacklist))
    ports -= black
    if not ports:
        ports = white
    ordered = sorted(ports)
    return ordered[:8000], len(ordered)


_ZBX_AGENT_FALLBACK_KEYS = {
    "agent.version": "version",
    "system.uname": "uname",
    "system.hostname": "hostname",
    "system.uptime": "uptime",
    "system.cpu.load[all,avg1]": "cpu_load_1m",
    "vm.memory.size[total]": "mem_total",
    "vm.memory.size[available]": "mem_available",
    "vfs.fs.size[/,pfree]": "root_free_pct",
}


_ZBX_SERVER_VERSION_KEY = "zabbix[version]"
_ZBX_SERVER_PORT = 10051


def _enrich_agent_from_zabbix_api(hostid: str, services: list[dict[str, Any]]) -> None:
    """当 10050（Zabbix Agent）或 10051（Zabbix Server/Proxy）开放但直连未取到版本时，
    直接只读复用该主机在 Zabbix 中已采集的标准监控项 lastvalue，不额外接触客户机。
    """
    agent_targets = [
        s for s in services
        if s.get("proto") == "tcp"
        and int(s.get("port") or 0) == scanner.ZABBIX_AGENT_PORT
        and s.get("state") == "open"
        and (not (s.get("version") or "").strip() or not s.get("agent"))
    ]
    server_targets = [
        s for s in services
        if s.get("proto") == "tcp"
        and int(s.get("port") or 0) == _ZBX_SERVER_PORT
        and s.get("state") == "open"
        and not (s.get("version") or "").strip()
    ]
    if not agent_targets and not server_targets:
        return
    keys: list[str] = []
    if agent_targets:
        keys.extend(_ZBX_AGENT_FALLBACK_KEYS.keys())
    if server_targets:
        keys.append(_ZBX_SERVER_VERSION_KEY)
    try:
        items = zbx().call("item.get", {
            "hostids": [str(hostid)],
            "output": ["key_", "lastvalue", "status", "state"],
            "filter": {"key_": keys},
        })
    except Exception:  # noqa: BLE001 - 兜底增强，不能影响扫描主流程
        return
    info: dict[str, str] = {}
    server_ver = ""
    for item in items or []:
        if str(item.get("status", "0")) != "0" or str(item.get("state", "0")) != "0":
            continue
        key = str(item.get("key_") or "")
        val = str(item.get("lastvalue") or "").strip()
        if not val or val.startswith("ZBX_NOTSUPPORTED"):
            continue
        if key == _ZBX_SERVER_VERSION_KEY:
            server_ver = val[:120]
            continue
        field = _ZBX_AGENT_FALLBACK_KEYS.get(key)
        if field:
            info[field] = val[:300]
    if info.get("version"):
        for svc in agent_targets:
            svc["service"] = "Zabbix Agent"
            svc["protocol"] = "Zabbix"
            if not (svc.get("version") or "").strip():
                svc["version"] = info["version"]
            if not (svc.get("detail") or "").strip() and info.get("uname"):
                svc["detail"] = info["uname"][:200]
            merged = dict(svc.get("agent") or {})
            for k, v in info.items():
                merged.setdefault(k, v)
            svc["agent"] = merged
    if server_ver:
        for svc in server_targets:
            if not (svc.get("service") or "").strip() or svc.get("service") == "未知服务":
                svc["service"] = "Zabbix Server"
            svc["protocol"] = "Zabbix"
            svc["version"] = server_ver
            if not (svc.get("detail") or "").strip():
                svc["detail"] = f"{svc['service']} {server_ver}"


def _push_values(host_tech: str, values: dict[str, Any]) -> tuple[bool, str]:
    if not values:
        return True, "无数据"
    last = (False, "未推送")
    for attempt in range(2):
        last = _push_once(host_tech, values)
        if last[0]:
            return last
        if attempt == 0:
            time.sleep(2)  # 新建监控项后等待 Server 配置缓存生效再重试一次
    return last


def _push_once(host_tech: str, values: dict[str, Any]) -> tuple[bool, str]:
    lines = []
    for key, value in values.items():
        safe_host = f'"{host_tech}"' if any(c in host_tech for c in ' "[]') else host_tech
        lines.append(f"{safe_host} {key} {value}")
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as handle:
        handle.write("\n".join(lines))
        path = handle.name
    try:
        proc = subprocess.run(
            [config.ZBX_SENDER_BIN, "-z", config.ZBX_SERVER_ADDR, "-p", str(config.ZBX_SERVER_PORT),
             "-v", "-i", path],
            capture_output=True, text=True, timeout=60,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        match = re.search(r"failed:\s*(\d+)", output)
        failed = int(match.group(1)) if match else -1
        ok = proc.returncode == 0 and failed == 0
        summary = match.group(0) if match else (output.strip().splitlines()[-1] if output.strip() else "")
        return ok, f"推送 {len(values)} 项，{summary}" if summary else f"推送 {len(values)} 项"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _reload_config_cache() -> None:
    """新建 trapper 监控项后让 Server 立即重载配置缓存，避免首批数据被丢弃。"""
    binary = shutil.which("zabbix_server") or "/usr/sbin/zabbix_server"
    try:
        subprocess.run([binary, "-R", "config_cache_reload"], capture_output=True, timeout=30)
    except Exception:  # noqa: BLE001
        pass


_ZBX_SR_PACKAGES_REGEX = (
    "^(openssh|nginx|openresty|apache2|httpd|haproxy|caddy|"
    "mysql|mariadb|percona|postgresql|redis|memcached|mongodb|rabbitmq|elasticsearch|"
    "bind|dnsmasq|unbound|chrony|ntp|snmp|net-snmp|postfix|exim|sendmail|vsftpd|"
    "proftpd|samba|tomcat|grafana|prometheus|zabbix)"
)
_ZBX_SR_PACKAGES_KEY = f'system.sw.packages["{_ZBX_SR_PACKAGES_REGEX}",all,full]'
_ZBX_SR_PACKAGES_GET_KEY = f'system.sw.packages.get["{_ZBX_SR_PACKAGES_REGEX}",all]'

_ZBX_ENHANCED_PORTS_FILE_KEY = "vfs.file.contents[/var/lib/zabbix-port-info/ports.json]"

_ZBX_ACTIVE_INVENTORY_KEYS = [
    _ZBX_ENHANCED_PORTS_FILE_KEY,
    "biz.ports.info",
    "vfs.file.contents[/proc/net/tcp]",
    "vfs.file.contents[/proc/net/tcp6]",
    "vfs.file.contents[/proc/net/udp]",
    "vfs.file.contents[/proc/net/udp6]",
    "vfs.file.contents[/etc/os-release]",
    "vfs.file.contents[/etc/redhat-release]",
    "system.uname",
    "system.sw.os",
    "system.sw.os[name]",
    "system.sw.arch",
    _ZBX_SR_PACKAGES_GET_KEY,
    "system.sw.packages.get[,all]",
    "system.sw.packages.get",
    _ZBX_SR_PACKAGES_KEY,
    "system.sw.packages",
    "agent.version",
    "zabbix[version]",
]


def _collect_host_active_inventory_from_zabbix_api(
    hostid: str,
    protos: list[str],
    blacklist_ports: set[int] | None = None,
) -> dict[str, Any] | None:
    """单向 Active / Proxy 隔离主机兜底采集：只读消费 Zabbix 原生 Active 监控项数据。

    要求 Zabbix 侧已挂接原生只读 Active 监控项（如 ``config/zabbix/template_service_radar_native_active.yaml``），
    不改动目标客户机配置、无需开启 ``system.run``；并结合 ``system.sw.packages(.get)`` 交叉补全端口服务版本。
    """
    try:
        items = zbx().call("item.get", {
            "hostids": [str(hostid)],
            "output": ["key_", "lastvalue", "status", "state"],
            "filter": {"key_": _ZBX_ACTIVE_INVENTORY_KEYS},
        }) or []
    except Exception:  # noqa: BLE001
        return None

    vals: dict[str, str] = {}
    for item in items:
        if str(item.get("status", "0")) != "0":
            continue
        if str(item.get("state", "0")) != "0":
            continue
        key = str(item.get("key_") or "")
        val = str(item.get("lastvalue") or "").strip()
        if key and val and key not in vals:
            vals[key] = val

    enhanced_raw = vals.get(_ZBX_ENHANCED_PORTS_FILE_KEY) or vals.get("biz.ports.info", "")
    enhanced_ports: list[dict[str, Any]] = []
    enhanced_os: dict[str, Any] = {}
    if enhanced_raw.lstrip().startswith("{"):
        try:
            parsed_enh = json.loads(enhanced_raw)
            if isinstance(parsed_enh, dict):
                if isinstance(parsed_enh.get("ports"), list):
                    enhanced_ports = [p for p in parsed_enh["ports"] if isinstance(p, dict)]
                if isinstance(parsed_enh.get("os"), dict):
                    enhanced_os = {k: v for k, v in parsed_enh["os"].items() if v}
        except (ValueError, TypeError):
            enhanced_ports = []

    t4 = vals.get("vfs.file.contents[/proc/net/tcp]", "")
    t6 = vals.get("vfs.file.contents[/proc/net/tcp6]", "")
    u4 = vals.get("vfs.file.contents[/proc/net/udp]", "")
    u6 = vals.get("vfs.file.contents[/proc/net/udp6]", "")
    if not enhanced_ports and not any(("local_address" in txt or txt.lstrip().startswith("[")) for txt in (t4, t6, u4, u6)):
        return None

    bl = blacklist_ports or set()
    wanted_protos = {p.lower() for p in (protos or ["tcp"])}
    pkg_json = (
        vals.get(_ZBX_SR_PACKAGES_GET_KEY)
        or vals.get("system.sw.packages.get[,all]")
        or vals.get("system.sw.packages.get", "")
    )
    pkg_text = vals.get(_ZBX_SR_PACKAGES_KEY) or vals.get("system.sw.packages", "")
    packages = scanner.parse_zabbix_packages(
        raw_json=pkg_json,
        raw_text=pkg_text,
    )
    agent_ver = vals.get("agent.version", "")
    zbx_srv_ver = vals.get("zabbix[version]", "")

    services: list[dict[str, Any]] = []
    if enhanced_ports:
        # 优先消费 agent/zabbix_port_info.py 上报的完整进程 + 源码/包版本清单
        for item in enhanced_ports:
            proto = str(item.get("proto") or "tcp").lower()
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if proto not in wanted_protos or not (1 <= port <= 65535):
                continue
            if port >= scanner.EPHEMERAL_PORT_START or port in bl:
                continue
            if proto == "udp" and port in scanner.WEAK_UDP:
                continue
            bind_hint = str(item.get("bind") or item.get("address") or "0.0.0.0").strip()
            loopback_only = scanner._is_loopback(bind_hint)
            svc_name = str(item.get("service") or item.get("process") or "").strip() or scanner._hint_service(port, proto)
            ver = scanner._strip_pkg_version(str(item.get("version") or "").strip())
            ver_src = str(item.get("source") or item.get("version_source") or "").strip()
            svc_proto = proto.upper()
            inferred = scanner.infer_service_from_packages(
                port, proto, packages, agent_version=agent_ver, zbx_server_version=zbx_srv_ver,
            )
            if inferred:
                if not ver and inferred[1]:
                    ver = inferred[1]
                    ver_src = ver_src or "packages"
                svc_proto = inferred[2]
            if not ver and loopback_only:
                ver = f"仅本机监听 ({bind_hint})"
            proc_name = str(item.get("process") or "").strip()
            container_id = str(item.get("container") or "").strip()
            tags = [f"仅本机监听 {bind_hint}" if loopback_only else f"监听 {bind_hint}"]
            if proc_name:
                tags.append(f"进程 {proc_name}")
            if ver_src:
                tags.append(ver_src)
            if container_id:
                tags.append(f"容器 {container_id[:12]}")
            services.append({
                "port": port,
                "proto": proto,
                "state": "open",
                "rt_ms": None,
                "service": svc_name,
                "version": ver,
                "detail": f"Zabbix 增强上报（{' · '.join(tags)}）",
                "protocol": svc_proto,
            })
    else:
        inv = scanner.parse_proc_net_inventory(tcp4=t4, tcp6=t6, udp4=u4, udp6=u6)
        if "tcp" in wanted_protos:
            for port, addrs in sorted(inv["tcp"].items()):
                if port >= scanner.EPHEMERAL_PORT_START or port in bl:
                    continue
                loopback_only = scanner._is_loopback_only(addrs)
                bind_hint = addrs[0] if addrs else "0.0.0.0"
                inferred = scanner.infer_service_from_packages(
                    port, "tcp", packages, agent_version=agent_ver, zbx_server_version=zbx_srv_ver,
                )
                if inferred:
                    svc_name, ver, svc_proto = inferred
                    detail = (
                        f"Zabbix Active 上报（仅本机监听 {bind_hint} · 软件包匹配）"
                        if loopback_only else f"Zabbix Active 上报（监听 {bind_hint} · 软件包匹配）"
                    )
                else:
                    svc_name = scanner._hint_service(port, "tcp")
                    svc_proto = "TCP"
                    ver = f"仅本机监听 ({bind_hint})" if loopback_only else ""
                    detail = (
                        f"Zabbix Active 上报（仅本机监听 {bind_hint}）"
                        if loopback_only else f"Zabbix Active 上报（监听 {bind_hint}）"
                    )
                services.append({
                    "port": port,
                    "proto": "tcp",
                    "state": "open",
                    "rt_ms": None,
                    "service": svc_name,
                    "version": ver,
                    "detail": detail,
                    "protocol": svc_proto,
                })

        if "udp" in wanted_protos:
            for port, addrs in sorted(inv["udp"].items()):
                if port >= scanner.EPHEMERAL_PORT_START or port in bl or port in scanner.WEAK_UDP:
                    continue
                loopback_only = scanner._is_loopback_only(addrs)
                bind_hint = addrs[0] if addrs else "0.0.0.0"
                inferred = scanner.infer_service_from_packages(
                    port, "udp", packages, agent_version=agent_ver, zbx_server_version=zbx_srv_ver,
                )
                if inferred:
                    svc_name, ver, svc_proto = inferred
                    detail = (
                        f"Zabbix Active 上报（仅本机监听 {bind_hint} · 软件包匹配）"
                        if loopback_only else f"Zabbix Active 上报（监听 {bind_hint} · 软件包匹配）"
                    )
                else:
                    svc_name = scanner._hint_service(port, "udp")
                    svc_proto = "UDP"
                    ver = f"仅本机监听 ({bind_hint})" if loopback_only else ""
                    detail = (
                        f"Zabbix Active 上报（仅本机监听 {bind_hint}）"
                        if loopback_only else f"Zabbix Active 上报（监听 {bind_hint}）"
                    )
                services.append({
                    "port": port,
                    "proto": "udp",
                    "state": "open",
                    "rt_ms": None,
                    "service": svc_name,
                    "version": ver,
                    "detail": detail,
                    "protocol": svc_proto,
                })

    if not services:
        return None

    os_info: dict[str, Any] = dict(enhanced_os)
    uname_raw = vals.get("system.uname") or vals.get("system.sw.os") or ""
    if uname_raw and not os_info.get("uname"):
        os_info.update(scanner.parse_uname_info(uname_raw))
    if vals.get("system.sw.arch") and not os_info.get("arch"):
        os_info["arch"] = vals["system.sw.arch"]
    os_rel_raw = vals.get("vfs.file.contents[/etc/os-release]", "")
    if os_rel_raw:
        os_info.update(scanner.parse_os_release(os_rel_raw))
    elif vals.get("vfs.file.contents[/etc/redhat-release]"):
        rh = vals["vfs.file.contents[/etc/redhat-release]"].splitlines()[0].strip()
        os_info.setdefault("pretty_name", rh)
        os_info.setdefault("name", rh)
    elif vals.get("system.sw.os[name]"):
        os_info.setdefault("pretty_name", vals["system.sw.os[name]"])
        os_info.setdefault("name", vals["system.sw.os[name]"])
    if os_info:
        os_info["source"] = "zabbix_active"

    return {
        "reachable": True,
        "aborted": False,
        "discovery": "zabbix_active",
        "services": services,
        "os_info": os_info or None,
    }


def run_scan(hostid: str, actor: str = "system", triggered_by: str = "manual",
             only_ports: Iterable[int] | None = None,
             only_protos: Iterable[str] | None = None) -> dict:
    """执行一次服务端主动扫描，结果写库并同步 Zabbix 监控项/触发器。

    ``only_ports`` / ``only_protos`` 用于单端口「重测」：只探测指定端口，
    不移除其他端口、不判定主机整体不可达、不改动其他端口的旧状态。
    """
    host = next((h for h in host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise ValueError("主机不存在")
    if host.get("cfg_source") == "demo":
        return {"ok": False, "message": "本地演示主机不发起实网扫描", "hostid": hostid}
    if not host["managed"]:
        return {"ok": False, "message": "主机未纳管，请先点击「纳管」再扫描", "hostid": hostid}
    if not host["enabled"]:
        return {"ok": False, "message": "该主机已停用监控", "hostid": hostid}
    with _SCAN_LOCK:
        if hostid in _SCANNING_HOSTS:
            return {"ok": False, "busy": True, "message": "该主机正在扫描中，请稍候", "hostid": hostid}
        _SCANNING_HOSTS.add(hostid)
    try:
        return _run_scan_locked(host, hostid, actor, triggered_by, only_ports, only_protos)
    finally:
        with _SCAN_LOCK:
            _SCANNING_HOSTS.discard(hostid)


def _run_scan_locked(host: dict, hostid: str, actor: str, triggered_by: str,
                     only_ports: Iterable[int] | None,
                     only_protos: Iterable[str] | None) -> dict:

    groupids = [g["groupid"] for g in host["groups"]]
    cfg = store.effective_cfg(hostid, groupids)
    settings = store.get_settings()
    collect_mode = str(cfg.get("collect_mode") or settings.get("collect_mode") or "hybrid").strip().lower()
    if collect_mode not in ("hybrid", "radar", "zabbix"):
        collect_mode = "hybrid"
    ip = host["ip"]
    single_port = bool(only_ports)
    if not ip and not (collect_mode in ("zabbix", "hybrid") and not single_port):
        return {"ok": False, "message": "主机未配置 IP，无法探测", "hostid": hostid}
    default_protos = [p.strip() for p in str(cfg["protos"]).split(",") if p.strip() in ("tcp", "udp")]
    if single_port:
        try:
            ports = sorted({int(p) for p in only_ports if 1 <= int(p) <= 65535})
        except (TypeError, ValueError) as exc:
            raise ValueError("重测端口参数不合法") from exc
        if not ports:
            raise ValueError("未指定要重测的端口")
        wanted = [str(p).strip() for p in (only_protos or default_protos or ["tcp"])]
        protos = [p for p in wanted if p in ("tcp", "udp")] or ["tcp"]
        configured_total = len(ports)
        truncated = False
    else:
        ports, configured_total = _filter_ports(cfg["port_spec"], settings.get("whitelist", ""),
                                                settings.get("blacklist", ""))
        protos = default_protos
        truncated = configured_total > len(ports)
    scan_mode = str(settings.get("scan_mode", "gentle"))
    if scan_mode not in ("standard", "gentle"):
        scan_mode = "gentle"
    try:
        concurrency = int(settings.get("scan_concurrency", 48))
    except (TypeError, ValueError):
        concurrency = 48
    concurrency = max(1, min(concurrency, 256))
    jitter_ms = 0.0
    if scan_mode == "gentle":
        # 温和模式：并发压到 24 以内，并在每次连接前加 0–20ms 抖动
        concurrency = min(concurrency, 24)
        jitter_ms = 20.0
    try:
        warn_rt = float(settings.get("warn_rt", 800))
    except (TypeError, ValueError):
        warn_rt = 800.0
    started = time.time()
    agent_host = (host.get("agent_ip") or ip) if _agent_enrich_enabled(settings) else None
    blacklist_ports = set(scanner.parse_ports(settings.get("blacklist", "")))
    agent_discovery_host = host.get("agent_ip") or ip

    outcome: dict[str, Any] | None = None
    if collect_mode in ("zabbix", "hybrid") and not single_port:
        # 优先检测并只读消费 Zabbix 数据库中的采集结果：
        # 1) 优先使用增强采集脚本（ports.json）；
        # 2) 无增强脚本时使用普通原生模板（/proc/net/* + 软件包）兜底；
        # 只要任一有数据，Service Radar 仅做展示与本地 SQLite 缓存，绝不对目标主机发起扫描。
        outcome = _collect_host_active_inventory_from_zabbix_api(hostid, protos, blacklist_ports)
        if not outcome and collect_mode == "zabbix":
            duration = int((time.time() - started) * 1000)
            msg = "当前为「仅 Zabbix 模板（零发包）」模式，尚未在 Zabbix 数据库中获取到该主机的模板采集数据（请先在「资产管理 → Zabbix 模板」导入并自动挂主机）"
            store.add_scan_log(hostid, host["name"], duration, 0, 0, triggered_by, actor, False, msg)
            if triggered_by == "manual":
                store.add_audit(actor, "手动扫描", host["name"], msg, "")
            return {"ok": False, "hostid": hostid, "host": host["name"], "ip": ip,
                    "collect_mode": collect_mode, "duration_ms": duration, "message": msg}
        if not outcome and not ip:
            duration = int((time.time() - started) * 1000)
            msg = "主机未配置 IP，且尚未在 Zabbix 数据库中获取到模板采集数据"
            store.add_scan_log(hostid, host["name"], duration, 0, 0, triggered_by, actor, False, msg)
            return {"ok": False, "hostid": hostid, "host": host["name"], "ip": ip,
                    "collect_mode": collect_mode, "duration_ms": duration, "message": msg}

    if outcome is None:
        try:
            probe_ip = ip
            if (
                single_port
                and scanner._is_loopback(ip)
                and config.PORT in ports
                and config.HOST not in ("", "0.0.0.0", "::", "127.0.0.1", "localhost", "::1")
            ):
                probe_ip = config.HOST
            outcome = asyncio.run(scanner.scan_host(
                probe_ip, ports, protos, concurrency=concurrency, jitter_ms=jitter_ms,
                agent_host=agent_host,
                detect_proxy=not single_port,
                restrict_udp=not single_port,
                use_agent_discovery=not single_port,
                agent_discovery_host=agent_discovery_host,
                blacklist=blacklist_ports,
            ))
        except Exception as exc:  # noqa: BLE001
            store.add_scan_log(hostid, host["name"], int((time.time() - started) * 1000), len(ports), 0,
                               triggered_by, actor, False, str(exc))
            # 单端口重测异常不代表整机不可达，更不能用它刷新 last_scan 或清空整机计数
            if not single_port:
                store.set_host_state(hostid, False, 0, 0, 0, f"扫描异常: {exc}")
            return {"ok": False, "message": f"扫描失败: {exc}", "hostid": hostid}

        if outcome.get("aborted"):
            reason = str(outcome.get("abort_reason") or "检测到异常代理响应，已中止本次扫描")
            duration = int((time.time() - started) * 1000)
            store.add_scan_log(hostid, host["name"], duration, len(ports), 0, triggered_by, actor, False, reason)
            if triggered_by == "manual":
                store.add_audit(actor, "扫描熔断", host["name"], reason, "")
            return {
                "ok": False,
                "aborted": True,
                "hostid": hostid,
                "host": host["name"],
                "ip": ip,
                "duration_ms": duration,
                "total_ports": len(ports),
                "message": reason,
            }

    # 若 10050 开放但直连未拿到 Agent 版本，零接触复用 Zabbix Server 已有监控项数据补齐
    _enrich_agent_from_zabbix_api(hostid, outcome.get("services") or [])

    # 整机扫描时持久化主机内核（uname -a）与发行版（/etc/os-release），供漏洞匹配接口直出
    if not single_port:
        os_info = outcome.get("os_info")
        if isinstance(os_info, dict) and (os_info.get("uname") or os_info.get("pretty_name") or os_info.get("os_release")):
            store.set_host_os_info(hostid, {**os_info, "collected_at": store.now()})
        elif str(outcome.get("discovery") or "") != "zabbix_active":
            api_os = _collect_host_os_from_zabbix_api([hostid]).get(str(hostid))
            if api_os:
                store.set_host_os_info(hostid, api_os)

    discovery = str(outcome.get("discovery") or "network")
    existing = {f"{s['proto']}:{s['port']}": s for s in store.list_services(hostid)}
    allowed = {f"{proto}:{port}" for proto in protos for port in ports}
    write_zabbix_items = _zabbix_port_items_enabled(settings)
    full_discovery = discovery in ("agent_proc", "zabbix_active")
    if not single_port and not full_discovery and not allowed and existing:
        # 端口范围/黑白名单配置异常导致 0 个可扫端口时，保留既有服务卡，
        # 绝不把“配置坏了”当成“服务全部下线”清库。
        message = "扫描范围解析为 0 个端口，已保留既有服务；请检查端口范围与黑白名单配置"
        store.add_scan_log(hostid, host["name"], int((time.time() - started) * 1000), 0, 0,
                           triggered_by, actor, False, message)
        return {"ok": False, "message": message, "hostid": hostid}
    if not single_port:
        for key in list(existing):
            proto, port_text = key.split(":")
            port_num = int(port_text)
            if full_discovery:
                # 原生 Agent 零扫 / Zabbix Active 上报发现全量监听端口：仅清理黑名单或已停用协议的记录，
                # 其余消失的端口留给下方失联判定逻辑转为 abnormal。
                out_of_scope = (proto not in protos) or (port_num in blacklist_ports)
            else:
                out_of_scope = key not in allowed
            if out_of_scope:
                store.delete_service(hostid, proto, port_num)
                existing.pop(key)
                if write_zabbix_items:
                    _remove_port_trigger(host["host"], host["name"], proto, port_num)
    seen: set[str] = set()
    opened_keys: set[str] = set()
    newly_abnormal: set[str] = set()
    values: dict[str, Any] = {}
    open_count = abnormal_count = warning_count = 0
    tracked: list[tuple[str, int, str, str]] = []  # proto, port, service, version

    for svc in outcome["services"]:
        key = f"{svc['proto']}:{svc['port']}"
        seen.add(key)
        prev = existing.get(key)
        previously_open = bool(prev and prev["state"] == "open")
        status = scanner.classify_status(svc["state"], svc.get("rt_ms"), warn_rt, previously_open)
        if svc["state"] == "open":
            opened_keys.add(key)
            open_count += 1
            if status == "warning":
                warning_count += 1
            agent_info = json.dumps(svc.get("agent"), ensure_ascii=False) if svc.get("agent") else None
            store.upsert_service(hostid, svc["proto"], svc["port"], "open", svc.get("service"),
                                 svc.get("version"), svc.get("rt_ms"), status, svc.get("detail", ""),
                                 protocol=svc.get("protocol"), agent_info=agent_info)
            tracked.append((svc["proto"], svc["port"], svc.get("service") or "", svc.get("version") or ""))
        elif previously_open:
            newly_abnormal.add(key)
            abnormal_count += 1
            store.upsert_service(hostid, svc["proto"], svc["port"], "closed", prev.get("service"),
                                 prev.get("version"), None, "abnormal", "端口失联：最近一次探测无响应",
                                 protocol=prev.get("protocol"))
            tracked.append((svc["proto"], svc["port"], prev.get("service") or "", prev.get("version") or ""))
        elif single_port and prev:
            # 单端口重测仍未响应：只刷新检查时间，不把它新记成服务
            store.upsert_service(hostid, svc["proto"], svc["port"], prev["state"], prev.get("service"),
                                 prev.get("version"), None, prev.get("status") or "abnormal",
                                 "重测仍无响应", protocol=prev.get("protocol"))
            tracked.append((svc["proto"], svc["port"], prev.get("service") or "", prev.get("version") or ""))

    # 之前开放、本次未出现在结果中的端口（UDP 无响应 / TCP 超时）也判定为异常。
    # 整机不可达时不能走这里：否则会先被改成 abnormal，后面的 offline 降级就找不到
    # status in (normal, warning) 的行，unreachable 会恒为 0。
    if outcome["reachable"] and not single_port:
        for key, prev in existing.items():
            if key in seen or prev["state"] != "open":
                continue
            proto, port_text = key.split(":")
            newly_abnormal.add(key)
            abnormal_count += 1
            store.upsert_service(hostid, proto, int(port_text), "closed", prev.get("service"),
                                 prev.get("version"), None, "abnormal", "端口失联：最近一次探测无响应",
                                 protocol=prev.get("protocol"))
            tracked.append((proto, int(port_text), prev.get("service") or "", prev.get("version") or ""))
        # 此前已失联、本次依旧未恢复的端口必须继续计入 abnormal_count，
        # 保证 host_state / 扫描返回值 / 审计日志 与 svc 表统计口径完全一致。
        for key, prev in existing.items():
            if key in opened_keys or key in newly_abnormal:
                continue
            if store.count_bucket(str(prev.get("state") or ""), str(prev.get("status") or "")) == "abnormal":
                abnormal_count += 1

    if not outcome["reachable"] and not single_port:
        for svc in store.list_services(hostid):
            if svc["status"] in ("normal", "warning"):
                store.upsert_service(hostid, svc["proto"], int(svc["port"]), svc["state"], svc.get("service"),
                                     svc.get("version"), None, "offline", "主机不可达",
                                     protocol=svc.get("protocol"))
        open_count = 0
        warning_count = 0
        abnormal_count = sum(
            1 for prev in existing.values()
            if store.count_bucket(str(prev.get("state") or ""), str(prev.get("status") or "")) == "abnormal"
        )

    if single_port:
        # 单端口重测：统计沿用库里已知端口，避免把开放端口数刷成 1
        rows_now = store.list_services(hostid)
        counts_now = store.counts_from_rows(rows_now)
        open_count = counts_now["open"]
        abnormal_count = counts_now["abnormal"]
        warning_count = counts_now["warning"]

    reachable_flag = outcome["reachable"] if (outcome["reachable"] or not single_port) else host["reachable"]
    # 单端口重测只更新端口计数，不刷新 last_scan：last_scan 是整机周期调度的依据
    store.set_host_state(hostid, reachable_flag, open_count, abnormal_count, warning_count,
                         touch_scan=not single_port, discovery=discovery if not single_port else None)

    # ---- 兼容层：默认不向 Zabbix 写端口 item，Zabbix 只作为主机清单 ----
    message = ""
    if write_zabbix_items:
        try:
            created = sync_zabbix(host, cfg, tracked, open_count, abnormal_count)
            if created:
                _reload_config_cache()
            for proto, port, _service, _version in tracked:
                state = next((s for s in store.list_services(hostid) if s["proto"] == proto and int(s["port"]) == port), None)
                if not state:
                    continue
                values[f"biz.port.status[{proto},{port}]"] = 1 if state["state"] == "open" else 0
                values[f"biz.port.rt[{proto},{port}]"] = round(float(state["rt_ms"] or 0), 1)
            values["biz.scan.open"] = open_count
            values["biz.scan.abnormal"] = abnormal_count
            ok, message = _push_values(host["host"], values)
            if not ok:
                message = f"数据推送失败: {message}"
        except Exception as exc:  # noqa: BLE001
            message = f"Zabbix 同步异常: {exc}"

    notes: list[str] = []
    if not outcome["reachable"] and not single_port:
        notes.append("主机不可达")
    if discovery == "agent_proc" and not single_port:
        notes.append("Agent 零扫发现（/proc/net）")
    elif discovery == "zabbix_active" and not single_port:
        notes.append("Zabbix Active 原生上报（/proc/net + 软件包匹配）")
    elif truncated:
        notes.append(f"配置 {configured_total} 个端口，实际探测 {len(ports)} 个（单次上限 8000）")
    if single_port:
        if len(ports) == 1:
            notes.append(f"单端口重测：{ports[0]}/{protos[0].upper()}")
        else:
            notes.append(f"指定端口重测：{len(ports)} 个（{ports[0]}/{protos[0].upper()} 起）")
    if message:
        notes.append(message)
    message = "；".join(notes)

    try:
        store.trim_history(hostid)
    except Exception as exc:  # noqa: BLE001
        global _trim_warned
        if not _trim_warned:
            logger.warning("trim_history 失败，历史表将不会自动收敛（后续同类错误不再重复）: %s", exc)
            _trim_warned = True

    invalidate_overview_cache()
    duration = int((time.time() - started) * 1000)
    logged_total = len(outcome["services"]) if (full_discovery and not single_port) else len(ports)
    store.add_scan_log(hostid, host["name"], duration, logged_total, open_count, triggered_by, actor, True, message)
    if triggered_by == "manual":
        if not outcome["reachable"] and not single_port:
            audit_detail = f"探测 {ip} 共 {logged_total} 个端口：主机不可达"
        elif discovery == "agent_proc" and not single_port:
            audit_detail = f"Agent 零扫发现 {ip} 共 {logged_total} 个监听端口，开放 {open_count}，异常 {abnormal_count}"
        elif discovery == "zabbix_active" and not single_port:
            audit_detail = f"Zabbix Active 上报 {ip} 共 {logged_total} 个监听端口，开放 {open_count}，异常 {abnormal_count}"
        else:
            audit_detail = f"探测 {ip} 共 {logged_total} 个端口，开放 {open_count}，异常 {abnormal_count}"
        if truncated and not full_discovery:
            audit_detail += f"（配置 {configured_total} 个，按 8000 上限截断）"
        if single_port:
            if len(ports) == 1:
                audit_detail = f"单端口重测 {ports[0]}/{protos[0].upper()}，开放 {open_count}，异常 {abnormal_count}"
            else:
                audit_detail = f"指定端口重测 {len(ports)} 个，开放 {open_count}，异常 {abnormal_count}"
        store.add_audit(actor, "手动扫描", host["name"], audit_detail, "")
    return {
        "ok": True,
        "hostid": hostid,
        "host": host["name"],
        "ip": ip,
        "collect_mode": collect_mode,
        "discovery": discovery,
        "duration_ms": duration,
        "total_ports": logged_total,
        "configured_ports": configured_total,
        "truncated": truncated if discovery != "agent_proc" else False,
        "open_ports": open_count,
        "abnormal_ports": abnormal_count,
        "warning_ports": warning_count,
        "reachable": outcome["reachable"],
        "message": message,
        "last_scan": store.host_states().get(hostid, {}).get("last_scan"),
    }


def sync_zabbix(host: dict, cfg: dict, tracked: Iterable[tuple[str, int, str, str]],
                open_count: int, abnormal_count: int) -> int:
    """确保 trapper 监控项与触发器存在（不改动被监控主机 Agent），返回新建监控项数量。"""
    hostid = host["hostid"]
    host_tech = host["host"]
    created = 0
    _, new = zbx().ensure_trapper_item(hostid, "开放端口数", "biz.scan.open", 3)
    created += int(new)
    _, new = zbx().ensure_trapper_item(hostid, "异常端口数", "biz.scan.abnormal", 3)
    created += int(new)
    duration = int(cfg.get("alert_duration", 300))
    severity = int(cfg.get("alert_severity", 4))
    for proto, port, service, version in tracked:
        name = f"{proto.upper()} {port} {service or '服务'}".strip()
        _, new = zbx().ensure_trapper_item(hostid, f"{name} 状态", f"biz.port.status[{proto},{port}]", 3)
        created += int(new)
        _, new = zbx().ensure_trapper_item(hostid, f"{name} 响应延迟", f"biz.port.rt[{proto},{port}]", 0, "ms")
        created += int(new)
        zbx().ensure_trigger(
            host_tech, f"biz.port.status[{proto},{port}]",
            f"{host['name']} 端口 {port}/{proto.upper()} 服务失联",
            duration, severity,
            comments="由业务服务看板自动生成：服务端端口探测持续失败即触发。",
        )
    return created


def _remove_port_trigger(host_tech: str, host_name: str, proto: str, port: int) -> None:
    """端口被移出扫描范围时，清理对应触发器，避免残留告警。"""
    description = f"{host_name} 端口 {port}/{proto.upper()} 服务失联"
    try:
        found = zbx().call("trigger.get", {"output": ["triggerid"], "filter": {"description": description}})
        for trigger in found:
            zbx().delete_trigger(trigger["triggerid"])
    except Exception:  # noqa: BLE001
        pass


def refresh_alert_rules(hostid: str) -> int:
    """配置变更后立即刷新已纳管端口的触发器阈值与级别，无需等待下一次扫描。"""
    if not _zabbix_port_items_enabled():
        return 0
    host = next((h for h in host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        return 0
    cfg = store.effective_cfg(hostid, [g["groupid"] for g in host["groups"]])
    services = store.list_services(hostid)
    updated = 0
    for svc in services:
        zbx().ensure_trigger(
            host["host"], f"biz.port.status[{svc['proto']},{int(svc['port'])}]",
            f"{host['name']} 端口 {int(svc['port'])}/{svc['proto'].upper()} 服务失联",
            int(cfg.get("alert_duration", 300)), int(cfg.get("alert_severity", 4)),
            comments="由业务服务看板自动生成：服务端端口探测持续失败即触发。",
        )
        updated += 1
    return updated


def set_monitoring(hostids: Iterable[str], enabled: bool, actor: str = "admin") -> dict:
    """批量启停端口探测；默认不再改动 Zabbix 触发器。

    返回逐台结果：无 host_cfg 的在管主机按需创建配置行，不再静默跳过；
    未纳管/不存在的主机记为失败并带原因，供前端如实展示。
    """
    results: list[dict] = []
    write_zabbix_items = _zabbix_port_items_enabled()
    hosts = {h["hostid"]: h for h in host_catalog(include_demo=True)}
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
        store.save_host_cfg(hostid, {**cfg, "enabled": 1 if enabled else 0})
        if write_zabbix_items:
            try:
                zbx().set_triggers_status(hostid, enabled)
            except ZabbixError:
                pass
        results.append({"hostid": hostid, "ok": True})
    changed = sum(1 for r in results if r["ok"])
    store.add_audit(actor, "批量启停监控", f"{changed}/{len(results)} 台主机", "启用" if enabled else "停用", "")
    invalidate_overview_cache()
    return {"succeeded": changed, "failed": len(results) - changed, "results": results}


def bulk_scan(hostids: list[str], actor: str, triggered_by: str = "manual") -> list[dict]:
    """批量扫描：最多 8 线程并发扫描不同主机，单台失败不影响其他主机。"""
    from concurrent.futures import ThreadPoolExecutor

    def _one(hostid: str) -> dict:
        try:
            return run_scan(hostid, actor, triggered_by)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "hostid": hostid, "message": str(exc)}

    if len(hostids) <= 1:
        return [_one(h) for h in hostids]
    with ThreadPoolExecutor(max_workers=min(8, len(hostids))) as pool:
        return list(pool.map(_one, hostids))


def apply_group_config(groupid: str, patch: dict, actor: str) -> dict:
    store.save_group_cfg(groupid, patch)
    # 只下发到组内“在管且未单独覆盖”的主机；未纳管主机与主机级覆盖都不受影响。
    hosts = [h for h in host_catalog()
             if h.get("managed") and any(g["groupid"] == groupid for g in h["groups"])]
    changed = 0
    for host in hosts:
        cfg = store.get_host_cfg(host["hostid"]) or {}
        # 组配置只作用于未单独覆盖的主机
        if cfg.get("source") == "host":
            continue
        store.save_host_cfg(host["hostid"], {
            "host": host["name"], "ip": host["ip"], "source": "group",
            "port_spec": patch.get("port_spec", cfg.get("port_spec")),
            "interval": patch.get("interval", cfg.get("interval")),
            "protos": patch.get("protos", cfg.get("protos")),
            "exclude_system": patch.get("exclude_system", cfg.get("exclude_system")),
            "sshd_mode": patch.get("sshd_mode", cfg.get("sshd_mode")),
            "alert_duration": patch.get("alert_duration", cfg.get("alert_duration")),
            "alert_severity": patch.get("alert_severity", cfg.get("alert_severity")),
            "enabled": patch.get("enabled", cfg.get("enabled", 1)),
        })
        changed += 1
    for host in hosts:
        if (store.get_host_cfg(host["hostid"]) or {}).get("source") == "host":
            continue
        try:
            refresh_alert_rules(host["hostid"])
        except Exception:  # noqa: BLE001
            pass
    store.add_audit(actor, "批量应用组配置", groupid, json.dumps(patch, ensure_ascii=False), "")
    return {"ok": True, "hosts": changed}


def history_for(hostid: str, proto: str, port: int) -> dict:
    local = store.service_history(hostid, proto, port)
    zabbix_points: list[dict] = []
    try:
        items = zbx().items_by_host(hostid, search_key=f"biz.port.rt[{proto},{port}]")
        if items:
            for point in zbx().history(items[0]["itemid"], 60):
                zabbix_points.append({"clock": int(point["clock"]), "value": float(point["value"])})
            zabbix_points.reverse()
    except ZabbixError:
        zabbix_points = []
    return {"local": local, "zabbix": zabbix_points}


def _sync_host_state_counts(hostid: str, reachable: bool) -> dict[str, int]:
    counts = store.counts_from_rows(store.list_services(hostid))
    store.set_host_state(
        hostid, reachable, counts["open"], counts["abnormal"], counts["warning"],
        touch_scan=False,
    )
    return counts


def remove_service(hostid: str, proto: str, port: int, actor: str = "admin") -> dict:
    """移除单条已下线/失联端口记录，并刷新主机汇总计数与审计。"""
    proto = str(proto or "").strip().lower()
    if proto not in ("tcp", "udp"):
        raise ValueError("协议必须为 tcp 或 udp")
    if not 1 <= int(port) <= 65535:
        raise ValueError("端口必须在 1–65535 之间")
    host = next((h for h in host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise ValueError("主机不存在")
    existing = store.list_services(hostid)
    target = next((s for s in existing if s["proto"] == proto and int(s["port"]) == int(port)), None)
    if not target:
        raise ValueError("服务端口不存在")
    store.delete_service(hostid, proto, int(port))
    if _zabbix_port_items_enabled():
        _remove_port_trigger(host["host"], host["name"], proto, int(port))
    counts = _sync_host_state_counts(hostid, bool(host.get("reachable")))
    invalidate_overview_cache()
    store.add_audit(
        actor, "移除服务端口", host["name"],
        f"{int(port)}/{proto.upper()}（原状态：{target.get('status') or ''}）", "",
    )
    return {"ok": True, "hostid": hostid, "proto": proto, "port": int(port), "counts": counts}


def clear_abnormal_services(hostid: str, actor: str = "admin") -> dict:
    """一键清理指定主机的全部已失联（status='abnormal'）端口记录。"""
    host = next((h for h in host_catalog(include_demo=True) if h["hostid"] == hostid), None)
    if not host:
        raise ValueError("主机不存在")
    removed = store.delete_abnormal_services(hostid)
    if removed and _zabbix_port_items_enabled():
        for proto, port in removed:
            _remove_port_trigger(host["host"], host["name"], proto, port)
    counts = _sync_host_state_counts(hostid, bool(host.get("reachable")))
    invalidate_overview_cache()
    if removed:
        sample = ", ".join(f"{p}/{pr.upper()}" for pr, p in removed[:8])
        suffix = f" 等共 {len(removed)} 个" if len(removed) > 8 else f"（共 {len(removed)} 个）"
        store.add_audit(actor, "清理失联端口", host["name"], f"已移除 {sample}{suffix}", "")
    return {"ok": True, "hostid": hostid, "removed": len(removed), "counts": counts}


# --------------------------------------------------------------------- Zabbix 采集模板管理与单文件脚本
ZABBIX_TEMPLATE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "key": "native_passive",
        "name": "Service Radar Native Passive Linux",
        "label": "原生采集（被动式）",
        "mode": "passive",
        "tier": "native",
        "filename": "template_service_radar_native_passive.yaml",
        "items_count": 6,
        "needs_agent_script": False,
        "summary": "通过 Zabbix 被动模式采集监听端口、系统信息与软件包版本",
    },
    {
        "key": "native_active",
        "name": "Service Radar Native Active Linux",
        "label": "原生采集（主动式）",
        "mode": "active",
        "tier": "native",
        "filename": "template_service_radar_native_active.yaml",
        "items_count": 6,
        "needs_agent_script": False,
        "summary": "通过 Zabbix 主动模式采集监听端口、系统信息与软件包版本",
    },
    {
        "key": "enhanced_passive",
        "name": "Service Radar Agent Enhanced Passive Linux",
        "label": "源码增强采集（被动式）",
        "mode": "passive",
        "tier": "enhanced",
        "filename": "template_service_radar_agent_enhanced_passive.yaml",
        "items_count": 1,
        "needs_agent_script": True,
        "summary": "配合采集脚本，通过被动模式采集端口及源码/二进制版本",
    },
    {
        "key": "enhanced_active",
        "name": "Service Radar Agent Enhanced Active Linux",
        "label": "源码增强采集（主动式）",
        "mode": "active",
        "tier": "enhanced",
        "filename": "template_service_radar_agent_enhanced_active.yaml",
        "items_count": 1,
        "needs_agent_script": True,
        "summary": "配合采集脚本，通过主动模式采集端口及源码/二进制版本",
    },
)
_SR_TEMPLATE_NAME_TO_KEY = {s["name"]: s["key"] for s in ZABBIX_TEMPLATE_SPECS}
_SR_TEMPLATE_BY_KEY = {s["key"]: s for s in ZABBIX_TEMPLATE_SPECS}
_HISTORY_RE = re.compile(r"^[1-9]\d{0,3}[hHdDwW]$")


def _extract_sr_template_keys(parent_templates: list[dict]) -> list[str]:
    keys: list[str] = []
    for t in parent_templates or ():
        name = str(t.get("host") or t.get("name") or "")
        k = _SR_TEMPLATE_NAME_TO_KEY.get(name)
        if k and k not in keys:
            keys.append(k)
    return keys


def _infer_host_agent_mode(host: dict, parent_templates: list[dict]) -> str:
    """根据主机已挂接的 Zabbix 模板与接口特征，自动判断主机属于主动式（active）还是被动式（passive）。"""
    names = [str(t.get("name") or t.get("host") or "").lower() for t in (parent_templates or ())]
    has_active = any("active" in n for n in names)
    has_passive = any(
        ("zabbix agent" in n or "native passive" in n or "enhanced passive" in n) and "active" not in n
        for n in names
    )
    if has_active and not has_passive:
        return "active"
    if has_passive and not has_active:
        return "passive"
    # 同时挂了或未挂标准 Linux 模板时，依据 Agent 接口可用性做温和推断
    agent_ifaces = [i for i in (host.get("interfaces") or ()) if str(i.get("type")) == "1"]
    if has_active:
        return "active"
    if agent_ifaces:
        return "passive"
    return "unknown"


def _resolve_repo_asset(*parts: str) -> Path:
    """兼容源码根目录与单目录离线安装布局（<prefix>/app/... 或 <prefix>/...）。"""
    for base in (config.PROJECT_DIR, config.PROJECT_DIR.parent):
        cand = base.joinpath(*parts)
        if cand.is_file():
            return cand
    raise ValueError(f"内置资源文件缺失：{'/'.join(parts)}")


def _normalize_history(history: str | None) -> str:
    text = (history or "1d").strip().lower()
    if not _HISTORY_RE.match(text):
        raise ValueError("历史保留时长格式不合法（请使用如 1d、7d、30d、90d、12h）")
    return text


def render_zabbix_template_yaml(key: str, history: str = "1d") -> tuple[str, str]:
    """读取内置模板 YAML 并按需替换 history 保留时长，返回 (filename, yaml_text)。"""
    spec = _SR_TEMPLATE_BY_KEY.get((key or "").strip())
    if not spec:
        raise ValueError(f"未知的内置模板标识：{key}")
    hist = _normalize_history(history)
    path = _resolve_repo_asset("config", "zabbix", spec["filename"])
    text = path.read_text(encoding="utf-8")
    # 替换所有监控项的 history 行（不触碰 trends: '0'）
    text = re.sub(r"^(\s*history:\s*)\S+", rf"\g<1>{hist}", text, flags=re.M)
    return spec["filename"], text


def render_agent_installer_script(interval: int = 15) -> str:
    """读取单文件离线安装脚本并按需调整默认定时刷新周期（分钟）。"""
    iv = int(interval)
    if not (1 <= iv <= 1440):
        raise ValueError("刷新周期必须在 1–1440 分钟之间")
    path = _resolve_repo_asset("agent", "install-linux.sh")
    text = path.read_text(encoding="utf-8")
    return re.sub(r"^INTERVAL_MIN=\d+", f"INTERVAL_MIN={iv}", text, count=1, flags=re.M)


def zabbix_templates_status() -> dict[str, Any]:
    """查询 4 份内置模板在 Zabbix 中的导入状态、关联主机数，以及全部主机 Proxy/主被动分布。"""
    client = zbx()
    existing_raw = client.templates_by_names([s["name"] for s in ZABBIX_TEMPLATE_SPECS])
    by_name = {str(t.get("host") or t.get("name")): t for t in existing_raw}

    templates_out: list[dict[str, Any]] = []
    for spec in ZABBIX_TEMPLATE_SPECS:
        found = by_name.get(spec["name"])
        linked_hosts = [str(h["hostid"]) for h in (found.get("hosts") or [])] if found else []
        templates_out.append({
            **spec,
            "imported": bool(found),
            "templateid": str(found["templateid"]) if found else "",
            "linked_count": len(linked_hosts),
            "linked_hostids": linked_hosts,
        })

    catalog = host_catalog(force=True, include_demo=False)
    proxies_map = client.proxies(force=False)
    hosts_out = [
        {
            "hostid": h["hostid"],
            "name": h["name"],
            "ip": h["ip"],
            "groups": h["groups"],
            "managed": h["managed"],
            "proxy_id": h.get("proxy_id") or "",
            "proxy_name": h.get("proxy_name") or "",
            "agent_mode": h.get("agent_mode") or "unknown",
            "discovery": h.get("discovery") or "",
            "sr_templates": h.get("sr_templates") or [],
        }
        for h in catalog
    ]
    return {
        "zabbix_version": client.version(),
        "templates": templates_out,
        "proxies": [{"id": pid, "name": pname} for pid, pname in sorted(proxies_map.items(), key=lambda x: x[1])],
        "hosts": hosts_out,
    }


def import_zabbix_templates(keys: list[str] | None = None, history: str = "1d", actor: str = "admin") -> dict[str, Any]:
    """一键将指定（或全部）内置采集模板安全导入/原地更新到 Zabbix Server。"""
    target_keys = [str(k).strip() for k in (keys or []) if str(k).strip()] or [s["key"] for s in ZABBIX_TEMPLATE_SPECS]
    hist = _normalize_history(history)
    client = zbx()
    results: list[dict[str, Any]] = []
    for key in target_keys:
        filename, yaml_text = render_zabbix_template_yaml(key, history=hist)
        spec = _SR_TEMPLATE_BY_KEY[key]
        try:
            client.import_template_yaml(yaml_text)
            results.append({"key": key, "name": spec["name"], "filename": filename, "ok": True})
        except ZabbixError as exc:
            err_msg = str(exc)
            if "permission" in err_msg.lower() or "no permissions" in err_msg.lower() or "not authorized" in err_msg.lower():
                err_msg = f"当前 Zabbix 账号无模板写入权限（可点击「下载 YAML」手动导入）：{err_msg}"
            results.append({"key": key, "name": spec["name"], "filename": filename, "ok": False, "error": err_msg})

    succeeded = sum(1 for r in results if r["ok"])
    failed = len(results) - succeeded
    invalidate_overview_cache()
    store.add_audit(
        actor,
        "导入 Zabbix 采集模板",
        f"{succeeded}/{len(results)} 份模板",
        f"历史保留 {hist} · " + ", ".join(r["key"] for r in results if r["ok"]),
        "",
    )
    return {"ok": failed == 0, "history": hist, "succeeded": succeeded, "failed": failed, "results": results}


def _detect_hosts_enhanced_script(hosts: list[dict[str, Any]], client: ZabbixClient) -> dict[str, bool | None]:
    """检测每台主机是否已安装采集脚本（存在 /var/lib/zabbix-port-info/ports.json）。

    返回 hostid -> True（确认已装脚本）/ False（确认未装脚本）/ None（Proxy 隔离或单向主动且尚无 Zabbix 上报，暂无法判定）。
    """
    result: dict[str, bool | None] = {h["hostid"]: None for h in hosts}
    if not hosts:
        return result

    # 1. 先查 Zabbix 数据库里是否已有增强监控项状态（零发包，覆盖 Proxy 与单向主动主机）
    try:
        items = client.call("item.get", {
            "hostids": [h["hostid"] for h in hosts],
            "output": ["hostid", "key_", "status", "state", "lastvalue", "error"],
            "filter": {"key_": [_ZBX_ENHANCED_PORTS_FILE_KEY, "biz.ports.info"]},
        }) or []
    except Exception:  # noqa: BLE001
        items = []

    for it in items:
        if str(it.get("status", "0")) != "0":
            continue
        hid = str(it.get("hostid") or "")
        if hid not in result:
            continue
        val = str(it.get("lastvalue") or "").strip()
        st = str(it.get("state", "0"))
        if st == "0" and val.lstrip().startswith("{"):
            result[hid] = True
        elif st != "0" and result[hid] is not True:
            result[hid] = False

    # 2. 对 Zabbix 尚无定论的被动主机，并发轻量直探 10050 vfs.file.exists（1.5s 超时，纯只读）
    probe_targets = [
        h for h in hosts
        if result.get(h["hostid"]) is None
        and h.get("agent_mode") != "active"
        and str(h.get("agent_ip") or h.get("ip") or "").strip()
    ]
    if probe_targets:
        async def _probe_all() -> list[tuple[str, bool | None]]:
            sem = asyncio.Semaphore(16)

            async def _one(h: dict[str, Any]) -> tuple[str, bool | None]:
                target_ip = str(h.get("agent_ip") or h.get("ip") or "").strip()
                async with sem:
                    try:
                        found = await scanner.probe_zabbix_enhanced_script(target_ip, timeout=1.5)
                    except Exception:  # noqa: BLE001
                        found = None
                    return h["hostid"], found

            return await asyncio.gather(*[_one(h) for h in probe_targets])

        try:
            for hid, found in asyncio.run(_probe_all()):
                if found is not None:
                    result[hid] = found
        except Exception:  # noqa: BLE001
            pass

    return result


def link_zabbix_templates(
    *,
    key: str = "",
    hostids: list[str],
    action: str = "link",
    auto_match: bool = False,
    tier: str = "auto",
    clear: bool = False,
    actor: str = "admin",
) -> dict[str, Any]:
    """批量安全叠加挂接或解绑采集模板。

    当 ``auto_match=True`` 且 ``tier='auto'`` 时：
    - 挂接：自动识别主机主动/被动模式，优先检测是否装有采集脚本——有脚本挂增强模板，无脚本自动切到原生模板；
      无法直连探测的首次接入隔离/单向主机同时挂增强+原生，后续检测到无脚本时自动切换为纯原生。
    - 解绑：自动解除所选主机已关联的全部内置采集模板。
    """
    act = (action or "link").strip().lower()
    if act not in ("link", "unlink"):
        raise ValueError("action 仅支持 link 或 unlink")
    clean_ids = [str(h).strip() for h in (hostids or []) if str(h).strip()]
    if not clean_ids:
        raise ValueError("请至少选择一台主机")

    client = zbx()
    existing = {str(t.get("host") or t.get("name")): str(t["templateid"])
                for t in client.templates_by_names([s["name"] for s in ZABBIX_TEMPLATE_SPECS])}
    catalog = {h["hostid"]: h for h in host_catalog(force=True, include_demo=False)}

    # 按模板分组待操作主机
    plan: dict[str, list[str]] = {}
    cleanup_unlink: dict[str, list[str]] = {}
    skipped: list[dict[str, str]] = []
    if auto_match:
        t_tier = (tier or "auto").strip().lower()
        if t_tier not in ("auto", "native", "enhanced"):
            raise ValueError("tier 仅支持 auto、native 或 enhanced")
        valid_hosts = []
        for hid in clean_ids:
            h = catalog.get(hid)
            if not h:
                skipped.append({"hostid": hid, "reason": "主机不存在"})
                continue
            valid_hosts.append(h)

        if t_tier == "auto":
            if act == "unlink":
                for h in valid_hosts:
                    linked = [k for k in (h.get("sr_templates") or []) if k in _SR_TEMPLATE_BY_KEY]
                    if not linked:
                        skipped.append({"hostid": h["hostid"], "reason": "未关联内置模板"})
                        continue
                    for tkey in linked:
                        plan.setdefault(tkey, []).append(h["hostid"])
            else:
                script_map = _detect_hosts_enhanced_script(valid_hosts, client)
                for h in valid_hosts:
                    hid = h["hostid"]
                    mode_suffix = "active" if h.get("agent_mode") == "active" else "passive"
                    enh_key = f"enhanced_{mode_suffix}"
                    nat_key = f"native_{mode_suffix}"
                    enh_ok = _SR_TEMPLATE_BY_KEY[enh_key]["name"] in existing
                    nat_ok = _SR_TEMPLATE_BY_KEY[nat_key]["name"] in existing
                    has_script = script_map.get(hid)
                    if has_script is True:
                        plan.setdefault(enh_key if enh_ok or not nat_ok else nat_key, []).append(hid)
                    elif has_script is False:
                        plan.setdefault(nat_key, []).append(hid)
                        # 明确无脚本时，若此前曾误挂增强模板则顺手清理，避免 Zabbix 出现无效红叉项
                        if enh_key in (h.get("sr_templates") or []) and enh_ok:
                            cleanup_unlink.setdefault(enh_key, []).append(hid)
                    else:
                        # 无法直连探测的隔离/单向主机：优先同时挂接增强与原生（已导入哪个挂哪个）
                        if enh_ok:
                            plan.setdefault(enh_key, []).append(hid)
                        if nat_ok:
                            plan.setdefault(nat_key, []).append(hid)
                        if not enh_ok and not nat_ok:
                            plan.setdefault(enh_key, []).append(hid)
        else:
            active_key = f"{t_tier}_active"
            passive_key = f"{t_tier}_passive"
            for h in valid_hosts:
                hid = h["hostid"]
                if act == "unlink":
                    linked = [k for k in (h.get("sr_templates") or []) if k in (active_key, passive_key)]
                    targets = linked or [active_key if h.get("agent_mode") == "active" else passive_key]
                    for target_key in targets:
                        plan.setdefault(target_key, []).append(hid)
                else:
                    target_key = active_key if h.get("agent_mode") == "active" else passive_key
                    plan.setdefault(target_key, []).append(hid)
    else:
        if key not in _SR_TEMPLATE_BY_KEY:
            raise ValueError(f"未知的模板标识：{key}")
        for hid in clean_ids:
            if hid not in catalog:
                skipped.append({"hostid": hid, "reason": "主机不存在"})
                continue
            plan.setdefault(key, []).append(hid)

    applied: list[dict[str, Any]] = []
    for tkey, hids in plan.items():
        spec = _SR_TEMPLATE_BY_KEY[tkey]
        tid = existing.get(spec["name"])
        if not tid:
            raise ValueError(f"模板「{spec['name']}」尚未导入 Zabbix，请先点击「一键导入 / 更新全部」")
        if act == "link":
            client.link_template_hosts(tid, hids)
        else:
            client.unlink_template_hosts(tid, hids, clear=bool(clear))
        applied.append({"key": tkey, "name": spec["name"], "label": spec["label"], "templateid": tid, "hostids": hids, "count": len(hids)})

    # 确认无脚本的主机顺手清理多余的增强模板
    for tkey, hids in cleanup_unlink.items():
        tid = existing.get(_SR_TEMPLATE_BY_KEY[tkey]["name"])
        if tid:
            try:
                client.unlink_template_hosts(tid, hids, clear=True)
            except ZabbixError:
                pass

    invalidate_overview_cache()
    touched_hosts = {hid for a in applied for hid in a["hostids"]}
    total_count = len(touched_hosts)
    action_label = "关联 Zabbix 采集模板" if act == "link" else "解除 Zabbix 采集模板"
    detail = "；".join(f"{a['key']} ({a['count']} 台)" for a in applied)
    if auto_match and act == "link":
        detail = f"自动匹配（优先增强，无脚本切原生） · {detail}"
    store.add_audit(actor, action_label, f"{total_count} 台主机", detail, "")
    return {
        "ok": True,
        "action": act,
        "auto_match": bool(auto_match),
        "updated": total_count,
        "applied": applied,
        "skipped": skipped,
    }


def zabbix_templates_health() -> dict[str, Any]:
    """检查所有已关联内置采集模板的主机监控项上报健康度（已上报 / 等待中 / 不支持及精确报错）。"""
    client = zbx()
    status = zabbix_templates_status()
    linked_hosts = [h for h in status["hosts"] if h.get("sr_templates")]
    if not linked_hosts:
        return {
            "summary": {"hosts_total": 0, "ok": 0, "pending": 0, "error": 0},
            "hosts": [],
        }

    check_keys = [
        _ZBX_ENHANCED_PORTS_FILE_KEY,
        "biz.ports.info",
        "vfs.file.contents[/proc/net/tcp]",
        "vfs.file.contents[/proc/net/tcp6]",
        "vfs.file.contents[/proc/net/udp]",
        "vfs.file.contents[/proc/net/udp6]",
        "vfs.file.contents[/etc/os-release]",
        _ZBX_SR_PACKAGES_KEY,
    ]
    items = client.call("item.get", {
        "hostids": [h["hostid"] for h in linked_hosts],
        "output": ["hostid", "key_", "name", "status", "state", "error", "lastclock", "lastvalue"],
        "filter": {"key_": check_keys},
    }) or []
    by_host: dict[str, list[dict]] = {}
    for it in items:
        if str(it.get("status", "0")) != "0":
            continue
        by_host.setdefault(str(it["hostid"]), []).append(it)

    rows: list[dict[str, Any]] = []
    auto_switched: list[dict[str, str]] = []
    ok_n = pend_n = err_n = 0
    tpl_ids = {t["key"]: t["templateid"] for t in (status.get("templates") or []) if t.get("imported") and t.get("templateid")}
    for h in linked_hosts:
        h_items = by_host.get(h["hostid"], [])
        # 若隔离/单向主机挂了增强模板，且 Zabbix 明确报 ports.json 文件不存在，则自动切回对应原生模板
        enh_missing = False
        for it in h_items:
            if it.get("key_") == _ZBX_ENHANCED_PORTS_FILE_KEY and str(it.get("state", "0")) != "0":
                err_low = str(it.get("error") or "").lower()
                if any(tok in err_low for tok in ("no such file", "cannot open", "cannot obtain", "not found")):
                    enh_missing = True
                    break
        if enh_missing:
            mode_suffix = "active" if h.get("agent_mode") == "active" else "passive"
            enh_key = f"enhanced_{mode_suffix}"
            nat_key = f"native_{mode_suffix}"
            enh_tid = tpl_ids.get(enh_key)
            nat_tid = tpl_ids.get(nat_key)
            if enh_key in (h.get("sr_templates") or []) and enh_tid and nat_tid:
                try:
                    if nat_key not in (h.get("sr_templates") or []):
                        client.link_template_hosts(nat_tid, [h["hostid"]])
                    client.unlink_template_hosts(enh_tid, [h["hostid"]], clear=True)
                    auto_switched.append({"hostid": h["hostid"], "name": h["name"], "to": nat_key})
                    h_items = [it for it in h_items if it.get("key_") != _ZBX_ENHANCED_PORTS_FILE_KEY]
                    h["sr_templates"] = [k for k in (h.get("sr_templates") or []) if k != enh_key]
                    if nat_key not in h["sr_templates"]:
                        h["sr_templates"].append(nat_key)
                except ZabbixError:
                    pass

        item_rows = []
        has_err = False
        has_data = False
        latest_clock = 0
        for it in h_items:
            st = str(it.get("state", "0"))
            err = str(it.get("error") or "").strip()
            clk = int(it.get("lastclock") or 0)
            val = str(it.get("lastvalue") or "")
            if clk > latest_clock:
                latest_clock = clk
            if st != "0" or err:
                has_err = True
                ist = "unsupported"
            elif clk > 0 and val.strip():
                has_data = True
                ist = "ok"
            else:
                ist = "pending"
            preview = val.strip()
            if len(preview) > 400:
                preview = preview[:400] + "…"
            item_rows.append({
                "key": it.get("key_"),
                "name": it.get("name"),
                "state": ist,
                "error": err,
                "preview": preview,
                "last_ts": datetime.fromtimestamp(clk, tz=config.CN_TZ).isoformat(timespec="seconds") if clk > 0 else "",
            })
        if has_err:
            health = "error"
            err_n += 1
        elif has_data:
            health = "ok"
            ok_n += 1
        else:
            health = "pending"
            pend_n += 1
        rows.append({
            "hostid": h["hostid"],
            "name": h["name"],
            "ip": h["ip"],
            "proxy_name": h.get("proxy_name") or "",
            "agent_mode": h.get("agent_mode") or "unknown",
            "sr_templates": h.get("sr_templates") or [],
            "health": health,
            "last_ts": datetime.fromtimestamp(latest_clock, tz=config.CN_TZ).isoformat(timespec="seconds") if latest_clock > 0 else "",
            "items": item_rows,
        })
    if auto_switched:
        invalidate_overview_cache()
        store.add_audit(
            "system",
            "自动切换原生模板",
            f"{len(auto_switched)} 台主机",
            "检测到未安装采集脚本，已自动切回原生模板：" + ", ".join(x["name"] for x in auto_switched[:10]),
            "",
        )
    order = {"error": 0, "pending": 1, "ok": 2}
    rows.sort(key=lambda r: (order.get(r["health"], 9), r["name"]))
    return {
        "summary": {"hosts_total": len(rows), "ok": ok_n, "pending": pend_n, "error": err_n},
        "hosts": rows,
        "auto_switched": auto_switched,
    }
