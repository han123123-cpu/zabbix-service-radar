"""Zabbix JSON-RPC 客户端：只复用原生主机组 / 主机 / 监控项 / 触发器 / 告警体系。"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Iterable

from . import config


class ZabbixError(RuntimeError):
    pass


class ZabbixClient:
    def __init__(self, url: str | None = None, user: str | None = None, password: str | None = None):
        self.url = url or config.ZABBIX_URL
        self.user = user or config.ZABBIX_USER
        self.password = password or config.ZABBIX_PASSWORD
        self._token: str | None = None
        # 使用可重入锁，避免会话失效在 call() 内部重登并重试时死锁
        self._lock = threading.RLock()
        self._cache: dict[str, tuple[float, Any]] = {}

    # ------------------------------------------------------------------ 基础
    def _post(self, payload: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json-rpc"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:  # 网络层错误
            raise ZabbixError(f"无法连接 Zabbix API: {exc}") from exc

    def login(self) -> str:
        payload = {
            "jsonrpc": "2.0",
            "method": "user.login",
            "params": {"username": self.user, "password": self.password},
            "id": 1,
        }
        self._token = None
        body = self._post(payload)
        if "error" in body:
            raise ZabbixError(f"Zabbix 登录失败: {body['error'].get('data')}")
        self._token = body["result"]
        return self._token

    def version(self) -> str:
        """apiinfo.version 必须匿名调用；加锁防止并发清空其他线程正在使用的 token。"""
        with self._lock:
            saved = self._token
            self._token = None
            try:
                body = self._post({"jsonrpc": "2.0", "method": "apiinfo.version", "params": {}, "id": 1})
                if "error" in body:
                    raise ZabbixError(body["error"].get("data", "apiinfo.version 失败"))
                return body["result"]
            finally:
                self._token = saved

    def call(self, method: str, params: dict | None = None, _retry: bool = True) -> Any:
        with self._lock:
            if not self._token:
                self.login()
            body = self._post({"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 2})
            if "error" in body:
                err = body["error"]
                msg = f"{err.get('message')}: {err.get('data')}"
                if _retry and ("Not authorized" in str(err.get("data")) or "session" in str(err.get("data")).lower()):
                    self.login()
                    return self.call(method, params, _retry=False)
                raise ZabbixError(msg)
            return body["result"]

    def _cached(self, key: str, ttl: float, loader):
        now = time.time()
        hit = self._cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
        value = loader()
        self._cache[key] = (now, value)
        return value

    def invalidate(self):
        self._cache.clear()

    def version_tuple(self) -> tuple[int, int]:
        """解析 Zabbix 主次版本号（如 (7, 0) / (6, 0)），缓存 300 秒避免重复匿名探测。"""
        def _load() -> tuple[int, int]:
            try:
                ver = self.version()
                parts = [int(p) for p in str(ver).split(".")[:2] if p.isdigit()]
                if len(parts) == 2:
                    return (parts[0], parts[1])
            except Exception:  # noqa: BLE001
                pass
            return (6, 0)
        return self._cached("version_tuple", 300, _load)

    def proxies(self, force: bool = False) -> dict[str, str]:
        """返回 {proxyid: proxy_name}，自动兼容 Zabbix 7.0 (name) 与 6.x (host)。"""
        if force:
            self._cache.pop("proxies", None)

        def _load() -> dict[str, str]:
            major, _ = self.version_tuple()
            field = "name" if major >= 7 else "host"
            try:
                rows = self.call("proxy.get", {"output": ["proxyid", field]}) or []
            except ZabbixError:
                return {}
            out: dict[str, str] = {}
            for r in rows:
                pid = str(r.get("proxyid") or "")
                pname = str(r.get(field) or r.get("name") or r.get("host") or "").strip()
                if pid and pid != "0":
                    out[pid] = pname or f"Proxy-{pid}"
            return out

        return self._cached("proxies", 60, _load)

    # ------------------------------------------------------------------ 读取
    def hosts(self, force: bool = False) -> list[dict]:
        if force:
            self._cache.pop("hosts", None)

        def _load() -> list[dict]:
            major, _ = self.version_tuple()
            out_fields = ["hostid", "host", "name", "status", "description", "inventory_mode"]
            if major >= 7:
                out_fields.extend(["monitored_by", "proxyid"])
            else:
                out_fields.append("proxy_hostid")
            rows = self.call("host.get", {
                "output": out_fields,
                "selectInterfaces": ["interfaceid", "ip", "dns", "port", "type", "available", "error"],
                "selectHostGroups": ["groupid", "name"],
                "selectParentTemplates": ["templateid", "name", "host"],
                "sortfield": "host",
            }) or []
            proxy_map = self.proxies(force=force)
            for h in rows:
                if major >= 7:
                    monitored_by = str(h.get("monitored_by") or "0")
                    pid = str(h.get("proxyid") or "") if monitored_by == "1" else ""
                else:
                    raw_pid = str(h.get("proxy_hostid") or "")
                    pid = raw_pid if raw_pid and raw_pid != "0" else ""
                h["proxy_id"] = pid
                h["proxy_name"] = proxy_map.get(pid, f"Proxy-{pid}" if pid else "")
            return rows

        return self._cached("hosts", 15, _load)

    def hostgroups(self, force: bool = False) -> list[dict]:
        if force:
            self._cache.pop("groups", None)
        return self._cached("groups", 15, lambda: self.call("hostgroup.get", {
            "output": ["groupid", "name"],
            "selectHosts": ["hostid"],
            "real_hosts": True,
            "sortfield": "name",
        }))

    def problems(self, force: bool = False) -> list[dict]:
        if force:
            self._cache.pop("problems", None)
        return self._cached("problems", 10, lambda: self.call("problem.get", {
            "output": ["eventid", "objectid", "name", "severity", "clock", "acknowledged"],
            "selectHosts": ["hostid", "name"],
            "recent": True,
            "sortfield": ["eventid"],
            "sortorder": "DESC",
            "limit": 500,
        }))

    def triggers_by_host(self, hostid: str) -> list[dict]:
        return self.call("trigger.get", {
            "output": ["triggerid", "description", "priority", "value", "lastchange", "status"],
            "hostids": [hostid],
            "filter": {"value": 1},
            "expandDescription": True,
        })

    def history(self, itemid: str, limit: int = 60) -> list[dict]:
        return self.call("history.get", {
            "output": "extend",
            "history": 0,
            "itemids": [itemid],
            "sortfield": "clock",
            "sortorder": "DESC",
            "limit": limit,
        })

    def items_by_host(self, hostid: str, search_key: str | None = None) -> list[dict]:
        params: dict = {
            "output": ["itemid", "key_", "name", "lastvalue", "lastclock", "units", "value_type"],
            "hostids": [hostid],
            "sortfield": "name",
        }
        if search_key:
            params["search"] = {"key_": search_key}
        return self.call("item.get", params)

    # ------------------------------------------------------------------ 写入
    def ensure_host_group(self, name: str) -> str:
        for g in self.hostgroups(force=True):
            if g["name"] == name:
                return g["groupid"]
        res = self.call("hostgroup.create", {"name": name})
        self.invalidate()
        return res["groupids"][0]

    def ensure_host(self, host: str, group_ids: Iterable[str], description: str = "") -> dict:
        host = host.strip()
        for h in self.hosts(force=True):
            if h["host"] == host:
                current = {g["groupid"] for g in h.get("hostgroups", [])}
                missing = [{"groupid": gid} for gid in group_ids if gid not in current]
                if missing:
                    self.call("host.update", {"hostid": h["hostid"], "groups": [{"groupid": g["groupid"]} for g in h.get("hostgroups", [])] + missing})
                    self.invalidate()
                return h
        res = self.call("host.create", {
            "host": host,
            "name": host,
            "groups": [{"groupid": gid} for gid in group_ids],
            "description": description or "由业务服务看板纳管（默认仅使用 Zabbix 主机清单）",
            "inventory_mode": -1,
        })
        self.invalidate()
        hosts = self.hosts(force=True)
        return next(h for h in hosts if h["hostid"] == res["hostids"][0])

    def ensure_trapper_item(self, hostid: str, name: str, key: str, value_type: int = 3,
                            units: str = "") -> tuple[str, bool]:
        existing = self.call("item.get", {"output": ["itemid", "name"], "hostids": [hostid], "filter": {"key_": key}})
        if existing:
            itemid = existing[0]["itemid"]
            if name and existing[0].get("name") != name:
                # 指纹更新后（如 HTTP → Apache httpd）同步监控项名称
                self.call("item.update", {"itemid": itemid, "name": name})
            return itemid, False
        params = {
            "hostid": hostid,
            "name": name,
            "key_": key,
            "type": 2,          # Zabbix trapper：由服务端扫描器推送
            "value_type": value_type,
            "delay": "0",
            "units": units,
            "description": "业务服务看板端口数据（兼容旧部署的可选 trapper 回写）",
        }
        res = self.call("item.create", params)
        return res["itemids"][0], True

    def ensure_trigger(self, host_tech: str, key: str, description: str, duration: int, severity: int,
                       comments: str = "") -> str:
        expression = f"min(/{host_tech}/{key},{int(duration)}s)=0"
        existing = self.call("trigger.get", {
            "output": ["triggerid", "expression"],
            "filter": {"description": description},
            "expandExpression": True,
        })
        if existing:
            self.call("trigger.update", {
                "triggerid": existing[0]["triggerid"],
                "expression": expression,
                "priority": int(severity),
                "comments": comments,
            })
            return existing[0]["triggerid"]
        res = self.call("trigger.create", {
            "description": description,
            "expression": expression,
            "priority": int(severity),
            "comments": comments,
        })
        return res["triggerids"][0]

    def delete_trigger(self, triggerid: str):
        self.call("trigger.delete", [triggerid])

    def set_triggers_status(self, hostid: str, enabled: bool) -> int:
        """主机停用监控时只切换本系统创建的触发器，避免误伤手工告警。"""
        items = self.call("item.get", {
            "output": ["itemid"],
            "hostids": [hostid],
            "search": {"key_": "biz.port."},
            "startSearch": True,
        })
        itemids = [i["itemid"] for i in items]
        if not itemids:
            return 0
        triggers = self.call("trigger.get", {
            "output": ["triggerid", "description"],
            "itemids": itemids,
        })
        # 复合触发器可能同时引用本系统 item 与手工 item，按本系统的命名再筛一次
        ours = [t for t in triggers if re.search(r"端口 \d+/(TCP|UDP) 服务失联$", t.get("description", ""))]
        if not ours:
            return 0
        self.call("trigger.update", [
            {"triggerid": t["triggerid"], "status": 0 if enabled else 1} for t in ours
        ])
        return len(ours)

    # ------------------------------------------------------------------ 主机/主机组管理（可视化 CRUD）
    # Zabbix 出厂主机组的 UUID 是官方固定常量（随安装包 data.sql 下发，跨部署一致），
    # 重命名不会改变 UUID，据此区分「系统主机组」与用户自建组；自动发现组（flags=4）也算系统。
    BUILTIN_GROUP_UUIDS = {
        "a571c0d144b14fd4a87a9d9b2aa9fcd6",  # Applications
        "748ad4d098d447d492bb935c907f652f",  # Databases
        "f2481361f99448eea617b7b1d4765566",  # Discovered hosts
        "1b837a3c078647049a0c00c61b4d57b5",  # Hypervisors
        "dc579cd7a1a34222933f24f52a68bcd8",  # Linux servers
        "137f19e6e2dc4219b33553b812627bc2",  # Virtual machines
        "6f6799aa69e844b4b3918f779f2abf08",  # Zabbix servers
    }

    def all_hostgroups(self) -> list[dict]:
        """管理页用：含空组（hostgroups() 的 real_hosts 过滤会漏掉新建空组）。"""
        return self.call("hostgroup.get", {
            "output": ["groupid", "name", "flags", "uuid"],
            "selectHosts": ["hostid", "name"],
            "sortfield": "name",
        })

    def create_hostgroup(self, name: str) -> str:
        res = self.call("hostgroup.create", {"name": name})
        self.invalidate()
        return res["groupids"][0]

    def rename_hostgroup(self, groupid: str, name: str) -> None:
        self.call("hostgroup.update", {"groupid": groupid, "name": name})
        self.invalidate()

    def delete_hostgroup(self, groupid: str) -> None:
        self.call("hostgroup.delete", [groupid])
        self.invalidate()

    def create_host(self, host: str, name: str, group_ids: Iterable[str], ip: str = "") -> str:
        params: dict = {
            "host": host,
            "name": name or host,
            "groups": [{"groupid": str(g)} for g in group_ids],
            "inventory_mode": -1,
        }
        if ip:
            params["interfaces"] = [{
                "type": 1, "main": 1, "useip": 1, "ip": ip, "dns": "", "port": "10050",
            }]
        res = self.call("host.create", params)
        self.invalidate()
        return res["hostids"][0]

    def rename_host(self, hostid: str, name: str) -> None:
        """只改可视化名称（name），技术主机名（host）不动，触发器表达式不受影响。"""
        self.call("host.update", {"hostid": hostid, "name": name})
        self.invalidate()

    def update_host_groups(self, hostid: str, group_ids: Iterable[str]) -> None:
        """全量替换主机所属主机组（Zabbix host.update 的 groups 为覆盖语义）。"""
        self.call("host.update", {
            "hostid": hostid,
            "groups": [{"groupid": str(g)} for g in group_ids],
        })
        self.invalidate()

    def delete_host(self, hostid: str) -> None:
        self.call("host.delete", [hostid])
        self.invalidate()

    # ------------------------------------------------------------------ 采集模板管理（兼容 Zabbix 6.0 / 7.0）
    def templates_by_names(self, names: Iterable[str]) -> list[dict]:
        name_list = [str(n) for n in names if str(n)]
        if not name_list:
            return []
        return self.call("template.get", {
            "output": ["templateid", "host", "name"],
            "filter": {"host": name_list},
            "selectHosts": ["hostid", "name"],
        }) or []

    def import_template_yaml(self, yaml_source: str) -> bool:
        """安全导入或原地更新模板（绝不开启 deleteMissing，不删任何已有配置）。"""
        major, minor = self.version_tuple()
        group_rule_key = "template_groups" if (major > 6 or (major == 6 and minor >= 2)) else "groups"
        rules = {
            group_rule_key: {"createMissing": True, "updateExisting": False},
            "templates": {"createMissing": True, "updateExisting": True},
            "items": {"createMissing": True, "updateExisting": True},
        }
        res = self.call("configuration.import", {
            "format": "yaml",
            "source": yaml_source,
            "rules": rules,
        })
        self.invalidate()
        return bool(res)

    def link_template_hosts(self, templateid: str, hostids: Iterable[str]) -> None:
        """只追加关联模板（host.massadd），绝不覆盖主机原有模板。"""
        ids = [{"hostid": str(h)} for h in hostids if str(h)]
        if not ids:
            return
        self.call("host.massadd", {
            "hosts": ids,
            "templates": [{"templateid": str(templateid)}],
        })
        self.invalidate()

    def unlink_template_hosts(self, templateid: str, hostids: Iterable[str], clear: bool = False) -> None:
        """安全解除模板关联（clear=True 时同步清理该模板继承的监控项）。"""
        ids = [str(h) for h in hostids if str(h)]
        if not ids:
            return
        key = "templateids_clear" if clear else "templateids"
        self.call("host.massremove", {
            "hostids": ids,
            key: [str(templateid)],
        })
        self.invalidate()
