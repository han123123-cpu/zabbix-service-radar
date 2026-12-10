"""SQLite 持久层：扫描结果、端口排序、面板布局、配置与审计日志。"""
from __future__ import annotations

import ast
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import config

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scope_group (
    groupid TEXT PRIMARY KEY,
    selected INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT,
    updated_by TEXT
);
CREATE TABLE IF NOT EXISTS scope_host (
    hostid TEXT NOT NULL,
    groupid TEXT NOT NULL,
    selected INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT,
    updated_by TEXT,
    PRIMARY KEY (hostid, groupid)
);
CREATE INDEX IF NOT EXISTS idx_scope_host_group ON scope_host(groupid);
CREATE TABLE IF NOT EXISTS group_cfg (
    groupid TEXT PRIMARY KEY,
    enabled INTEGER,
    port_spec TEXT,
    interval INTEGER,
    protos TEXT,
    exclude_system INTEGER,
    sshd_mode TEXT,
    collect_mode TEXT,
    alert_duration INTEGER,
    alert_severity INTEGER,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS host_cfg (
    hostid TEXT PRIMARY KEY,
    host TEXT,
    ip TEXT,
    enabled INTEGER,
    port_spec TEXT,
    interval INTEGER,
    protos TEXT,
    exclude_system INTEGER,
    sshd_mode TEXT,
    collect_mode TEXT,
    alert_duration INTEGER,
    alert_severity INTEGER,
    source TEXT,
    env TEXT DEFAULT 'prod',
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS svc (
    hostid TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    state TEXT NOT NULL,
    service TEXT,
    protocol TEXT,
    version TEXT,
    rt_ms REAL,
    status TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    last_checked TEXT,
    detail TEXT,
    agent_info TEXT,
    PRIMARY KEY (hostid, proto, port)
);
CREATE TABLE IF NOT EXISTS svc_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostid TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    ts TEXT NOT NULL,
    state TEXT,
    rt_ms REAL,
    status TEXT
);
CREATE INDEX IF NOT EXISTS idx_svc_history ON svc_history(hostid, proto, port, id DESC);
CREATE TABLE IF NOT EXISTS card_order (
    hostid TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    pos INTEGER NOT NULL,
    PRIMARY KEY (hostid, proto, port)
);
CREATE TABLE IF NOT EXISTS layout (
    scope TEXT PRIMARY KEY,
    payload TEXT NOT NULL,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT,
    action TEXT,
    target TEXT,
    detail TEXT,
    ip TEXT
);
CREATE TABLE IF NOT EXISTS scan_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostid TEXT,
    host TEXT,
    ts TEXT,
    duration_ms INTEGER,
    total_ports INTEGER,
    open_ports INTEGER,
    trigger_by TEXT,
    actor TEXT,
    ok INTEGER,
    message TEXT
);
CREATE TABLE IF NOT EXISTS host_state (
    hostid TEXT PRIMARY KEY,
    reachable INTEGER,
    last_scan TEXT,
    last_ok TEXT,
    open_ports INTEGER,
    abnormal_ports INTEGER,
    warning_ports INTEGER,
    message TEXT,
    os_info TEXT,
    discovery TEXT
);
CREATE TABLE IF NOT EXISTS demo_host (
    hostid TEXT PRIMARY KEY,
    host TEXT,
    name TEXT,
    ip TEXT,
    groupid TEXT,
    group_name TEXT
);
"""


def now() -> str:
    """统一写入中国时区 ISO 8601（+08:00），兼顾 SQLite 字典序比较与跨系统直读。"""
    return datetime.now(config.CN_TZ).isoformat(timespec="seconds")


# 旧版本把本地时间写成 naive 字符串；首次升级时统一迁移为 UTC，避免历史记录整体偏移。
_TIMESTAMP_COLUMNS = (
    ("scope_group", "updated_at", "groupid"),
    ("scope_host", "updated_at", "rowid"),
    ("group_cfg", "updated_at", "groupid"),
    ("host_cfg", "updated_at", "hostid"),
    ("svc", "first_seen", "rowid"),
    ("svc", "last_seen", "rowid"),
    ("svc", "last_checked", "rowid"),
    ("svc_history", "ts", "id"),
    ("layout", "updated_at", "scope"),
    ("audit", "ts", "id"),
    ("scan_log", "ts", "id"),
    ("host_state", "last_scan", "hostid"),
    ("host_state", "last_ok", "hostid"),
)


def _local_tz():
    return datetime.now().astimezone().tzinfo


def to_cn_iso(value: Any) -> str | None:
    """把历史 UTC ``...Z``、带任意偏移时间或旧本地 naive 时间统一转换为 ``+08:00``；空值与坏值原样保留。"""
    if value is None or value == "":
        return value
    text = str(value).strip()
    if not text:
        return text
    try:
        if text.endswith("Z"):
            parsed = datetime.fromisoformat(text[:-1] + "+00:00")
        elif "T" in text:
            parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=_local_tz())
        else:
            parsed = datetime.strptime(text[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=_local_tz())
    except (TypeError, ValueError):
        return value
    return parsed.astimezone(config.CN_TZ).isoformat(timespec="seconds")


def _to_utc(value: Any) -> str | None:
    """保留兼容别名：转换为 UTC ``...Z``。"""
    cn = to_cn_iso(value)
    if not cn or cn == value and "T" not in str(cn):
        return cn
    try:
        return datetime.fromisoformat(str(cn)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return value


def _migrate_timestamps(conn: sqlite3.Connection) -> None:
    """只执行一次：把历史 UTC/naive 时间全部无损迁移为中国时区 ``+08:00``，并打上 meta 标记。"""
    done = conn.execute("SELECT value FROM meta WHERE key='timestamps_cn_tz'").fetchone()
    if done:
        return
    for table, column, key in _TIMESTAMP_COLUMNS:
        cols = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols or (key != "rowid" and key not in cols):
            continue
        rows = conn.execute(
            f"SELECT {key} AS k, {column} AS v FROM {table} WHERE {column} IS NOT NULL AND {column} != ''"
        ).fetchall()
        for row in rows:
            converted = to_cn_iso(row["v"])
            if converted != row["v"]:
                conn.execute(
                    f"UPDATE {table} SET {column}=? WHERE {key}=?",
                    (converted, row["k"]),
                )
    conn.execute(
        "INSERT INTO meta(key, value) VALUES('timestamps_cn_tz', '1') "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
    )


def connect() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
            _conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False, timeout=20)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.execute("PRAGMA synchronous=NORMAL")
            _conn.executescript(SCHEMA)
            cols = {row[1] for row in _conn.execute("PRAGMA table_info(svc)")}
            if "protocol" not in cols:
                _conn.execute("ALTER TABLE svc ADD COLUMN protocol TEXT")
            if "agent_info" not in cols:
                _conn.execute("ALTER TABLE svc ADD COLUMN agent_info TEXT")
            host_cols = {row[1] for row in _conn.execute("PRAGMA table_info(host_cfg)")}
            if "env" not in host_cols:
                _conn.execute("ALTER TABLE host_cfg ADD COLUMN env TEXT DEFAULT 'prod'")
                # 旧的演示主机以 source='demo' 标记，升级时补上 env，避免演示数据混入生产视图
                _conn.execute("UPDATE host_cfg SET env='demo' WHERE source='demo'")
            if "collect_mode" not in host_cols:
                _conn.execute("ALTER TABLE host_cfg ADD COLUMN collect_mode TEXT")
            group_cols = {row[1] for row in _conn.execute("PRAGMA table_info(group_cfg)")}
            if "collect_mode" not in group_cols:
                _conn.execute("ALTER TABLE group_cfg ADD COLUMN collect_mode TEXT")
            state_cols = {row[1] for row in _conn.execute("PRAGMA table_info(host_state)")}
            if "os_info" not in state_cols:
                _conn.execute("ALTER TABLE host_state ADD COLUMN os_info TEXT")
            if "discovery" not in state_cols:
                _conn.execute("ALTER TABLE host_state ADD COLUMN discovery TEXT")
            _migrate_timestamps(_conn)
            # 仅当用户从未改过出厂 system_ports 时，自动把旧默认值中的数据库/缓存端口移出
            if not _conn.execute("SELECT value FROM meta WHERE key='system_ports_v2'").fetchone():
                row = _conn.execute("SELECT value FROM settings WHERE key='system_ports'").fetchone()
                if row and str(row["value"]).replace(" ", "") == config.LEGACY_DEFAULT_SYSTEM_PORTS:
                    _conn.execute(
                        "UPDATE settings SET value=? WHERE key='system_ports'",
                        (config.DEFAULT_SYSTEM_PORTS,),
                    )
                _conn.execute(
                    "INSERT INTO meta(key, value) VALUES('system_ports_v2', '1') "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
                )
            _conn.commit()
        return _conn


def query(sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
    with _lock:
        cur = connect().execute(sql, params if isinstance(params, dict) else tuple(params))
        rows = cur.fetchall()
        cur.close()
        return rows


def execute(sql: str, params: Iterable[Any] = ()) -> int:
    with _lock:
        conn = connect()
        cur = conn.execute(sql, params if isinstance(params, dict) else tuple(params))
        conn.commit()
        lastid = cur.lastrowid
        cur.close()
        return lastid


# --------------------------------------------------------------------- 配置
def get_settings() -> dict[str, str]:
    rows = query("SELECT key, value FROM settings")
    values = dict(config.DEFAULT_SETTINGS)
    values.update({r["key"]: r["value"] for r in rows})
    return values


def update_settings(patch: dict[str, Any]) -> dict[str, str]:
    for key, value in patch.items():
        if value is None:
            continue
        execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )
    return get_settings()


def get_group_cfg(groupid: str) -> dict | None:
    rows = query("SELECT * FROM group_cfg WHERE groupid=?", (groupid,))
    return dict(rows[0]) if rows else None


def save_group_cfg(groupid: str, data: dict[str, Any]) -> None:
    current = get_group_cfg(groupid) or {}
    merged = {
        "groupid": groupid,
        "enabled": data.get("enabled", current.get("enabled", 1)),
        "port_spec": data.get("port_spec", current.get("port_spec")),
        "interval": data.get("interval", current.get("interval")),
        "protos": data.get("protos", current.get("protos")),
        "exclude_system": data.get("exclude_system", current.get("exclude_system")),
        "sshd_mode": data.get("sshd_mode", current.get("sshd_mode")),
        "collect_mode": data["collect_mode"] if "collect_mode" in data else current.get("collect_mode"),
        "alert_duration": data.get("alert_duration", current.get("alert_duration")),
        "alert_severity": data.get("alert_severity", current.get("alert_severity")),
        "updated_at": now(),
    }
    execute(
        "INSERT INTO group_cfg(groupid, enabled, port_spec, interval, protos, exclude_system, sshd_mode,"
        " collect_mode, alert_duration, alert_severity, updated_at)"
        " VALUES(:groupid,:enabled,:port_spec,:interval,:protos,:exclude_system,:sshd_mode,"
        ":collect_mode,:alert_duration,:alert_severity,:updated_at)"
        " ON CONFLICT(groupid) DO UPDATE SET enabled=excluded.enabled, port_spec=excluded.port_spec,"
        " interval=excluded.interval, protos=excluded.protos, exclude_system=excluded.exclude_system,"
        " sshd_mode=excluded.sshd_mode, collect_mode=excluded.collect_mode,"
        " alert_duration=excluded.alert_duration, alert_severity=excluded.alert_severity,"
        " updated_at=excluded.updated_at",
        merged,
    )


# --------------------------------------------------------------------- 纳管范围
# 两级范围：先选主机组（候选），再在组内逐台勾选主机（真正纳管）。
# scope_group 只控制“这个组是否在候选范围内”；scope_host 按组记录勾选，
# 一台主机可同时被多个组勾选，只要任一已选组仍勾选它，就保持纳管。
def scope_configured() -> bool:
    rows = query(
        "SELECT (SELECT COUNT(*) FROM scope_group) + (SELECT COUNT(*) FROM scope_host) AS n"
    )
    return bool(rows and int(rows[0]["n"] or 0))


def scope_group_rows() -> list[dict]:
    return [dict(r) for r in query("SELECT * FROM scope_group")]


def scope_host_rows() -> list[dict]:
    return [dict(r) for r in query("SELECT * FROM scope_host WHERE selected=1")]


def scope_selected_groupids() -> set[str]:
    return {r["groupid"] for r in query("SELECT groupid FROM scope_group WHERE selected=1")}


def scope_managed_hostids() -> set[str]:
    rows = query(
        "SELECT DISTINCT sh.hostid FROM scope_host sh "
        "JOIN scope_group sg ON sg.groupid=sh.groupid "
        "WHERE sh.selected=1 AND sg.selected=1"
    )
    return {r["hostid"] for r in rows}


def scope_hostids_for_group(groupid: str) -> set[str]:
    rows = query("SELECT hostid FROM scope_host WHERE groupid=? AND selected=1", (groupid,))
    return {r["hostid"] for r in rows}


def scope_groupids_for_host(hostid: str) -> set[str]:
    rows = query("SELECT groupid FROM scope_host WHERE hostid=? AND selected=1", (hostid,))
    return {r["groupid"] for r in rows}


def scope_known_host_pairs() -> set[tuple[str, str]]:
    """返回 scope_host 中全部已登记过的 (hostid, groupid) 对（含 selected=1 与人工排除的 selected=0）。"""
    rows = query("SELECT hostid, groupid FROM scope_host")
    return {(str(r["hostid"]), str(r["groupid"])) for r in rows}


def mark_scope_host_excluded(pairs: Iterable[tuple[str, str]], actor: str = "admin") -> int:
    """将尚未登记的 (hostid, groupid) 记录为人工未选（selected=0），防止自动纳管误拉回旧主机。"""
    ts = now()
    inserted = 0
    with _lock:
        conn = connect()
        for hostid, groupid in pairs:
            hid, gid = str(hostid), str(groupid)
            if not hid or not gid:
                continue
            cur = conn.execute(
                "INSERT OR IGNORE INTO scope_host(hostid, groupid, selected, updated_at, updated_by) "
                "VALUES(?,?,0,?,?)",
                (hid, gid, ts, actor),
            )
            inserted += cur.rowcount
        conn.commit()
    return inserted


def set_scope_group(
    groupid: str,
    selected: bool,
    hostids: Iterable[str] | None,
    actor: str = "admin",
    excluded_hostids: Iterable[str] | None = None,
) -> None:
    """保存一个组的候选状态和组内主机勾选，不影响其他组。

    ``hostids=None`` 表示只改组的候选开关，保留组内已有主机勾选；
    传数组则整体替换该组的主机勾选；``excluded_hostids`` 中未勾选的主机会记为 selected=0，
    开启「自动纳管新增主机」时不会把这些人工取消的主机重新拉回。
    """
    ts = now()
    with _lock:
        conn = connect()
        conn.execute(
            "INSERT INTO scope_group(groupid, selected, updated_at, updated_by) VALUES(?,?,?,?) "
            "ON CONFLICT(groupid) DO UPDATE SET selected=excluded.selected, "
            "updated_at=excluded.updated_at, updated_by=excluded.updated_by",
            (groupid, 1 if selected else 0, ts, actor),
        )
        if hostids is not None:
            ids = {str(h) for h in hostids if str(h)}
            excl = {str(h) for h in (excluded_hostids or ()) if str(h)} - ids
            conn.execute("DELETE FROM scope_host WHERE groupid=?", (groupid,))
            if ids:
                conn.executemany(
                    "INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) "
                    "VALUES(?,?,1,?,?)",
                    [(hostid, groupid, ts, actor) for hostid in sorted(ids)],
                )
            if excl:
                conn.executemany(
                    "INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) "
                    "VALUES(?,?,0,?,?)",
                    [(hostid, groupid, ts, actor) for hostid in sorted(excl)],
                )
        conn.commit()


def enroll_host_scope(hostid: str, groupids: Iterable[str], actor: str = "admin") -> None:
    """单台纳管：把主机加入它所属的全部主机组，并确保这些组处于候选范围。"""
    ts = now()
    gids = {str(g) for g in groupids if str(g)}
    with _lock:
        conn = connect()
        for groupid in sorted(gids):
            conn.execute(
                "INSERT INTO scope_group(groupid, selected, updated_at, updated_by) VALUES(?,1,?,?) "
                "ON CONFLICT(groupid) DO UPDATE SET selected=1, "
                "updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (groupid, ts, actor),
            )
            conn.execute(
                "INSERT INTO scope_host(hostid, groupid, selected, updated_at, updated_by) "
                "VALUES(?,?,1,?,?) ON CONFLICT(hostid, groupid) DO UPDATE SET "
                "selected=1, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                (hostid, groupid, ts, actor),
            )
        conn.commit()


def remove_scope_host(hostid: str) -> None:
    execute("DELETE FROM scope_host WHERE hostid=?", (hostid,))


HOST_CFG_FIELDS = (
    "hostid", "host", "ip", "enabled", "port_spec", "interval", "protos", "exclude_system",
    "sshd_mode", "collect_mode", "alert_duration", "alert_severity", "source", "env", "updated_at",
)


def get_host_cfg(hostid: str) -> dict | None:
    rows = query("SELECT * FROM host_cfg WHERE hostid=?", (hostid,))
    return dict(rows[0]) if rows else None


def list_host_cfg() -> list[dict]:
    return [dict(r) for r in query("SELECT * FROM host_cfg")]


# --------------------------------------------------------------------- 演示主机
# 纯本地虚拟主机，不存在于 Zabbix；仅在 include_demo 时并入主机目录，供检索/看板演示。
def list_demo_hosts() -> list[dict]:
    return [dict(r) for r in query("SELECT * FROM demo_host ORDER BY hostid")]


def save_demo_host(hostid: str, host: str, name: str, ip: str, groupid: str, group_name: str) -> None:
    execute(
        "INSERT INTO demo_host(hostid, host, name, ip, groupid, group_name) VALUES(?,?,?,?,?,?)"
        " ON CONFLICT(hostid) DO UPDATE SET host=excluded.host, name=excluded.name, ip=excluded.ip,"
        " groupid=excluded.groupid, group_name=excluded.group_name",
        (hostid, host, name, ip, groupid, group_name),
    )


def remove_demo_host(hostid: str) -> None:
    execute("DELETE FROM demo_host WHERE hostid=?", (hostid,))
    execute("DELETE FROM svc WHERE hostid=?", (hostid,))
    execute("DELETE FROM svc_history WHERE hostid=?", (hostid,))
    execute("DELETE FROM host_state WHERE hostid=?", (hostid,))


def save_host_cfg(hostid: str, data: dict[str, Any]) -> dict:
    current = get_host_cfg(hostid) or {}
    source = data.get("source", current.get("source", "manual"))
    merged = {
        "hostid": hostid,
        "host": data.get("host", current.get("host")),
        "ip": data.get("ip", current.get("ip")),
        "enabled": data.get("enabled", current.get("enabled", 1)),
        "port_spec": data.get("port_spec", current.get("port_spec")),
        "interval": data.get("interval", current.get("interval")),
        "protos": data.get("protos", current.get("protos")),
        "exclude_system": data.get("exclude_system", current.get("exclude_system")),
        "sshd_mode": data.get("sshd_mode", current.get("sshd_mode")),
        "collect_mode": data["collect_mode"] if "collect_mode" in data else current.get("collect_mode"),
        "alert_duration": data.get("alert_duration", current.get("alert_duration")),
        "alert_severity": data.get("alert_severity", current.get("alert_severity")),
        "source": source,
        "env": data.get("env", current.get("env") or ("demo" if source == "demo" else "prod")),
        "updated_at": now(),
    }
    execute(
        "INSERT INTO host_cfg(hostid, host, ip, enabled, port_spec, interval, protos, exclude_system,"
        " sshd_mode, collect_mode, alert_duration, alert_severity, source, env, updated_at)"
        " VALUES(:hostid,:host,:ip,:enabled,:port_spec,:interval,:protos,:exclude_system,"
        ":sshd_mode,:collect_mode,:alert_duration,:alert_severity,:source,:env,:updated_at)"
        " ON CONFLICT(hostid) DO UPDATE SET host=excluded.host, ip=excluded.ip, enabled=excluded.enabled,"
        " port_spec=excluded.port_spec, interval=excluded.interval, protos=excluded.protos,"
        " exclude_system=excluded.exclude_system, sshd_mode=excluded.sshd_mode,"
        " collect_mode=excluded.collect_mode, alert_duration=excluded.alert_duration,"
        " alert_severity=excluded.alert_severity, source=excluded.source, env=excluded.env,"
        " updated_at=excluded.updated_at",
        merged,
    )
    return merged


CFG_FIELDS = ("port_spec", "interval", "protos", "exclude_system", "sshd_mode",
              "collect_mode", "alert_duration", "alert_severity", "enabled")
CFG_INT_FIELDS = {"interval", "exclude_system", "alert_duration", "alert_severity", "enabled"}


def effective_cfg(hostid: str, groupids: list[str]) -> dict[str, Any]:
    """全局 → 各主机组（按组顺序叠加，后者覆盖前者）→ 主机级。

    返回值额外带 ``sources``：每个字段最终生效的层级，供抽屉显示
    「当前生效：主机级 / 分组 X / 全局」。
    """
    settings = get_settings()
    cfg: dict[str, Any] = {
        "port_spec": settings["port_spec"],
        "interval": int(settings["interval"]),
        "protos": settings["protos"],
        "exclude_system": int(settings["exclude_system"]),
        "sshd_mode": settings["sshd_mode"],
        "collect_mode": settings.get("collect_mode", "hybrid") or "hybrid",
        "alert_duration": int(settings["alert_duration"]),
        "alert_severity": int(settings["alert_severity"]),
        "scan_mode": settings.get("scan_mode", "gentle"),
        "scan_concurrency": int(settings.get("scan_concurrency", 48)),
        "enabled": 1,
    }
    sources: dict[str, dict[str, Any]] = {field: {"level": "global"} for field in CFG_FIELDS}
    # 一台主机可属于多个组：不 break，后面的组覆盖前面的组，结果只取决于 Zabbix 返回的组顺序
    for gid in groupids:
        gc = get_group_cfg(gid)
        if not gc:
            continue
        for field in CFG_FIELDS:
            value = gc.get(field)
            if value is None:
                continue
            cfg[field] = int(value) if field in CFG_INT_FIELDS else value
            sources[field] = {"level": "group", "groupid": gid}
    hc = get_host_cfg(hostid)
    if hc:
        for field in CFG_FIELDS:
            value = hc.get(field)
            if value is None:
                continue
            cfg[field] = int(value) if field in CFG_INT_FIELDS else value
            sources[field] = {"level": "host"}
    cfg["sources"] = sources
    return cfg


# --------------------------------------------------------------------- 三类计数
COUNT_KEYS = ("total", "open", "abnormal", "unreachable", "warning")


def blank_counts() -> dict[str, int]:
    return {key: 0 for key in COUNT_KEYS}


def count_bucket(state: str, status: str) -> str:
    """把一个服务归入 open / abnormal / unreachable 三类之一。

    曾经开放的端口探测无响应时写 state='closed' + status='abnormal'，
    它和超时失联是同一件事，统一计入 abnormal，不再单列一个恒为 0 的 closed。
    整机不可达时 state 可能仍是 open，必须先看 status='offline'，否则会误计入 open。
    """
    if status == "offline":
        return "unreachable"
    if state == "open":
        return "open"
    return "abnormal"


def counts_from_rows(rows: Iterable[dict]) -> dict[str, int]:
    counts = blank_counts()
    for row in rows:
        counts["total"] += 1
        counts[count_bucket(str(row.get("state") or ""), str(row.get("status") or ""))] += 1
        if row.get("status") == "warning":
            counts["warning"] += 1
    return counts


def counts_by_host() -> dict[str, dict[str, int]]:
    """一次分组查询拿到每台主机的三类计数，避免逐主机查 svc 表。"""
    result: dict[str, dict[str, int]] = {}
    rows = query("SELECT hostid, state, status, COUNT(*) AS n FROM svc GROUP BY hostid, state, status")
    for row in rows:
        bucket = count_bucket(str(row["state"] or ""), str(row["status"] or ""))
        acc = result.setdefault(row["hostid"], blank_counts())
        acc[bucket] += int(row["n"])
        acc["total"] += int(row["n"])
        if row["status"] == "warning":
            acc["warning"] += int(row["n"])
    return result


def trim_history(hostid: str, keep: int = 500) -> int:
    """按 (hostid, proto, port) 只保留最近 keep 条历史，扫描结束时批量清理。"""
    with _lock:
        conn = connect()
        cursor = conn.execute(
            "DELETE FROM svc_history WHERE hostid = ? AND id IN ("
            "  SELECT id FROM ("
            "    SELECT id, ROW_NUMBER() OVER (PARTITION BY hostid, proto, port ORDER BY id DESC) AS rn"
            "    FROM svc_history WHERE hostid = ?"
            "  ) WHERE rn > ?"
            ")",
            (hostid, hostid, int(keep)),
        )
        deleted = cursor.rowcount
        conn.commit()
        cursor.close()
    return deleted


# --------------------------------------------------------------------- 扫描结果
def upsert_service(hostid: str, proto: str, port: int, state: str, service: str | None,
                   version: str | None, rt_ms: float | None, status: str, detail: str = "",
                   protocol: str | None = None, agent_info: str | None = None) -> None:
    ts = now()
    execute(
        "INSERT INTO svc(hostid, proto, port, state, service, protocol, version, rt_ms, status, first_seen,"
        " last_seen, last_checked, detail, agent_info) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        " ON CONFLICT(hostid, proto, port) DO UPDATE SET state=excluded.state, service=excluded.service,"
        " protocol=COALESCE(excluded.protocol, svc.protocol),"
        " version=excluded.version, rt_ms=excluded.rt_ms, status=excluded.status,"
        " last_seen=CASE WHEN excluded.state='open' THEN excluded.last_seen ELSE svc.last_seen END,"
        " last_checked=excluded.last_checked, detail=excluded.detail,"
        " agent_info=COALESCE(excluded.agent_info, svc.agent_info)",
        (hostid, proto, port, state, service, protocol, version, rt_ms, status, ts, ts, ts, detail, agent_info),
    )
    execute(
        "INSERT INTO svc_history(hostid, proto, port, ts, state, rt_ms, status) VALUES(?,?,?,?,?,?,?)",
        (hostid, proto, port, ts, state, rt_ms, status),
    )


def list_services(hostid: str) -> list[dict]:
    rows = query(
        "SELECT s.*, o.pos FROM svc s LEFT JOIN card_order o"
        " ON o.hostid=s.hostid AND o.proto=s.proto AND o.port=s.port WHERE s.hostid=?",
        (hostid,),
    )
    return [dict(r) for r in rows]


def delete_service(hostid: str, proto: str, port: int) -> None:
    execute("DELETE FROM svc WHERE hostid=? AND proto=? AND port=?", (hostid, proto, port))
    execute("DELETE FROM card_order WHERE hostid=? AND proto=? AND port=?", (hostid, proto, port))
    execute("DELETE FROM svc_history WHERE hostid=? AND proto=? AND port=?", (hostid, proto, port))


def delete_abnormal_services(hostid: str) -> list[tuple[str, int]]:
    """批量清理指定主机的全部已失联（status='abnormal'）端口及其历史与排序记录。"""
    rows = query(
        "SELECT proto, port FROM svc WHERE hostid=? AND status='abnormal'",
        (hostid,),
    )
    removed = [(str(r["proto"]), int(r["port"])) for r in rows]
    if not removed:
        return []
    with _lock:
        conn = connect()
        conn.execute(
            "DELETE FROM card_order WHERE hostid=? AND EXISTS ("
            "  SELECT 1 FROM svc s WHERE s.hostid=card_order.hostid"
            "  AND s.proto=card_order.proto AND s.port=card_order.port AND s.status='abnormal'"
            ")",
            (hostid,),
        )
        conn.execute(
            "DELETE FROM svc_history WHERE hostid=? AND EXISTS ("
            "  SELECT 1 FROM svc s WHERE s.hostid=svc_history.hostid"
            "  AND s.proto=svc_history.proto AND s.port=svc_history.port AND s.status='abnormal'"
            ")",
            (hostid,),
        )
        conn.execute("DELETE FROM svc WHERE hostid=? AND status='abnormal'", (hostid,))
        conn.commit()
    return removed


def service_history(hostid: str, proto: str, port: int, limit: int = 80) -> list[dict]:
    rows = query(
        "SELECT ts, state, rt_ms, status FROM svc_history WHERE hostid=? AND proto=? AND port=?"
        " ORDER BY id DESC LIMIT ?",
        (hostid, proto, port, limit),
    )
    return [dict(r) for r in reversed(rows)]


def save_card_order(hostid: str, items: list[dict]) -> None:
    with _lock:
        conn = connect()
        for idx, item in enumerate(items):
            conn.execute(
                "INSERT INTO card_order(hostid, proto, port, pos) VALUES(?,?,?,?)"
                " ON CONFLICT(hostid, proto, port) DO UPDATE SET pos=excluded.pos",
                (hostid, item["proto"], int(item["port"]), idx),
            )
        conn.commit()


def get_layout(scope: str) -> dict:
    rows = query("SELECT payload FROM layout WHERE scope=?", (scope,))
    if not rows:
        return {}
    try:
        return json.loads(rows[0]["payload"])
    except json.JSONDecodeError:
        return {}


def save_layout(scope: str, payload: dict) -> None:
    execute(
        "INSERT INTO layout(scope, payload, updated_at) VALUES(?,?,?)"
        " ON CONFLICT(scope) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at",
        (scope, json.dumps(payload, ensure_ascii=False), now()),
    )


def set_host_state(hostid: str, reachable: bool, open_ports: int, abnormal: int, warning: int,
                   message: str = "", touch_scan: bool = True, discovery: str | None = None) -> None:
    """更新主机汇总；touch_scan=False 用于单端口重测，只改计数，不动 last_scan。

    last_scan 是调度器判断整机周期是否到期的依据，单端口重测不能推迟它。
    """
    ts = now()
    if touch_scan:
        execute(
            "INSERT INTO host_state(hostid, reachable, last_scan, last_ok, open_ports, abnormal_ports,"
            " warning_ports, message, discovery) VALUES(?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(hostid) DO UPDATE SET reachable=excluded.reachable, last_scan=excluded.last_scan,"
            " last_ok=CASE WHEN excluded.reachable=1 THEN excluded.last_scan ELSE host_state.last_ok END,"
            " open_ports=excluded.open_ports, abnormal_ports=excluded.abnormal_ports,"
            " warning_ports=excluded.warning_ports, message=excluded.message,"
            " discovery=COALESCE(excluded.discovery, host_state.discovery)",
            (hostid, 1 if reachable else 0, ts, ts, open_ports, abnormal, warning, message, discovery),
        )
        return
    execute(
        "INSERT INTO host_state(hostid, reachable, last_scan, last_ok, open_ports, abnormal_ports,"
        " warning_ports, message, discovery) VALUES(?,?,NULL,NULL,?,?,?,?,?)"
        " ON CONFLICT(hostid) DO UPDATE SET reachable=excluded.reachable,"
        " open_ports=excluded.open_ports, abnormal_ports=excluded.abnormal_ports,"
        " warning_ports=excluded.warning_ports, message=excluded.message,"
        " discovery=COALESCE(excluded.discovery, host_state.discovery)",
        (hostid, 1 if reachable else 0, open_ports, abnormal, warning, message, discovery),
    )


def host_states() -> dict[str, dict]:
    return {r["hostid"]: dict(r) for r in query("SELECT * FROM host_state")}


def set_host_os_info(hostid: str, os_info: dict[str, Any]) -> None:
    """持久化主机内核与发行版画像（不修改 last_scan 与端口计数）。"""
    payload = json.dumps(os_info, ensure_ascii=False)
    execute(
        "INSERT INTO host_state(hostid, os_info) VALUES(?, ?)"
        " ON CONFLICT(hostid) DO UPDATE SET os_info=excluded.os_info",
        (str(hostid), payload),
    )


def get_host_os_map() -> dict[str, dict[str, Any]]:
    """读取全部主机的已缓存 OS / 内核画像。"""
    out: dict[str, dict[str, Any]] = {}
    for row in query("SELECT hostid, os_info FROM host_state WHERE os_info IS NOT NULL AND os_info != ''"):
        try:
            data = json.loads(row["os_info"])
            if isinstance(data, dict):
                out[str(row["hostid"])] = data
        except (TypeError, ValueError):
            continue
    return out


def purge_host_rows(hostid: str) -> dict:
    """Zabbix 侧删除主机后，同步清掉看板侧引用（审计日志保留）。"""
    counts = {}
    with _lock:
        conn = connect()
        for table in ("scope_host", "host_cfg", "svc", "svc_history", "card_order", "host_state", "scan_log"):
            cur = conn.execute(f"DELETE FROM {table} WHERE hostid=?", (hostid,))
            counts[table] = cur.rowcount
        conn.commit()
    return counts


def get_group_order() -> list[str]:
    """读取用户自定义的主机组展示顺序（groupid 列表）。"""
    rows = query("SELECT value FROM meta WHERE key='group_order'")
    if not rows or not rows[0]["value"]:
        return []
    try:
        data = json.loads(rows[0]["value"])
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    seen: set[str] = set()
    ordered: list[str] = []
    for item in data:
        gid = str(item or "").strip()
        if gid and gid not in seen:
            seen.add(gid)
            ordered.append(gid)
    return ordered


def save_group_order(groupids: Iterable[str]) -> list[str]:
    """保存自定义主机组展示顺序（去重保留顺序，上限 2000）。"""
    seen: set[str] = set()
    ordered: list[str] = []
    for item in groupids:
        gid = str(item or "").strip()
        if gid and gid not in seen:
            seen.add(gid)
            ordered.append(gid)
            if len(ordered) >= 2000:
                break
    execute(
        "INSERT INTO meta(key, value) VALUES('group_order', ?)"
        " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (json.dumps(ordered, ensure_ascii=False),),
    )
    return ordered


def purge_group_rows(groupid: str) -> dict:
    """Zabbix 侧删除主机组后，同步清掉看板侧范围与分组配置（审计日志保留）。"""
    counts = {}
    with _lock:
        conn = connect()
        for table in ("scope_group", "scope_host", "group_cfg"):
            cur = conn.execute(f"DELETE FROM {table} WHERE groupid=?", (groupid,))
            counts[table] = cur.rowcount
        order = get_group_order()
        if order and str(groupid) in order:
            remaining = [g for g in order if g != str(groupid)]
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('group_order', ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(remaining, ensure_ascii=False),),
            )
        conn.commit()
    return counts


def add_audit(actor: str, action: str, target: str, detail: str = "", ip: str = "") -> None:
    execute(
        "INSERT INTO audit(ts, actor, action, target, detail, ip) VALUES(?,?,?,?,?,?)",
        (now(), actor or "admin", action, target, detail, ip),
    )


def _audit_detail_for_display(detail: str | None) -> str | None:
    """把历史 Python dict 明细规范成 JSON，前端才能按字段格式化。

    早期 ``api.settings_put`` 用 ``str(patch)`` 写审计，留下 ``{'k': 'v'}``。
    这里只在读取时转换，不改库；无法解析的普通文本原样返回。
    """
    text = str(detail or "").strip()
    if not text.startswith("{") or not text.endswith("}"):
        return detail
    try:
        return json.dumps(json.loads(text), ensure_ascii=False)
    except (TypeError, ValueError):
        try:
            value = ast.literal_eval(text)
        except (SyntaxError, ValueError):
            return detail
        if isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False)
        return detail


def audit_category(action: str | None) -> str:
    """把审计动作归一化为四类：danger / scan / asset / config。"""
    text = str(action or "")
    if any(k in text for k in ("删除", "停用", "移除", "清理", "熔断")):
        return "danger"
    if any(k in text for k in ("扫描", "探测", "重测")):
        return "scan"
    if any(k in text for k in ("配置", "告警", "策略", "排序", "布局", "启停")):
        return "config"
    if any(k in text for k in ("纳管", "主机", "分组")):
        return "asset"
    return "config"


def query_audit(
    limit: int = 50,
    offset: int = 0,
    keyword: str = "",
    category: str = "all",
    days: int = 0,
) -> dict[str, Any]:
    """支持时间范围、关键字、分类筛选与分页的审计查询；counts 为当前时间+关键字下的全量分类口径。"""
    clauses: list[str] = []
    params: list[Any] = []
    if days and int(days) > 0:
        from datetime import timedelta
        cutoff = (datetime.now(config.CN_TZ) - timedelta(days=int(days))).isoformat(timespec="seconds")
        clauses.append("ts >= ?")
        params.append(cutoff)
    if keyword:
        like = f"%{keyword}%"
        clauses.append("(actor LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ?)")
        params.extend([like, like, like, like])
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = query(f"SELECT * FROM audit{where} ORDER BY id DESC", params)

    counts = {"all": 0, "scan": 0, "config": 0, "asset": 0, "danger": 0}
    matched: list[dict] = []
    want = category if category in ("all", "scan", "config", "asset", "danger") else "all"
    for row in rows:
        item = dict(row)
        cat = audit_category(item.get("action"))
        counts["all"] += 1
        counts[cat] += 1
        if want == "all" or cat == want:
            item["category"] = cat
            item["detail"] = _audit_detail_for_display(item.get("detail"))
            matched.append(item)

    total = len(matched)
    start = max(0, int(offset))
    size = max(1, min(int(limit), 500))
    return {
        "items": matched[start:start + size],
        "total": total,
        "offset": start,
        "limit": size,
        "counts": counts,
    }


def list_audit(limit: int = 200, keyword: str = "") -> list[dict]:
    return query_audit(limit=limit, offset=0, keyword=keyword)["items"]


def add_scan_log(hostid: str, host: str, duration_ms: int, total_ports: int, open_ports: int,
                 triggered_by: str, actor: str, ok: bool, message: str = "") -> None:
    execute(
        "INSERT INTO scan_log(hostid, host, ts, duration_ms, total_ports, open_ports, trigger_by, actor, ok, message)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        (hostid, host, now(), duration_ms, total_ports, open_ports, triggered_by, actor, 1 if ok else 0, message),
    )


def list_scan_log(limit: int = 50, include_demo: bool = True) -> list[dict]:
    if include_demo:
        rows = query("SELECT * FROM scan_log ORDER BY id DESC LIMIT ?", (limit,))
    else:
        rows = query(
            "SELECT s.* FROM scan_log s LEFT JOIN host_cfg c ON c.hostid = s.hostid"
            " WHERE COALESCE(c.env, 'prod') != 'demo' ORDER BY s.id DESC LIMIT ?",
            (limit,),
        )
    return [dict(r) for r in rows]
