"""配置合并优先级与时间戳格式的最小回归测试。"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import pytest

from backend import store


BASE_SETTINGS = {
    "port_spec": "1-1024",
    "interval": "300",
    "protos": "tcp",
    "exclude_system": "0",
    "sshd_mode": "auto",
    "alert_duration": "300",
    "alert_severity": "4",
    "scan_mode": "gentle",
    "scan_concurrency": "48",
}


def test_effective_cfg_group_then_host_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """全局 → 组 1 → 组 2 → 主机，后者覆盖前者；sources 指向最终层级。"""
    groups = {
        "g1": {
            "interval": 60,
            "port_spec": "1-100",
            "alert_severity": 2,
        },
        "g2": {
            "interval": 120,
            "protos": "tcp,udp",
            "alert_severity": None,  # 空值不覆盖上一层的有效值
        },
    }
    host = {"port_spec": "22,443", "enabled": 0}

    monkeypatch.setattr(store, "get_settings", lambda: dict(BASE_SETTINGS))
    monkeypatch.setattr(store, "get_group_cfg", lambda gid: groups.get(gid))
    monkeypatch.setattr(store, "get_host_cfg", lambda hostid: host)

    cfg = store.effective_cfg("10683", ["g1", "g2"])

    assert cfg["port_spec"] == "22,443"
    assert cfg["interval"] == 120
    assert cfg["protos"] == "tcp,udp"
    assert cfg["alert_severity"] == 2
    assert cfg["enabled"] == 0
    assert cfg["scan_mode"] == "gentle"
    assert cfg["scan_concurrency"] == 48

    assert cfg["sources"]["port_spec"] == {"level": "host"}
    assert cfg["sources"]["interval"] == {"level": "group", "groupid": "g2"}
    assert cfg["sources"]["protos"] == {"level": "group", "groupid": "g2"}
    assert cfg["sources"]["alert_severity"] == {"level": "group", "groupid": "g1"}
    assert cfg["sources"]["enabled"] == {"level": "host"}
    assert cfg["sources"]["exclude_system"] == {"level": "global"}


def test_effective_cfg_without_group_or_host_uses_global(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store, "get_settings", lambda: dict(BASE_SETTINGS))
    monkeypatch.setattr(store, "get_group_cfg", lambda gid: None)
    monkeypatch.setattr(store, "get_host_cfg", lambda hostid: None)

    cfg = store.effective_cfg("99999", [])

    assert cfg["port_spec"] == "1-1024"
    assert cfg["interval"] == 300
    assert cfg["sources"]["port_spec"] == {"level": "global"}
    assert cfg["sources"]["enabled"] == {"level": "global"}


def test_now_is_cn_iso8601_with_plus08() -> None:
    value = store.now()
    assert value.endswith("+08:00")
    parsed = datetime.fromisoformat(value)
    assert abs((datetime.now(timezone.utc) - parsed).total_seconds()) < 5


def test_legacy_utc_and_local_timestamps_migrate_to_cn_once() -> None:
    """旧库里的 UTC ``...Z`` 与本地 naive 时间只迁移一次到中国时区 +08:00，重复调用幂等。"""
    old_utc = "2026-12-08T02:48:09Z"
    old_local = "2026-12-03 09:14:56"
    expected_utc = "2026-12-08T10:48:09+08:00"
    expected_local = store.to_cn_iso(old_local)
    assert expected_local.endswith("+08:00")

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);"
        "CREATE TABLE host_cfg (hostid TEXT PRIMARY KEY, updated_at TEXT);"
    )
    conn.execute("INSERT INTO host_cfg(hostid, updated_at) VALUES('10084', ?)", (old_utc,))
    conn.execute("INSERT INTO host_cfg(hostid, updated_at) VALUES('10683', ?)", (old_local,))
    conn.commit()

    store._migrate_timestamps(conn)
    assert conn.execute("SELECT updated_at FROM host_cfg WHERE hostid='10084'").fetchone()[0] == expected_utc
    assert conn.execute("SELECT updated_at FROM host_cfg WHERE hostid='10683'").fetchone()[0] == expected_local
    assert conn.execute("SELECT value FROM meta WHERE key='timestamps_cn_tz'").fetchone()[0] == "1"

    # 重复执行保持幂等，不重复加 8 小时
    store._migrate_timestamps(conn)
    assert conn.execute("SELECT updated_at FROM host_cfg WHERE hostid='10084'").fetchone()[0] == expected_utc
    assert conn.execute("SELECT updated_at FROM host_cfg WHERE hostid='10683'").fetchone()[0] == expected_local


def test_default_system_ports_excludes_databases_and_migrates_legacy(tmp_path, monkeypatch) -> None:
    """默认系统端口不包含数据库/缓存；老库未改动过默认值时自动升级，自定义值保持不动。"""
    from backend import config, scanner
    sys_set = set(scanner.parse_ports(config.DEFAULT_SYSTEM_PORTS))
    for db_port in (3306, 5432, 1433, 1521, 27017, 11211):
        assert db_port not in sys_set
    for os_port in (22, 53, 123, 161, 10050, 10051):
        assert os_port in sys_set

    # 模拟老库写有旧出厂默认 system_ports
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(store.SCHEMA)
    conn.execute("INSERT INTO settings(key, value) VALUES('system_ports', ?)", (config.LEGACY_DEFAULT_SYSTEM_PORTS,))
    conn.commit()
    conn.close()

    monkeypatch.setattr(config, "DB_PATH", db_file)
    monkeypatch.setattr(store, "_conn", None)
    try:
        store.connect()
        assert store.get_settings()["system_ports"] == config.DEFAULT_SYSTEM_PORTS
    finally:
        if store._conn is not None:
            store._conn.close()
        monkeypatch.setattr(store, "_conn", None)
