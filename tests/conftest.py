"""测试公用装置。

每个用例拿到一个独立的临时 SQLite 库，绝不触碰 /var/lib/zabbix-portal/portal.db。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend import config, store  # noqa: E402


@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    """把 store 指向一个空库，用例之间完全隔离。"""
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "portal-test.db"))
    monkeypatch.setattr(store, "_conn", None, raising=False)
    store.connect()
    try:
        yield store
    finally:
        conn = store._conn
        store._conn = None
        if conn is not None:
            conn.close()


@pytest.fixture()
def seeded_db(fresh_db):
    """灌入一组确定的服务状态，覆盖 open / warning / abnormal 三类。

    对齐真实场景：一台主机 7 个端口 —— 5 个正常开放、1 个延迟告警、
    1 个曾开放现在失联。

    「整机不可达」单独由用例构造，因为它会牵动计数语义，
    不适合混进通用夹具（见 test_counts.test_unreachable_wins_over_open）。
    """
    rows = [
        ("h1", "tcp", 22, "open", "normal", 3.0),
        ("h1", "tcp", 80, "open", "normal", 12.0),
        ("h1", "tcp", 443, "open", "normal", 8.0),
        ("h1", "tcp", 3306, "open", "normal", 5.0),
        ("h1", "tcp", 8080, "open", "warning", 1200.0),   # 延迟超阈值
        ("h1", "tcp", 8081, "closed", "abnormal", None),    # 曾开放，本次无响应
        ("h1", "udp", 161, "open", "normal", 9.0),
    ]
    for hostid, proto, port, state, status, rt in rows:
        fresh_db.upsert_service(
            hostid, proto, port, state, f"svc-{port}", "1.0", rt, status, "",
        )
    return fresh_db
