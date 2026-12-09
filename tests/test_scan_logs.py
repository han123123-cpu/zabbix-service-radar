"""扫描流水按主机环境过滤：默认不展示演示主机。"""
from __future__ import annotations

from backend import store


def test_scan_logs_exclude_demo_by_default(fresh_db) -> None:
    fresh_db.save_host_cfg("prod-1", {"source": "manual"})
    fresh_db.save_host_cfg("demo-1", {"source": "demo"})
    fresh_db.add_scan_log("prod-1", "prod", 10, 2, 1, "manual", "tester", True, "")
    fresh_db.add_scan_log("demo-1", "demo", 10, 2, 1, "manual", "tester", True, "")

    prod_only = fresh_db.list_scan_log(10, include_demo=False)
    assert {row["hostid"] for row in prod_only} == {"prod-1"}

    everything = fresh_db.list_scan_log(10, include_demo=True)
    assert {row["hostid"] for row in everything} == {"prod-1", "demo-1"}
