"""审计明细展示格式。

历史 `str(patch)` 写入的是 Python dict，前端无法 JSON.parse；
读取时统一转成 JSON，旧记录也能按字段展示。
"""
from __future__ import annotations

import json

from backend import store


def test_python_dict_detail_is_normalized(fresh_db) -> None:
    fresh_db.add_audit("admin", "修改全局配置", "全局", "{'scan_mode': 'agent_only', 'warn_rt': '800'}")
    item = fresh_db.list_audit(1)[0]
    assert json.loads(item["detail"]) == {"scan_mode": "agent_only", "warn_rt": "800"}


def test_plain_text_detail_is_untouched(fresh_db) -> None:
    fresh_db.add_audit("admin", "批量启停监控", "1 台主机", "停用")
    assert fresh_db.list_audit(1)[0]["detail"] == "停用"


def test_broken_structured_detail_falls_back(fresh_db) -> None:
    fresh_db.add_audit("admin", "修改全局配置", "全局", "{not valid")
    assert fresh_db.list_audit(1)[0]["detail"] == "{not valid"


def test_query_audit_category_pagination_and_days(fresh_db) -> None:
    """审计查询支持按分类、时间范围与分页过滤，counts 保持当前范围全量口径。"""
    fresh_db.add_audit("admin", "手动扫描", "web-prod-01", "探测 6 个端口")
    fresh_db.add_audit("admin", "修改全局配置", "全局", '{"interval": 300}')
    fresh_db.add_audit("admin", "调整纳管范围", "AgentGroup", "勾选 1 台")
    fresh_db.add_audit("admin", "清理失联端口", "web-prod-01", "已移除 1125 个")
    # 写入一条 40 天前的旧记录验证 days 过滤
    fresh_db.execute(
        "INSERT INTO audit(ts, actor, action, target, detail, ip) VALUES(?,?,?,?,?,?)",
        ("2020-01-01T00:00:00Z", "admin", "手动扫描", "旧主机", "历史", ""),
    )

    full = fresh_db.query_audit(limit=2, offset=0, category="all", days=0)
    assert full["total"] == 5
    assert len(full["items"]) == 2
    assert full["counts"] == {"all": 5, "scan": 2, "config": 1, "asset": 1, "danger": 1}

    page2 = fresh_db.query_audit(limit=2, offset=2, category="all", days=0)
    assert len(page2["items"]) == 2
    assert page2["items"][0]["id"] != full["items"][0]["id"]

    danger = fresh_db.query_audit(limit=10, offset=0, category="danger", days=7)
    assert danger["total"] == 1
    assert danger["items"][0]["action"] == "清理失联端口"
    assert danger["counts"]["all"] == 4  # 排除 2020 年旧记录
    assert danger["counts"]["danger"] == 1
