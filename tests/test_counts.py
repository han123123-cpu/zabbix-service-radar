"""计数口径。

规则只有一条：**同一件事只能有一种数法**。
`count_bucket` / `counts_from_rows` / `counts_by_host` 是同一套语义的三个入口，
组卡、主机列表、详情页分别走其中一个 —— 它们一旦分叉，界面上就会出现
「组卡说 12、列表说 11、详情说 13」这种只能靠肉眼发现的问题。
"""
from __future__ import annotations

import pytest

from backend import store


@pytest.mark.parametrize(
    ("state", "status", "expected"),
    [
        ("open", "normal", "open"),
        ("open", "warning", "open"),
        ("open", "abnormal", "open"),
        # 曾开放、本次无响应：与超时失联是同一件事，归 abnormal
        ("closed", "abnormal", "abnormal"),
        ("closed", "closed", "abnormal"),
    ],
)
def test_count_bucket_matrix(state: str, status: str, expected: str) -> None:
    assert store.count_bucket(state, status) == expected


def test_unreachable_wins_over_open() -> None:
    """整机不可达时，端口即使 state 仍为 open 也必须计入 unreachable。

    生产路径确认：`service.run_scan` 在主机不可达时调
    `upsert_service(..., svc["state"], ..., "offline", ...)`，
    state 原样保留为 open，只把 status 改成 offline。
    """
    assert store.count_bucket("open", "offline") == "unreachable"


def test_counts_from_rows_matches_seeded_fixture(seeded_db) -> None:
    counts = store.counts_from_rows(store.list_services("h1"))
    assert counts["total"] == 7
    assert counts["open"] == 6          # 22/80/443/3306/8080/161
    assert counts["warning"] == 1       # 8080 延迟超阈值
    assert counts["abnormal"] == 1      # 8081 曾开放、现无响应
    assert counts["unreachable"] == 0
    assert "closed" not in counts       # 死字段已删除，不得复活


def test_counts_by_host_equals_counts_from_rows(seeded_db) -> None:
    """批量分组查询与逐行统计必须逐键相等 —— 这是三处数字对得上的前提。"""
    by_host = store.counts_by_host()["h1"]
    per_row = store.counts_from_rows(store.list_services("h1"))
    assert by_host == per_row


def test_counts_by_host_total_equals_sum_of_buckets(seeded_db) -> None:
    counts = store.counts_by_host()["h1"]
    buckets = sum(counts[k] for k in ("open", "abnormal", "unreachable"))
    assert buckets == counts["total"]


def test_blank_counts_has_no_legacy_keys() -> None:
    assert set(store.blank_counts()) == {"total", "open", "abnormal", "unreachable", "warning"}


def test_group_overview_counts_full_scope(monkeypatch) -> None:
    """总览筛选 chips 计数取全量口径，不随 q/status 缩水；alert 判定与过滤一致。"""
    from backend import service
    rows = [
        {"service_abnormal": 0, "host_alert": 0},  # 健康
        {"service_abnormal": 2, "host_alert": 0},  # 异常（端口失联）
        {"service_abnormal": 0, "host_alert": 1},  # 异常（主机告警/不可达）
        {"service_abnormal": 0, "host_alert": 0},  # 健康
    ]
    seen = {}

    def fake(q="", status="all", include_demo=False):
        seen["q"], seen["status"] = q, status
        return rows

    monkeypatch.setattr(service, "group_overview", fake)
    assert service.group_overview_counts() == {"all": 4, "alert": 2, "ok": 2}
    assert seen == {"q": "", "status": "all"}
