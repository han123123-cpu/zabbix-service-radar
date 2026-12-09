"""扫描状态机与端口过滤的最小回归测试。"""
from __future__ import annotations

import pytest

from backend.scanner import classify_status
from backend.service import _filter_ports


@pytest.mark.parametrize(
    ("state", "rt_ms", "warn_rt", "previously_open", "expected"),
    [
        # 一直在开放，响应正常
        ("open", 12.0, 300.0, False, "normal"),
        # 曾经开放，本次开放但响应超过阈值
        ("open", 301.0, 300.0, True, "warning"),
        # 曾开放，本次关闭：迁移为异常，而不是从未开放的 closed
        ("closed", None, 300.0, True, "abnormal"),
        # 从未开放过，保持 closed
        ("closed", None, 300.0, False, "closed"),
        # 边界值不算超阈值
        ("open", 300.0, 300.0, False, "normal"),
    ],
)
def test_classify_status_transitions(
    state: str,
    rt_ms: float | None,
    warn_rt: float,
    previously_open: bool,
    expected: str,
) -> None:
    assert classify_status(state, rt_ms, warn_rt, previously_open) == expected


def test_filter_ports_whitelist_union_and_blacklist_wins() -> None:
    """白名单并入探测集，黑名单优先；冲突时以黑名单为准。"""
    actual, total = _filter_ports("80,443", "22,80", "22,443")
    assert actual == [80]
    assert total == 1


def test_filter_ports_falls_back_to_whitelist_when_everything_filtered() -> None:
    """基数集被黑名单清空时，回退到白名单，避免产生空扫描。"""
    actual, total = _filter_ports("80", "22", "80,22")
    assert actual == [22]
    assert total == 1


def test_filter_ports_truncates_to_8000_but_reports_full_count() -> None:
    """实际探测最多 8000 个，同时如实返回过滤后的总数。"""
    actual, total = _filter_ports("1-8001", "", "")
    assert total == 8001
    assert len(actual) == 8000
    assert actual[0] == 1
    assert actual[-1] == 8000
