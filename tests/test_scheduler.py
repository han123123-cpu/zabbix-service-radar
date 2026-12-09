"""调度器到期判定。

这组测试的起因：统一 UTC 后 `store.now()` 输出 `...Z`，而 `_due` 仍按
`"%Y-%m-%d %H:%M:%S"` 解析，解析失败落进 `except ValueError: return True`，
导致每台主机每一轮都被判定为到期 —— 调度器从「按 interval」退化成「每 tick 全扫」。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend import scheduler, store


def _utc(seconds_ago: int) -> str:
    moment = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _cfg(interval: int = 300, enabled: int = 1) -> dict:
    return {"interval": interval, "enabled": enabled}


def test_just_scanned_host_is_not_due() -> None:
    """刚扫完的主机不能立刻再扫 —— 这是 P0 的核心断言。"""
    assert scheduler._due({}, _cfg(), store.now()) is False


def test_recent_utc_timestamp_within_interval() -> None:
    assert scheduler._due({}, _cfg(300), _utc(120)) is False


def test_utc_timestamp_past_interval() -> None:
    assert scheduler._due({}, _cfg(300), _utc(600)) is True


@pytest.mark.parametrize(("elapsed", "expected"), [(299, False), (301, True)])
def test_interval_boundary(elapsed: int, expected: bool) -> None:
    assert scheduler._due({}, _cfg(300), _utc(elapsed)) is expected


def test_disabled_host_never_due() -> None:
    assert scheduler._due({}, _cfg(300, enabled=0), _utc(99999)) is False


def test_missing_last_scan_is_due() -> None:
    assert scheduler._due({}, _cfg(), None) is True
    assert scheduler._due({}, _cfg(), "") is True


def test_garbage_timestamp_does_not_raise_and_is_due() -> None:
    """坏值不能抛异常打断整轮 tick；按保守策略视为到期。"""
    assert scheduler._due({}, _cfg(), "not-a-timestamp") is True


def test_naive_and_aware_never_mixed() -> None:
    """归一化后必须能与「带时区的 now」直接相减，不能抛 TypeError。"""
    assert scheduler._due({}, _cfg(300), _utc(1000)) is True


def test_auto_scan_switch_pauses_tick_and_reports_status(fresh_db, monkeypatch) -> None:
    """关闭 auto_scan 后，_tick 不应拉取主机列表或触发扫描，status 如实返回暂停状态。"""
    called = False

    def fail_catalog(**kwargs):
        nonlocal called
        called = True
        return []

    monkeypatch.setattr(scheduler.service, "host_catalog", fail_catalog)
    fresh_db.update_settings({"auto_scan": "0", "interval": "900"})
    assert scheduler._tick() == 0
    assert called is False
    st = scheduler.status()
    assert st["enabled"] is False
    assert st["interval"] == 900
    assert st["max_workers"] == 8
