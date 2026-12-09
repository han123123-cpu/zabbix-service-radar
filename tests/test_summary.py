"""顶部 KPI 汇总口径：同一主机跨组只算一次。"""
from __future__ import annotations

from backend.api import _summary


def _metric(open_=0, abnormal=0, unreachable=0, warning=0, alert=False):
    return {"open": open_, "abnormal": abnormal, "unreachable": unreachable,
            "warning": warning, "alert": alert}


def test_host_and_service_totals_are_deduplicated() -> None:
    groups = [
        {"host_total": 2, "host_alert": 1, "service_total": 3, "service_abnormal": 0,
         "service_unreachable": 0, "service_warning": 0,
         "host_metrics": {"h1": _metric(open_=2), "h2": _metric(open_=1, alert=True)}},
        {"host_total": 2, "host_alert": 1, "service_total": 2, "service_abnormal": 0,
         "service_unreachable": 0, "service_warning": 0,
         "host_metrics": {"h2": _metric(open_=1, alert=True), "h3": _metric(open_=1)}},
    ]
    summary = _summary(groups)
    assert summary["group_total"] == 2
    assert summary["host_total"] == 3          # h1/h2/h3，不是 4
    assert summary["host_alert"] == 1          # h2 只算一次
    assert summary["service_total"] == 4       # 2+1+1，不是 5


def test_fallback_without_host_metrics() -> None:
    groups = [{"host_total": 2, "host_alert": 1, "service_total": 3, "service_abnormal": 1,
               "service_unreachable": 0, "service_warning": 0}]
    assert _summary(groups)["host_total"] == 2
