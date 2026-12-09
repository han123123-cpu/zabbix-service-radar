"""端口解析与过滤。

这层是「配置写得对不对」到「实际扫哪些端口」的唯一通道，
所有错误都是静默的：解析不出来就是少扫，判错了就是多扫，页面上都看不出来。
"""
from __future__ import annotations

import pytest

from backend.scanner import parse_ports
from backend.service import _filter_ports


def test_basic_forms() -> None:
    assert parse_ports("80") == [80]
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("8080-8082,22") == [22, 8080, 8081, 8082]


def test_dedup_and_sort() -> None:
    assert parse_ports("443,80,443,80-82") == [80, 81, 82, 443]


def test_reversed_range_is_normalised() -> None:
    """80-1 与 1-80 等价，不能整段丢弃。"""
    assert parse_ports("80-1") == list(range(1, 81))


def test_out_of_range_single_port_dropped() -> None:
    assert parse_ports("0") == []
    assert parse_ports("65536") == []
    assert parse_ports("80,0,70000,443") == [80, 443]


def test_out_of_range_in_range_is_clamped() -> None:
    ports = parse_ports("65530-70000")
    assert ports[0] == 65530
    assert ports[-1] == 65535


def test_invalid_tokens_do_not_poison_neighbours() -> None:
    assert parse_ports("80,abc,443") == [80, 443]
    assert parse_ports("80,abc-443,22") == [22, 80]
    assert parse_ports("80,,,443") == [80, 443]


def test_empty_input() -> None:
    assert parse_ports("") == []
    assert parse_ports("   ") == []
    assert parse_ports(None) == []


def test_supported_separators() -> None:
    assert parse_ports("80;443") == [80, 443]
    assert parse_ports("80 443") == [80, 443]
    assert parse_ports("80\t443\n22") == [22, 80, 443]


def test_fullwidth_comma_is_accepted() -> None:
    assert parse_ports("80，443") == [80, 443]


# ---------------------------------------------------------------- 过滤与截断


def test_whitelist_is_union_not_replacement() -> None:
    actual, total = _filter_ports("80,443", "22", "")
    assert actual == [22, 80, 443]
    assert total == 3


def test_blacklist_wins_over_range_and_whitelist() -> None:
    actual, total = _filter_ports("1-10", "5", "5,6")
    assert 5 not in actual
    assert 6 not in actual
    assert total == 8  # 10 - 2


def test_blacklist_range() -> None:
    actual, _ = _filter_ports("1-10", "", "8-10")
    assert actual == list(range(1, 8))


def test_empty_spec_with_whitelist_still_scans_whitelist() -> None:
    actual, total = _filter_ports("", "22,8080", "")
    assert actual == [22, 8080]
    assert total == 2


def test_blacklist_emptying_everything_falls_back_to_whitelist() -> None:
    """Base 被黑名单清空时回退白名单，避免产生 0 端口的空扫描。"""
    actual, total = _filter_ports("80", "22", "80,22")
    assert actual == [22]
    assert total == 1


def test_truncation_reports_true_total() -> None:
    actual, total = _filter_ports("1-8001", "", "")
    assert len(actual) == 8000
    assert total == 8001  # total 是「过滤后应扫的总数」，用于如实提示截断
