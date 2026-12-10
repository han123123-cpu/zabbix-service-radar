"""配置字段统一校验：先校验、后落库；任何字段非法则整体拒绝。

规则与前端输入约束保持一致；调度器依赖的字段（interval 等）在这里
兜底，避免非法值落库后拖垮自动调度或让扫描范围意外清空。
"""
from __future__ import annotations

import re

from . import scanner


class ConfigError(ValueError):
    """配置校验失败；API 层转成 400。"""


INT_RANGES = {
    "interval": (60, 86400, "扫描周期（秒）"),
    "refresh_interval": (5, 3600, "页面刷新间隔（秒）"),
    "scan_concurrency": (1, 256, "单机并发连接数"),
    "warn_rt": (0, 60000, "延迟告警阈值（毫秒）"),
    "alert_duration": (60, 86400, "失联判定时长（秒）"),
    "alert_severity": (0, 5, "告警级别"),
}
BOOL_FIELDS = {"exclude_system", "enabled", "auto_scan", "auto_enroll", "auto_refresh", "agent_enrich", "zabbix_port_items"}
ENUM_FIELDS = {
    "sshd_mode": ({"separate", "system", "hidden"}, "SSHD 展示方式"),
    "scan_mode": ({"standard", "gentle"}, "扫描模式"),
    "collect_mode": ({"hybrid", "radar", "zabbix"}, "采集策略"),
}
PORT_FIELDS = {"port_spec", "blacklist", "whitelist", "system_ports"}
# 黑名单/白名单允许留空表示不启用；扫描范围与系统端口清单必须非空。
EMPTY_ALLOWED_PORTS = {"blacklist", "whitelist"}

_TOKEN_RE = re.compile(r"^\d+(?:-\d+)?$")
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*$")


def _validate_ports(key: str, text: str, errors: list[str]) -> None:
    normalized = text.replace("，", ",").replace("；", ";").replace("、", ",")
    tokens = [t for t in re.split(r"[,;\s]+", normalized) if t]
    if not tokens:
        if key not in EMPTY_ALLOWED_PORTS:
            errors.append("端口范围不能为空")
        return
    for token in tokens:
        if not _TOKEN_RE.match(token):
            errors.append(f"端口条目“{token}”格式不正确，应为端口或 起-止 范围")
            continue
        parts = [int(p) for p in token.split("-")]
        if any(p < 1 or p > 65535 for p in parts):
            errors.append(f"端口条目“{token}”超出 1–65535")
        elif len(parts) == 2 and parts[0] > parts[1]:
            errors.append(f"端口范围“{token}”起点大于终点")
    if not errors and not scanner.parse_ports(text):
        errors.append("端口范围没有解析出任何有效端口")


def validate_patch(patch: dict, *, context: str = "配置") -> dict:
    """返回清洗后的补丁；任何字段非法抛 ConfigError，调用方不得部分落库。"""
    errors: list[str] = []
    cleaned: dict = {}
    for key, value in patch.items():
        if value is None:
            if key == "collect_mode" and context != "全局配置":
                cleaned[key] = None
            continue
        if key in INT_RANGES:
            lo, hi, label = INT_RANGES[key]
            try:
                iv = int(str(value).strip())
            except (TypeError, ValueError):
                errors.append(f"{label}必须是整数")
                continue
            if not lo <= iv <= hi:
                errors.append(f"{label}必须在 {lo}–{hi} 之间")
                continue
            cleaned[key] = iv
        elif key in BOOL_FIELDS:
            sv = str(value).strip().lower()
            if sv in ("1", "true", "yes", "on"):
                cleaned[key] = 1
            elif sv in ("0", "false", "no", "off"):
                cleaned[key] = 0
            else:
                errors.append(f"{key} 只能是开/关")
        elif key == "protos":
            parts = [p.strip().lower() for p in str(value).split(",") if p.strip()]
            if not parts or set(parts) - {"tcp", "udp"}:
                errors.append("探测协议只支持 tcp/udp，且不能为空")
            else:
                cleaned[key] = ",".join(dict.fromkeys(parts))
        elif key in ENUM_FIELDS:
            allowed, label = ENUM_FIELDS[key]
            sv = str(value).strip()
            if key == "collect_mode" and sv == "" and context != "全局配置":
                cleaned[key] = None
            elif sv not in allowed:
                errors.append(f"{label}取值不正确")
            else:
                cleaned[key] = sv
        elif key in PORT_FIELDS:
            text = str(value).strip()
            before = len(errors)
            _validate_ports(key, text, errors)
            if len(errors) == before:
                cleaned[key] = text
        elif key == "ip":
            text = str(value).strip()
            if text and not (_IP_RE.match(text) or _HOST_RE.match(text)):
                errors.append("IP/主机名格式不正确")
            elif _IP_RE.match(text) and any(int(p) > 255 for p in text.split(".")):
                errors.append("IP 地址段超出 0–255")
            else:
                cleaned[key] = text
        else:
            cleaned[key] = value
    if errors:
        raise ConfigError(f"{context}校验失败：" + "；".join(errors))
    return cleaned
