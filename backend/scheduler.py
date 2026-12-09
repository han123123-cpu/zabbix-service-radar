"""后台调度：按主机/主机组配置的周期自动扫描（全部在服务端完成）。"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import config, service, store

_stop = threading.Event()
_running: set[str] = set()
_lock = threading.Lock()
_thread: threading.Thread | None = None
MAX_HOST_WORKERS = 8
_pool = ThreadPoolExecutor(max_workers=MAX_HOST_WORKERS, thread_name_prefix="scan")

# 调度心跳：供 /api/scheduler/status 展示，线程异常不再静默死亡。
_heartbeat = {"last_tick": None, "last_success": None, "error_streak": 0, "last_error": ""}


def _auto_scan_enabled() -> bool:
    settings = store.get_settings()
    return str(settings.get("auto_scan", "1")).strip() == "1"


def status() -> dict:
    settings = store.get_settings()
    return {
        **_heartbeat,
        "alive": bool(_thread and _thread.is_alive()),
        "enabled": _auto_scan_enabled(),
        "interval": _safe_interval(settings),
        "max_workers": MAX_HOST_WORKERS,
        "running": sorted(_running),
    }


def _safe_interval(cfg: dict) -> int:
    """兼容历史脏数据：非法周期回退 300，并保证不低于 60 秒。"""
    try:
        interval = int(cfg.get("interval", 300) or 300)
    except (TypeError, ValueError):
        return 300
    return max(60, interval)


def _parse_ts(value: str | None) -> datetime | None:
    """把库里两种历史格式统一成 aware datetime；无法解析返回 None。

    新格式 ``2026-12-08T10:50:00+08:00``（中国时区）或兼容旧 ``...Z``（UTC）
    旧格式 ``2026-12-03 09:19:27``（本地时间，按中国时区解释）
    """
    if not value:
        return None
    text = str(value).strip()
    try:
        if text.endswith("Z"):
            return datetime.fromisoformat(text[:-1] + "+00:00")
        if "T" in text:
            parsed = datetime.fromisoformat(text)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=config.CN_TZ)
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=config.CN_TZ)
    except ValueError:
        return None


def _due(host: dict, cfg: dict, last_scan: str | None) -> bool:
    if not cfg.get("enabled", 1):
        return False
    interval = _safe_interval(cfg)
    if not last_scan:
        return True
    last = _parse_ts(last_scan)
    if last is None:
        return True
    # 两边都必须是 aware：naive 与 aware 相减会抛 TypeError
    return (datetime.now(config.CN_TZ) - last).total_seconds() >= interval


def _tick():
    if not _auto_scan_enabled():
        return 0
    # 若开启了「自动纳管新增主机」，在每轮巡检最先同步新主机，本轮即可立即进入扫描
    try:
        service.sync_auto_enroll(actor="scheduler")
    except Exception:  # noqa: BLE001
        pass
    hosts = service.host_catalog(force=True)
    states = store.host_states()
    tick_errors = 0
    for host in hosts:
        if not host["managed"]:
            continue  # 未纳管主机不自动探测，需在页面显式纳管
        if host["hostid"] in _running:
            continue
        # 单台主机的配置异常只跳过该台，不拖垮整轮调度。
        try:
            groupids = [g["groupid"] for g in host["groups"]]
            cfg = store.effective_cfg(host["hostid"], groupids)
            due = _due(host, cfg, states.get(host["hostid"], {}).get("last_scan"))
        except Exception as exc:  # noqa: BLE001
            tick_errors += 1
            _heartbeat["last_error"] = f"{host.get('name', host['hostid'])}: {exc}"
            continue
        if not due:
            continue
        with _lock:
            _running.add(host["hostid"])

        def job(hostid=host["hostid"]):
            try:
                service.run_scan(hostid, "scheduler", "auto")
            except Exception:  # noqa: BLE001
                pass
            finally:
                with _lock:
                    _running.discard(hostid)

        _pool.submit(job)
    return tick_errors


def _loop():
    while not _stop.is_set():
        delay = 20
        now = datetime.now(config.CN_TZ).isoformat(timespec="seconds")
        try:
            tick_errors = _tick()
            _heartbeat["last_tick"] = now
            if tick_errors:
                _heartbeat["error_streak"] += 1
            else:
                _heartbeat["last_success"] = now
                _heartbeat["error_streak"] = 0
                _heartbeat["last_error"] = ""
        except Exception as exc:  # noqa: BLE001
            # 任何异常都不允许调度线程静默退出：记录心跳并指数退避。
            _heartbeat["last_tick"] = now
            _heartbeat["error_streak"] += 1
            _heartbeat["last_error"] = str(exc)
        if _heartbeat["error_streak"]:
            delay = min(300, 20 * (2 ** min(_heartbeat["error_streak"], 4)))
        _stop.wait(delay)


def start():
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="scan-scheduler", daemon=True)
    _thread.start()


def stop():
    _stop.set()
    if _thread:
        _thread.join(timeout=3)
