"""前端跨模块桥接检查。

`views/*` 与 `components/*` 通过 `P()`（即 `window.Portal`）回调 app.js 里的动作，
ESM 的 import/export 检查抓不到这种“全局桥接”。这里把两侧名字对齐，
防止再出现 `P().openBatchAlert is not a function` 这类静默失效。
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JS_ROOT = ROOT / "frontend" / "js"


def _portal_keys() -> set[str]:
    app = (JS_ROOT / "app.js").read_text(encoding="utf-8")
    block = re.search(r"window\.Portal\s*=\s*\{(.*?)\n\};", app, re.S)
    assert block, "window.Portal 定义未找到"
    return {
        part.strip().split(":", 1)[0].strip()
        for part in block.group(1).split(",")
        if part.strip()
    }


def _bridge_calls() -> set[str]:
    calls: set[str] = set()
    for path in JS_ROOT.rglob("*.js"):
        text = path.read_text(encoding="utf-8")
        calls.update(re.findall(r"P\(\)\.([A-Za-z_$][\w$]*)", text))
    return calls


def test_all_portal_bridge_calls_are_registered() -> None:
    missing = _bridge_calls() - _portal_keys()
    assert not missing, f"window.Portal 缺少这些动作: {sorted(missing)}"


def test_modal_helpers_are_imported_where_used() -> None:
    """ES module 里的裸函数不会自动全局可用，使用 askConfirm 必须显式 import。"""
    for path in JS_ROOT.rglob("*.js"):
        if path.name == "modal.js":
            continue  # 定义处
        text = path.read_text(encoding="utf-8")
        if "askConfirm(" not in text:
            continue
        imported = re.search(r"import\s*\{[^}]*\baskConfirm\b[^}]*\}\s*from\s*[\"'][^\"']*modal\.js[\"']", text, re.S)
        assert imported, f"{path.relative_to(ROOT)} 使用了 askConfirm 但没有从 modal.js 导入"


def test_hashchange_closes_drawer_and_modal() -> None:
    """换页时必须收起浮层，否则抽屉会盖住新页面。"""
    app = (JS_ROOT / "app.js").read_text(encoding="utf-8")
    block = re.search(r'window\.addEventListener\("hashchange".*?\n\}\);', app, re.S)
    assert block, "hashchange 监听未找到"
    assert "closeDrawer();" in block.group(0)
    assert "closeModal();" in block.group(0)


def test_side_meta_uses_managed_summary() -> None:
    """侧栏主机数必须与顶部 KPI 同源，不能拿 Zabbix 全量主机数当纳管数。"""
    app = (JS_ROOT / "app.js").read_text(encoding="utf-8")
    assert 'withDemo("/api/summary")' in app
    assert "summary.host_total" in app


def test_unknown_service_hides_transport_protocol_chip() -> None:
    """未知服务的 protocol 是 TCP/UDP 兜底，不应再渲染成应用层协议芯片。"""
    services = (JS_ROOT / "views" / "services.js").read_text(encoding="utf-8")
    assert "const unknownService" in services
    assert "appProto.toUpperCase() !== transport.toUpperCase()" in services
