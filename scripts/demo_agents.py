"""演示 Agent 主机种子/清理（开发测试工具：本地虚拟数据，不写入 Zabbix）。

用法（项目根目录）：
    python3 scripts/demo_agents.py seed    # 写入两台不同版本 Agent
    python3 scripts/demo_agents.py list    # 查看当前演示主机
    python3 scripts/demo_agents.py clean   # 删除演示主机及其 svc/历史/状态
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend import store  # noqa: E402

HOSTS = [
    ("demo-agent-01", "demo-agent-01", "演示主机·Agent 01", "10.20.0.11", "6.0.30", 1.2),
    ("demo-agent-02", "demo-agent-02", "演示主机·Agent 02", "10.20.0.12", "6.4.16", 2.4),
]


def seed() -> None:
    for hid, host, name, ip, ver, rt in HOSTS:
        store.save_demo_host(hid, host, name, ip, "demo-agents", "演示·Agent 主机")
        store.upsert_service(hid, "tcp", 10050, "open", "Zabbix Agent", ver, rt, "normal",
                             detail="演示数据", protocol="Zabbix")
    print("seeded:", [h[0] for h in HOSTS])


def clean() -> None:
    for d in store.list_demo_hosts():
        store.remove_demo_host(d["hostid"])
        print("removed:", d["hostid"])


def list_() -> None:
    for d in store.list_demo_hosts():
        svcs = [(s["port"], s["service"], s["version"]) for s in store.list_services(d["hostid"])]
        print(d["hostid"], d["ip"], svcs)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    {"seed": seed, "clean": clean, "list": list_}.get(cmd, list_)()