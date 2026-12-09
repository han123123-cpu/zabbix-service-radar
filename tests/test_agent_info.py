"""Agent 端口信息解析与合并的回归测试。"""
from __future__ import annotations

from backend import scanner, service


def test_normalize_agent_payload_accepts_ports_and_bare_list() -> None:
    payload = {
        "ports": [
            {"proto": "tcp", "port": 22, "process": "sshd", "version": "9.6"},
            {"proto": "udp", "port": 161, "process": "snmpd"},
            {"proto": "sctp", "port": 3868, "process": "ignore"},
            {"proto": "tcp", "port": 0, "process": "ignore"},
        ]
    }
    parsed = scanner._normalize_agent_payload(payload)
    assert parsed[("tcp", 22)]["process"] == "sshd"
    assert parsed[("udp", 161)]["process"] == "snmpd"
    assert ("sctp", 3868) not in parsed
    assert ("tcp", 0) not in parsed

    bare = scanner._normalize_agent_payload([
        {"protocol": "TCP", "local_port": "8080", "process": "uvicorn"},
    ])
    assert bare[("tcp", 8080)]["process"] == "uvicorn"


def test_normalize_agent_payload_returns_empty_for_bad_input() -> None:
    assert scanner._normalize_agent_payload("not-json") == {}
    assert scanner._normalize_agent_payload({"ports": "bad"}) == {}
    assert scanner._normalize_agent_payload(None) == {}


def test_merge_agent_replaces_generic_service_and_keeps_fingerprint_product() -> None:
    services = [
        {"proto": "tcp", "port": 8080, "state": "open", "service": "HTTP-Alt", "version": ""},
        {"proto": "tcp", "port": 80, "state": "open", "service": "nginx", "version": "1.24"},
        {"proto": "tcp", "port": 443, "state": "closed", "service": "HTTPS", "version": ""},
    ]
    agent_ports = {
        ("tcp", 8080): {
            "process": "uvicorn", "service": "uvicorn",
            "package": "", "version": "", "version_source": "",
        },
        ("tcp", 80): {
            "process": "nginx", "service": "nginx",
            "package": "nginx-core", "version": "1.24.0-2ubuntu7",
            "version_source": "dpkg",
        },
        ("tcp", 443): {
            "process": "nginx", "service": "nginx",
            "package": "nginx-core", "version": "1.24.0-2ubuntu7",
            "version_source": "dpkg",
        },
    }
    scanner._merge_agent_services(services, agent_ports)

    assert services[0]["service"] == "uvicorn"
    assert services[0]["agent"]["process"] == "uvicorn"
    assert services[1]["service"] == "nginx"
    assert services[1]["version"] == "1.24.0-2ubuntu7"
    assert services[1]["version_source"] == "dpkg"
    assert "nginx-core" in services[1]["detail"]
    # 已关闭的端口不合并 Agent 信息
    assert "agent" not in services[2]


def test_merge_agent_does_not_override_existing_agent_block() -> None:
    services = [{
        "proto": "tcp", "port": 10050, "state": "open",
        "service": "Zabbix Agent", "version": "7.0.32",
        "agent": {"version": "7.0.32", "uname": "Linux"},
    }]
    scanner._merge_agent_services(
        services,
        {("tcp", 10050): {"process": "zabbix_agentd", "version": "1:7.0.32"}},
    )
    assert services[0]["version"] == "7.0.32"
    assert services[0]["agent"]["uname"] == "Linux"


def test_zabbix_port_items_switch_is_off_by_default() -> None:
    assert service._zabbix_port_items_enabled({}) is False
    assert service._zabbix_port_items_enabled({"zabbix_port_items": "0"}) is False
    assert service._zabbix_port_items_enabled({"zabbix_port_items": "1"}) is True


def test_agent_enrich_switch_is_off_by_default() -> None:
    assert service._agent_enrich_enabled({}) is False
    assert service._agent_enrich_enabled({"agent_enrich": "0"}) is False
    assert service._agent_enrich_enabled({"agent_enrich": "1"}) is True
