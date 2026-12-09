"""服务附属/伴生端口识别、主服务关联与 MySQL-X 指纹测试。"""
from __future__ import annotations

import asyncio
from unittest.mock import patch

from backend import config, scanner, service, store


class _DummyReader:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    async def read(self, _n: int = -1) -> bytes:
        data, self._payload = self._payload, b""
        return data


class _DummyWriter:
    def write(self, _data: bytes) -> None:
        pass

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def test_mysqlx_banner_detection_and_nonstandard_port() -> None:
    notice = b"\x05\x00\x00\x00\x0b\x08\x05\x1a\x00"
    assert scanner._is_mysqlx_banner(notice) is True
    assert scanner._is_mysqlx_banner(b"SSH-2.0-OpenSSH_9.6") is False

    fp = asyncio.run(
        scanner._fingerprint_tcp_stream("127.0.0.1", 33069, _DummyReader(notice), _DummyWriter(), 1.0)
    )
    assert fp["service"] == "MySQL-X"
    assert fp["protocol"] == "MySQL-X"
    assert fp["version"] == ""
    assert "X Protocol" in fp["detail"]


def test_companion_meta_links_same_host_parent_and_version() -> None:
    host_services = [
        {"proto": "tcp", "port": 3306, "service": "MySQL", "protocol": "MySQL", "version": "8.0.46-0ubuntu0.24.04.5"},
        {"proto": "tcp", "port": 33060, "service": "MySQL-X", "protocol": "MySQL-X", "version": ""},
        {"proto": "tcp", "port": 10051, "service": "Zabbix Server", "protocol": "Zabbix", "version": ""},
    ]
    comp = service._companion_meta(host_services[1], host_services)
    assert comp["is_companion"] is True
    assert comp["companion_parent"] == "MySQL"
    assert comp["companion_parent_port"] == 3306
    assert comp["companion_parent_present"] is True
    assert comp["companion_parent_version"] == "8.0.46-0ubuntu0.24.04.5"
    assert "X Protocol" in comp["companion_desc"]

    # Zabbix Server 10051 是主服务本身，不应误判为附属端口
    zbx_comp = service._companion_meta(host_services[2], host_services)
    assert zbx_comp["is_companion"] is False


def test_companion_meta_matches_nonstandard_parent_and_nonstandard_mysqlx() -> None:
    host_services = [
        {"proto": "tcp", "port": 13306, "service": "MariaDB", "protocol": "MySQL", "version": "10.11.6"},
        {"proto": "tcp", "port": 33069, "service": "MySQL-X", "protocol": "MySQL-X", "version": ""},
    ]
    comp = service._companion_meta(host_services[1], host_services)
    assert comp["is_companion"] is True
    assert comp["companion_parent"] == "MariaDB"
    assert comp["companion_parent_port"] == 13306
    assert comp["companion_parent_present"] is True
    assert comp["companion_parent_version"] == "10.11.6"


def test_companion_require_parent_guards_generic_ports() -> None:
    # 9001 单独出现时不误判为附属
    alone = [{"proto": "tcp", "port": 9001, "service": "未知服务", "protocol": "TCP", "version": ""}]
    assert service._companion_meta(alone[0], alone)["is_companion"] is False

    # 同机存在 9000 MinIO 时 9001 归为附属
    with_minio = [
        {"proto": "tcp", "port": 9000, "service": "MinIO", "protocol": "HTTP/1.1", "version": "RELEASE.2024"},
        {"proto": "tcp", "port": 9001, "service": "MinIO Console", "protocol": "HTTP/1.1", "version": ""},
    ]
    comp = service._companion_meta(with_minio[1], with_minio)
    assert comp["is_companion"] is True
    assert comp["companion_parent"] == "MinIO"
    assert comp["companion_parent_port"] == 9000
    assert comp["companion_parent_present"] is True


def test_host_detail_and_search_expose_companion_fields(fresh_db) -> None:
    fresh_db.upsert_service("10084", "tcp", 3306, "open", "MySQL", "8.0.46", 0.2, "normal", "", protocol="MySQL")
    fresh_db.upsert_service("10084", "tcp", 33060, "open", "MySQL-X", "", 0.2, "normal", "", protocol="MySQL-X")
    fresh_db.upsert_service("10084", "tcp", 80, "open", "Apache httpd", "2.4.58", 0.4, "normal", "", protocol="HTTP/1.1")

    fake_host = {
        "hostid": "10084",
        "name": "Zabbix server",
        "host": "Zabbix server",
        "ip": "127.0.0.1",
        "groups": [{"groupid": "4", "name": "Zabbix servers"}],
        "managed": True,
        "agent": {"code": "online", "label": "在线"},
        "last_scan": 1700000000,
        "reachable": True,
    }
    with patch.object(service, "host_catalog", return_value=[fake_host]), patch.object(service, "problem_map", return_value={}):
        detail = service.host_detail("10084")
        assert detail is not None
        assert detail["counts"]["companion"] == 1
        by_port = {int(s["port"]): s for s in detail["services"]}
        assert by_port[33060]["is_companion"] is True
        assert by_port[33060]["is_system"] is False
        assert by_port[33060]["companion_parent"] == "MySQL"
        assert by_port[33060]["companion_parent_port"] == 3306
        assert by_port[33060]["companion_parent_version"] == "8.0.46"
        assert by_port[3306]["is_companion"] is False

        search = service.service_search(q="33060")
        assert search["matched"] == 1
        assert search["rows"][0]["is_companion"] is True
        assert search["rows"][0]["companion_parent"] == "MySQL"
