"""全局配置：Zabbix 连接、数据库位置、探测器默认参数。"""
from __future__ import annotations

import os
from datetime import timedelta, timezone
from pathlib import Path

# 全局统一时区：中国标准时间（UTC+8，固定偏移不依赖系统 tzdata，适合跨发行版离线部署）
CN_TZ = timezone(timedelta(hours=8))

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent


def _load_app_version() -> str:
    """读取版本号：兼容源码根目录与离线单目录安装（<prefix>/app/backend -> <prefix>/VERSION）。"""
    for cand in (PROJECT_DIR / "VERSION", PROJECT_DIR.parent / "VERSION"):
        try:
            if cand.is_file():
                ver = cand.read_text(encoding="utf-8").strip()
                if ver:
                    return ver
        except OSError:
            continue
    return "1.1.0"


APP_VERSION = _load_app_version()

# ---- Zabbix ----
ZABBIX_URL = os.getenv("ZABBIX_URL", "http://localhost/zabbix/api_jsonrpc.php")
ZABBIX_USER = os.getenv("ZABBIX_USER", "Admin")
ZABBIX_PASSWORD = os.getenv("ZABBIX_PASSWORD", "zabbix")
_DEFAULT_ZBX_FRONTEND = ZABBIX_URL.rsplit("/api_jsonrpc.php", 1)[0].rstrip("/") or "http://localhost/zabbix"
ZABBIX_FRONTEND = (os.getenv("ZABBIX_FRONTEND") or _DEFAULT_ZBX_FRONTEND).rstrip("/")
ZBX_SENDER_BIN = os.getenv("ZBX_SENDER_BIN", "/usr/bin/zabbix_sender")
ZBX_SERVER_ADDR = os.getenv("ZBX_SERVER_ADDR", "127.0.0.1")
ZBX_SERVER_PORT = int(os.getenv("ZBX_SERVER_PORT", "10051"))

# ---- 数据库 ----
DATA_DIR = Path(os.getenv("PORTAL_DATA_DIR", "/var/lib/zabbix-portal"))
DB_PATH = Path(os.getenv("PORTAL_DB", str(DATA_DIR / "portal.db")))

# ---- 服务 ----
HOST = os.getenv("PORTAL_HOST", "127.0.0.1")
PORT = int(os.getenv("PORTAL_PORT", "8080"))

# ---- 写接口鉴权 ----
# PORTAL_TOKEN=统一令牌（对应操作人 admin）
# PORTAL_TOKENS="tokenA:alice,tokenB:bob" 可做多人与审计归属
PORTAL_TOKEN = os.getenv("PORTAL_TOKEN", "").strip()
PORTAL_TOKENS = os.getenv("PORTAL_TOKENS", "").strip()
CORS_ORIGINS = [
    o.strip() for o in os.getenv(
        "PORTAL_CORS", "http://localhost:8080,http://127.0.0.1:8080"
    ).split(",") if o.strip()
]


def token_user(token: str | None) -> str | None:
    """令牌 → 操作人；未配置或令牌不匹配返回 None。"""
    if not token:
        return None
    if PORTAL_TOKENS:
        for pair in PORTAL_TOKENS.split(","):
            name, _, value = pair.partition(":")
            if value.strip() and value.strip() == token:
                return name.strip() or "admin"
    if PORTAL_TOKEN and token == PORTAL_TOKEN:
        return "admin"
    return None

# ---- 默认参数（可被页面配置覆盖）----
# 默认使用精选常用业务端口清单，避免连续扫 1-1024 触发客户侧 IDS/云安全告警；
# UDP 探测仅针对具备明确协议探针的端口（53/123/161/1900/5353）。
DEFAULT_PORT_SPEC = (
    "21,22,25,53,80,110,123,143,161,389,443,445,465,587,636,993,995,"
    "1433,1521,2049,2181,3000,3306,3389,5000,5432,5672,6379,6443,7001,"
    "8000,8009,8080,8081,8086,8443,8888,9000,9090,9092,9200,10050,10051,11211,15672,27017"
)

# 旧版出厂默认系统端口（曾误包含 MySQL/PG/Mongo 等数据库），仅用于老库无损自动升级判断
LEGACY_DEFAULT_SYSTEM_PORTS = (
    "21,22,23,25,53,110,111,123,135,137,138,139,161,162,389,445,514,636,993,995,"
    "1433,1521,2049,3306,3389,5432,5900,5985,5986,10050,10051,11211,27017"
)
# 纯净系统/远程管理/基础监控端口（不含数据库、缓存与业务应用端口）
DEFAULT_SYSTEM_PORTS = (
    "22,23,53,111,123,135,137,138,139,161,162,445,514,2049,3389,5900,5985,5986,10050,10051"
)

DEFAULT_SETTINGS = {
    "port_spec": DEFAULT_PORT_SPEC,
    "auto_scan": "1",               # 后台定时扫描总开关（1=开启 0=暂停，不影响手动扫描）
    "auto_enroll": "0",             # 已纳管主机组在 Zabbix 新增主机时自动纳管并开扫（默认 0 手动勾选）
    "interval": "300",              # 后台定时扫描间隔（秒）
    "protos": "tcp,udp",            # 探测协议（整机扫描 UDP 仅探测具备协议探针的端口）
    "exclude_system": "0",          # 是否排除系统端口
    "sshd_mode": "separate",        # separate | system | hidden
    "system_ports": DEFAULT_SYSTEM_PORTS,
    "alert_duration": "300",        # 端口失联判定时长（秒）
    "alert_severity": "4",          # 0-5，Zabbix 告警级别
    "warn_rt": "800",               # 响应延迟告警阈值（毫秒）
    "blacklist": "",                # 端口黑名单，逗号/范围
    "whitelist": "",                # 端口白名单，优先于黑名单
    "auto_refresh": "1",
    "refresh_interval": "30",
    "scan_mode": "gentle",          # standard | gentle
    "collect_mode": "hybrid",       # hybrid(自动混合) | radar(仅Service Radar) | zabbix(仅Zabbix模板零发包)
    "scan_concurrency": "48",       # 单机并发连接数
    "agent_enrich": "0",            # 可选增强：1=读取 biz.ports.info 补进程/包版本；默认纯扫描
    "zabbix_port_items": "0",       # 兼容旧告警：1=继续创建/回写端口 trapper 项；默认 0 仅用 Zabbix 主机清单
    "actor": "admin",
}

SEVERITY_LABELS = {
    0: "未分类",
    1: "信息",
    2: "警告",
    3: "一般严重",
    4: "严重",
    5: "灾难",
}

# 常见端口 -> 服务名（用于端口号初判，实际以指纹为准）
PORT_SERVICE_HINTS = {
    21: ("FTP", "tcp"), 22: ("SSH", "tcp"), 23: ("Telnet", "tcp"), 25: ("SMTP", "tcp"),
    53: ("DNS", "both"), 67: ("DHCP", "udp"), 69: ("TFTP", "udp"), 80: ("HTTP", "tcp"),
    110: ("POP3", "tcp"), 111: ("RPCbind", "both"), 123: ("NTP", "udp"), 135: ("MS-RPC", "tcp"),
    137: ("NetBIOS-NS", "udp"), 138: ("NetBIOS-DGM", "udp"), 139: ("NetBIOS-SSN", "tcp"),
    143: ("IMAP", "tcp"), 161: ("SNMP", "udp"), 162: ("SNMP-Trap", "udp"),
    389: ("LDAP", "tcp"), 443: ("HTTPS", "tcp"), 445: ("SMB", "tcp"),
    465: ("SMTPS", "tcp"), 514: ("Syslog", "udp"), 587: ("SMTP-Submission", "tcp"),
    631: ("IPP", "tcp"), 636: ("LDAPS", "tcp"), 873: ("Rsync", "tcp"),
    993: ("IMAPS", "tcp"), 995: ("POP3S", "tcp"), 1080: ("SOCKS", "tcp"),
    1433: ("SQL Server", "tcp"), 1521: ("Oracle", "tcp"), 1723: ("PPTP", "tcp"),
    1900: ("SSDP", "udp"), 2049: ("NFS", "tcp"), 2181: ("ZooKeeper", "tcp"),
    2375: ("Docker API", "tcp"), 2379: ("etcd", "tcp"), 2380: ("etcd Peer", "tcp"),
    2888: ("ZooKeeper Peer", "tcp"), 3000: ("Grafana/Node", "tcp"), 3128: ("Squid", "tcp"),
    3306: ("MySQL", "tcp"), 33060: ("MySQL-X", "tcp"), 33061: ("MySQL Group Replication", "tcp"),
    3389: ("RDP", "tcp"), 3888: ("ZooKeeper Election", "tcp"),
    4369: ("Erlang EPMD", "tcp"), 5000: ("HTTP-Alt", "tcp"), 5432: ("PostgreSQL", "tcp"),
    5601: ("Kibana", "tcp"), 5672: ("RabbitMQ", "tcp"), 5900: ("VNC", "tcp"),
    5984: ("CouchDB", "tcp"), 6379: ("Redis", "tcp"), 6443: ("K8s API", "tcp"),
    7001: ("WebLogic", "tcp"), 8000: ("HTTP-Alt", "tcp"), 8005: ("Tomcat Shutdown", "tcp"),
    8009: ("Tomcat AJP", "tcp"), 8080: ("HTTP-Alt", "tcp"), 8081: ("HTTP-Alt", "tcp"),
    8086: ("InfluxDB", "tcp"), 8443: ("HTTPS-Alt", "tcp"), 8888: ("HTTP-Alt", "tcp"),
    9000: ("MinIO/Portainer", "tcp"), 9001: ("MinIO Console", "tcp"),
    902: ("VMware Auth Daemon", "tcp"), 912: ("VMware Auth Daemon", "tcp"),
    9090: ("Prometheus", "tcp"), 9092: ("Kafka", "tcp"), 9093: ("Kafka Controller", "tcp"),
    9200: ("Elasticsearch", "tcp"), 9300: ("Elasticsearch-Transport", "tcp"),
    10050: ("Zabbix Agent", "tcp"), 10051: ("Zabbix Server", "tcp"),
    11211: ("Memcached", "tcp"), 11434: ("Ollama", "tcp"), 15672: ("RabbitMQ Mgmt", "tcp"),
    16379: ("Redis Cluster", "tcp"), 25672: ("RabbitMQ Cluster", "tcp"),
    26379: ("Redis Sentinel", "tcp"), 27017: ("MongoDB", "tcp"), 5353: ("mDNS", "udp"),
}

# 服务附属/伴生端口规则（按 TCP 端口号匹配；不加入黑名单，而是归入独立「服务附属端口」分组）
# require_parent=True 表示该端口号本身较通用，仅当同机存在对应主服务时才判定为附属端口。
COMPANION_PORTS: dict[int, dict[str, object]] = {
    33060: {
        "name": "MySQL-X",
        "parent_service": "MySQL",
        "parent_ports": (3306,),
        "parent_keywords": ("mysql", "mariadb"),
        "desc": "MySQL 8.0 X Protocol 插件端口",
        "require_parent": False,
    },
    33061: {
        "name": "MySQL Group Replication",
        "parent_service": "MySQL",
        "parent_ports": (3306,),
        "parent_keywords": ("mysql", "mariadb"),
        "desc": "MySQL 组复制集群通信端口",
        "require_parent": False,
    },
    9300: {
        "name": "Elasticsearch-Transport",
        "parent_service": "Elasticsearch",
        "parent_ports": (9200,),
        "parent_keywords": ("elasticsearch",),
        "desc": "Elasticsearch 节点间集群通信端口",
        "require_parent": False,
    },
    16379: {
        "name": "Redis Cluster",
        "parent_service": "Redis",
        "parent_ports": (6379,),
        "parent_keywords": ("redis",),
        "desc": "Redis 集群总线端口",
        "require_parent": False,
    },
    26379: {
        "name": "Redis Sentinel",
        "parent_service": "Redis",
        "parent_ports": (6379,),
        "parent_keywords": ("redis",),
        "desc": "Redis 哨兵高可用控制端口",
        "require_parent": False,
    },
    15672: {
        "name": "RabbitMQ Mgmt",
        "parent_service": "RabbitMQ",
        "parent_ports": (5672,),
        "parent_keywords": ("rabbitmq", "amqp"),
        "desc": "RabbitMQ Web 管理控制台",
        "require_parent": False,
    },
    25672: {
        "name": "RabbitMQ Cluster",
        "parent_service": "RabbitMQ",
        "parent_ports": (5672,),
        "parent_keywords": ("rabbitmq", "amqp"),
        "desc": "RabbitMQ 节点间分布式通信端口",
        "require_parent": False,
    },
    4369: {
        "name": "Erlang EPMD",
        "parent_service": "RabbitMQ",
        "parent_ports": (5672,),
        "parent_keywords": ("rabbitmq", "amqp", "couchdb"),
        "desc": "Erlang 节点端口映射进程",
        "require_parent": False,
    },
    2888: {
        "name": "ZooKeeper Peer",
        "parent_service": "ZooKeeper",
        "parent_ports": (2181,),
        "parent_keywords": ("zookeeper",),
        "desc": "ZooKeeper 集群节点同步端口",
        "require_parent": False,
    },
    3888: {
        "name": "ZooKeeper Election",
        "parent_service": "ZooKeeper",
        "parent_ports": (2181,),
        "parent_keywords": ("zookeeper",),
        "desc": "ZooKeeper 集群主节点选举端口",
        "require_parent": False,
    },
    8009: {
        "name": "Tomcat AJP",
        "parent_service": "Tomcat",
        "parent_ports": (8080, 8443),
        "parent_keywords": ("tomcat", "coyote", "jetty"),
        "desc": "Tomcat AJP 内部连接器端口",
        "require_parent": False,
    },
    2380: {
        "name": "etcd Peer",
        "parent_service": "etcd",
        "parent_ports": (2379,),
        "parent_keywords": ("etcd",),
        "desc": "etcd 集群节点间通信端口",
        "require_parent": False,
    },
    9093: {
        "name": "Kafka Controller",
        "parent_service": "Kafka",
        "parent_ports": (9092,),
        "parent_keywords": ("kafka",),
        "desc": "Kafka KRaft 控制器通信端口",
        "require_parent": True,
    },
    8005: {
        "name": "Tomcat Shutdown",
        "parent_service": "Tomcat",
        "parent_ports": (8080, 8443),
        "parent_keywords": ("tomcat", "coyote"),
        "desc": "Tomcat 本机关闭控制端口",
        "require_parent": True,
    },
    9001: {
        "name": "MinIO Console",
        "parent_service": "MinIO",
        "parent_ports": (9000,),
        "parent_keywords": ("minio",),
        "desc": "MinIO Web 管理控制台",
        "require_parent": True,
    },
}
