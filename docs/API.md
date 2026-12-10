# Service Radar REST API 文档

本文档面向外部系统集成（漏洞匹配引擎、CMDB、自动化运维平台），涵盖鉴权规范、核心资产导出接口与全量 REST 端点。

- **当前版本**：`v1.1.0`
- **交互式在线文档**：`http://<服务地址>:8080/docs`（Swagger UI） · `http://<服务地址>:8080/openapi.json`（OpenAPI 3.x）
- **统一时区**：所有接口时间字段均为 **中国标准时间 ISO-8601（`+08:00`）**，例如 `2026-12-08T11:30:00+08:00`。

---

## 一、接入规范

### 1. 鉴权方式

除健康检查 `GET /api/health` 外，**全部 `/api/*` 接口均要求令牌鉴权**：

| 方式 | 写法 | 适用范围 |
| :--- | :--- | :--- |
| **Bearer Header（推荐）** | `Authorization: Bearer <TOKEN>` | 全部读写接口 |
| **自定义 Header** | `X-Portal-Token: <TOKEN>` | 全部读写接口 |
| **URL 查询参数** | `?token=<TOKEN>` | **仅限** `GET /api/inventory/services`（方便浏览器直开；附带 `Cache-Control: no-store` 与 `Referrer-Policy: no-referrer`） |

> 建议在 `conf/portal.env` 中使用 `PORTAL_TOKENS="adminToken:admin,vulnToken:vuln-engine"` 为漏洞匹配系统分配独立令牌，便于审计追踪和单独轮换。

### 2. 常见状态码与错误格式

| HTTP 状态码 | 含义 | 返回示例 |
| :--- | :--- | :--- |
| `200` | 请求成功 | JSON 数据对象 |
| `400` | 业务参数校验失败（如非法时间格式、重复主机名） | `{"detail": "updated_since 时间格式不合法..."}` |
| `401` | 缺少令牌或令牌无效 | `{"detail": "未授权：该接口需要访问令牌"}` |
| `404` | 目标主机 / 主机组 / 服务记录不存在 | `{"detail": "主机不存在"}` |
| `422` | 请求参数类型或取值范围不合法 | FastAPI 标准校验错误 |
| `502` | 上游 Zabbix API 不可达或返回错误 | `{"detail": "Zabbix API ..."}` |

---

## 二、重点接口：漏洞匹配 / CMDB 资产导出

### `GET /api/inventory/services`

返回全网标准化服务与宿主机系统画像（每条记录包含 **IP、端口、服务名、清洗后纯版本、发行版补丁、标准 CPE 2.3、主机 `uname -a`、`/etc/os-release`**），支持全量分页与增量同步。

#### 查询参数

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `only_with_version` | `bool` | 否 | `false` | `true` 时仅返回提取到真实版本号的服务（自动剔除「仅本机监听 / 外部不可达 / TLS 套件名 / SNMP 系统描述」等非版本文案，**推荐漏洞匹配开启**） |
| `state` | `string` | 否 | `open` | `open` 仅返回当前开放端口；`all` 包含已失联端口 |
| `groupids` | `string` | 否 | 空 | 逗号分隔的 Zabbix 主机组 ID（如 `4,42`），空表示全部纳管范围 |
| `discovery` | `string` | 否 | `all` | 按采集来源筛选：`all`（全部）/ `agent_proc`（Agent 直采）/ `zabbix_active`（Zabbix 模板采集）/ `network`（网络探测） |
| `proxy` | `string` | 否 | `all` | 按 Proxy 链路筛选：`all`（全部）/ `direct`（仅 Zabbix Server 直连）/ 指定 Proxy ID 或名称 |
| `updated_since` | `string` | 否 | 空 | ISO-8601 时间戳（同时兼容 `+08:00` 与 `Z`），仅返回 `last_checked >= updated_since` 的记录；URL 中 `+` 号需编码为 `%2B` |
| `limit` | `int` | 否 | `1000` | 单页条数，范围 `1..5000` |
| `offset` | `int` | 否 | `0` | 分页偏移量（`>= 0`），按 `(ip, hostid, proto, port)` 稳定排序 |
| `token` | `string` | 否 | 空 | 仅浏览器直接打开时可放在 URL 中（后端调用推荐走 `Authorization` 请求头） |

#### 返回结构（顶层）

```json
{
  "generated_at": "2026-12-08T11:02:31+08:00",
  "total": 9,
  "limit": 1000,
  "offset": 0,
  "has_more": false,
  "items": [ ... ]
}
```

#### `items[]` 单条字段说明

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `hostid` | `string` | Zabbix 主机 ID |
| `host_name` | `string` | 主机显示名 |
| `ip` | `string` | 主机 IP |
| `discovery` | `string` | 最近一次采集来源：`agent_proc` / `zabbix_active` / `network`（或为空） |
| `proxy_name` | `string` | 所属 Zabbix Proxy 名称（Server 直连主机为空串） |
| `groups` | `array<{groupid, name}>` | 所属 Zabbix 主机组 |
| `os` | `object` | 宿主机内核与发行版信息（详见下表） |
| `proto` | `string` | 传输层协议：`tcp` / `udp` |
| `port` | `int` | 端口号 |
| `state` | `string` | 端口状态：`open` / `closed` |
| `status` | `string` | 看板状态：`normal` / `warning` / `abnormal` / `offline` |
| `service` | `string` | 识别出的服务名（如 `OpenSSH`、`nginx`、`MySQL`、`Ollama`、`Service Radar`） |
| `protocol` | `string` | 应用层协议（如 `SSH-2.0`、`HTTP/1.1`、`MySQL`） |
| `vendor` | `string` | 标准化厂商名（如 `openbsd`、`f5`、`oracle`，未命中映射为空串） |
| `product` | `string` | 标准化产品名（如 `openssh`、`nginx`、`mysql`） |
| `version` | `string` | 清洗后的纯版本号（如 `9.6p1`、`1.18.0`、`8.0.46`） |
| `version_raw` | `string` | 原始探测版本串（如 `9.6p1 Ubuntu-3ubuntu13.20`） |
| `distro_patch` | `string` | 拆出的发行版补丁后缀（用于 Ubuntu/RHEL 安全回溯补丁降噪） |
| `cpe23` | `string` | 标准 **CPE 2.3** 字符串（如 `cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*`） |
| `is_companion` | `bool` | 是否为服务附属端口（如 `33060` MySQL-X、`9300` ES 集群） |
| `companion_parent` | `string` | 附属端口归属主服务名 |
| `companion_parent_port` | `int \| null` | 归属主服务端口号 |
| `companion_parent_present` | `bool` | 同机主服务是否在线 |
| `companion_parent_version` | `string` | 同机主服务版本 |
| `companion_desc` | `string` | 附属端口说明 |
| `last_seen` | `string` | 最近一次确认开放时间（`+08:00`） |
| `last_checked` | `string` | 最近一次探测时间（`+08:00`） |

#### `items[].os` 字段说明（所有键固定存在）

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `uname` | `string` | 完整 `uname -a` 输出 |
| `kernel_name` | `string` | 内核名（如 `Linux`） |
| `kernel_release` | `string` | 内核版本（如 `5.15.0-177-generic`、`4.19.90-24.4.v2101.ky10.aarch64`） |
| `arch` | `string` | CPU 架构（`x86_64`、`aarch64`、`loongarch64` 等） |
| `name` | `string` | 发行版名（如 `Ubuntu`、`Kylin Linux Advanced Server`） |
| `pretty_name` | `string` | 发行版完整展示名（如 `Ubuntu 22.04.5 LTS`） |
| `id` | `string` | 发行版 ID（如 `ubuntu`、`kylin`、`openEuler`、`centos`） |
| `id_like` | `string` | 上游系别（如 `debian`、`rhel fedora`） |
| `version_id` | `string` | 发行版主版本号（如 `22.04`、`V10`） |
| `version` | `string` | 发行版完整版本串 |
| `codename` | `string` | 发行版代号（如 `jammy`、`noble`） |
| `os_release` | `object<string,string>` | `/etc/os-release` 完整键值字典 |
| `os_release_raw` | `string` | `/etc/os-release` 原始全文 |
| `source` | `string` | 采集来源：`agent`（被动 Agent 直采）、`zabbix_active`（Zabbix 原生或单文件增强模板上报）或 `zabbix_api`（Zabbix API 兜底） |
| `collected_at` | `string` | 采集时间（`+08:00`） |

#### 真实返回示例

```json
{
  "generated_at": "2026-12-08T11:02:31+08:00",
  "total": 9,
  "limit": 1,
  "offset": 0,
  "has_more": true,
  "items": [
    {
      "hostid": "10700",
      "host_name": "web-prod-01",
      "ip": "203.0.113.10",
      "discovery": "agent_proc",
      "proxy_name": "",
      "groups": [{"groupid": "42", "name": "AgentGroup"}],
      "os": {
        "uname": "Linux ubuntu-1 5.15.0-177-generic #187-Ubuntu SMP Sat Apr 11 22:54:33 UTC 2026 x86_64",
        "kernel_name": "Linux",
        "kernel_release": "5.15.0-177-generic",
        "arch": "x86_64",
        "name": "Ubuntu",
        "pretty_name": "Ubuntu 22.04.5 LTS",
        "id": "ubuntu",
        "id_like": "debian",
        "version_id": "22.04",
        "version": "22.04.5 LTS (Jammy Jellyfish)",
        "codename": "jammy",
        "os_release": {
          "PRETTY_NAME": "Ubuntu 22.04.5 LTS",
          "NAME": "Ubuntu",
          "VERSION_ID": "22.04",
          "ID": "ubuntu",
          "ID_LIKE": "debian",
          "VERSION_CODENAME": "jammy"
        },
        "os_release_raw": "PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\n...",
        "source": "agent",
        "collected_at": "2026-12-08T11:02:31+08:00"
      },
      "proto": "tcp",
      "port": 80,
      "state": "open",
      "status": "normal",
      "service": "nginx",
      "protocol": "HTTP/1.1",
      "vendor": "f5",
      "product": "nginx",
      "version": "1.18.0",
      "version_raw": "1.18.0 (Ubuntu)",
      "distro_patch": "Ubuntu",
      "cpe23": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
      "is_companion": false,
      "companion_parent": "",
      "companion_parent_port": null,
      "companion_parent_present": false,
      "companion_parent_version": "",
      "companion_desc": "",
      "last_seen": "2026-12-08T11:02:31+08:00",
      "last_checked": "2026-12-08T11:02:31+08:00"
    }
  ]
}
```

#### 对接示例（Python 全量分页 + 增量拉取）

```python
import urllib.parse
import urllib.request
import json

BASE_URL = "http://127.0.0.1:8080"
TOKEN = "你的PORTAL_TOKEN"

def fetch_all_inventory(updated_since: str = "", only_with_version: bool = True) -> tuple[str, list[dict]]:
    items = []
    offset = 0
    limit = 2000
    generated_at = ""
    while True:
        params = {
            "state": "open",
            "only_with_version": "true" if only_with_version else "false",
            "limit": str(limit),
            "offset": str(offset),
        }
        if updated_since:
            params["updated_since"] = updated_since
        url = f"{BASE_URL}/api/inventory/services?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            page = json.loads(resp.read().decode("utf-8"))
        generated_at = page.get("generated_at", generated_at)
        chunk = page.get("items") or []
        items.extend(chunk)
        if not page.get("has_more") or not chunk:
            break
        offset += len(chunk)
    return generated_at, items
```

---

## 三、全量 API 接口总览

### 1. 健康检查与认证诊断

| 方法 | 路径 | 鉴权 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | 公开 | 服务存活探针（供负载均衡 / K8s 健康检查） |
| `GET` | `/api/auth/check` | 需要 | 校验令牌有效性，返回当前操作人 `actor` |
| `GET` | `/api/diagnostics` | 需要 | 系统综合诊断（Zabbix 连通性与版本、数据库状态、主机/分组/Proxy 规模与内置采集模板导入数） |
| `GET` | `/api/scheduler/status` | 需要 | 后台定时扫描调度器状态（线程数、运行中主机、最近心跳） |

### 2. 业务看板与服务检索

| 方法 | 路径 | 关键参数 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/overview` | `q`, `status` | 业务看板主机组总览、KPI 汇总与最近扫描流水 |
| `GET` | `/api/summary` | — | 轻量全局汇总指标（主机组 / 主机 / 端口 / 异常数） |
| `GET` | `/api/groups/{groupid}/hosts` | `q`, `status` | 指定主机组下的主机列表、端口统计与组策略 |
| `GET` | `/api/hosts/{hostid}/services` | — | 单机全部服务卡片、附属端口归类、Agent 状态与主机策略 |
| `GET` | `/api/hosts/{hostid}/history/{proto}/{port}` | — | 单端口历史延迟曲线与状态时间线样本 |
| `GET` | `/api/services/search` | `q`, `groupids`, `proto`, `status`, `discovery`, `proxy` | 跨主机组全文检索服务，支持按采集来源与 Proxy 链路筛选（前端检索页使用，最多返回 2000 条） |
| `GET` | `/api/services/types` | — | 已发现的去重服务类型清单 |
| `GET` | `/api/inventory/services` | `groupids`, `state`, `only_with_version`, `discovery`, `proxy`, `updated_since`, `limit`, `offset` | **漏洞匹配 / CMDB 标准化资产导出（含 `uname -a`、`/etc/os-release`、CPE 2.3、`discovery` 与 `proxy_name`）** |

### 3. 主动扫描与服务维护

| 方法 | 路径 | 请求体示例 | 说明 |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/hosts/{hostid}/scan` | `{}` 或 `{"ports":[80,443],"protos":["tcp"]}` | 触发单机整机扫描或单端口即时重测 |
| `POST` | `/api/hosts/batch/scan` | `{"hostids":["10084","10700"]}` | 8 线程并发批量扫描多台主机 |
| `POST` | `/api/hosts/{hostid}/enroll` | — | 将单台未纳管主机立即纳管并触发首扫 |
| `DELETE` | `/api/hosts/{hostid}/services/{proto}/{port}` | — | 移除单条已下线/失联端口卡片及历史 |
| `DELETE` | `/api/hosts/{hostid}/services/abnormal` | — | 批量清理该主机全部已失联（`abnormal`）端口 |
| `POST` | `/api/hosts/batch/state` | `{"hostids":[...],"enabled":true,"confirm":true}` | 批量启停主机扫描状态（必须传 `"confirm": true` 二次确认） |
| `POST` | `/api/hosts/batch/alert` | `{"hostids":[...],"alert_duration":300,"alert_severity":4}` | 批量调整告警持续时间与级别 |

### 4. 资产管理与两级纳管

| 方法 | 路径 | 请求体示例 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/scope` | — | 获取全部 Zabbix 主机组及当前两级纳管勾选状态 |
| `GET` | `/api/scope/groups/{groupid}/hosts` | — | 获取指定主机组内全部主机与勾选状态 |
| `PUT` | `/api/scope/groups/{groupid}` | `{"selected":true,"hostids":["10084"]}` | 保存主机组及组内主机的纳管勾选 |
| `GET` | `/api/manage/groups` | — | 获取主机组列表（按自定义拖拽顺序排序） |
| `POST` | `/api/manage/groups` | `{"name":"核心业务组"}` | 在 Zabbix 新建主机组 |
| `PUT` | `/api/manage/groups/order` | `{"groupids":["42","4"]}` | 保存主机组自定义展示顺序 |
| `GET` | `/api/manage/groups/{groupid}/hosts` | — | 获取指定主机组下的主机明细 |
| `PUT` | `/api/manage/groups/{groupid}` | `{"name":"新组名"}` | 重命名主机组 |
| `DELETE` | `/api/manage/groups/{groupid}` | — | 删除空主机组 |
| `POST` | `/api/manage/hosts` | `{"host":"web-01","name":"Web-01","ip":"10.0.0.10","groupids":["4"]}` | 新建 Zabbix 主机 |
| `PUT` | `/api/manage/hosts/{hostid}` | `{"name":"Web-01-新"}` | 重命名主机可视化名称（补录或变更扫描 IP 请用 `PUT /api/hosts/{hostid}/config`） |
| `DELETE` | `/api/manage/hosts/{hostid}` | — | 删除主机并同步清理本地关联记录 |
| `PUT` | `/api/manage/hosts/{hostid}/groups` | `{"groupids":["42"]}` | 调整主机所属主机组（自动同步保留已纳管勾选） |

### 5. 策略配置、布局与审计日志

| 方法 | 路径 | 关键参数 / 请求体 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` / `PUT` | `/api/settings` | `collect_mode`, `scan_mode`, `scan_concurrency`, `interval`, `auto_scan`, `auto_enroll`, `port_spec` 等 | 读取 / 修改全局探测、采集策略（`hybrid`/`radar`/`zabbix`）与调度设置 |
| `GET` / `PUT` | `/api/groups/{groupid}/config` | `collect_mode`、端口、周期、协议等覆盖项 | 读取 / 修改主机组级探测与采集策略（传空串恢复继承全局） |
| `GET` / `PUT` | `/api/hosts/{hostid}/config` | `collect_mode`、端口、周期、IP、开关等 | 读取 / 修改单机级探测与采集策略（传空串恢复继承上层） |
| `GET` | `/api/system/ports` | — | 查看默认精选 46 端口与系统端口定义 |
| `GET` | `/api/audit` | `limit`, `offset`, `q`, `category`, `days` | 分页检索全流程操作审计日志 |
| `GET` | `/api/scan/logs` | `limit` | 获取最近扫描任务执行流水 |
| `POST` | `/api/order` | `{"hostid":"10084","items":[{"proto":"tcp","port":80}]}` | 保存单机服务卡片自定义排序 |
| `GET` / `PUT` | `/api/layout/{scope}` | 布局 JSON | 读取 / 保存界面布局偏好 |

### 6. Zabbix 采集模板管理与离线脚本下载

| 方法 | 路径 | 关键参数 / 请求体 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/zabbix/templates` | — | 查询 4 份内置采集模板（原生被动/主动、源码增强被动/主动）导入状态、关联主机数，以及主机 Proxy 与主/被动分布 |
| `POST` | `/api/zabbix/templates/import` | `{"keys":["native_passive","native_active"],"history":"7d"}` | 一键安全导入或原地更新内置 Zabbix 模板（自动适配 6.0 / 6.2+ / 7.0，绝不删除已有配置；`history` 支持 `1d`/`7d`/`30d`/`90d`） |
| `POST` | `/api/zabbix/templates/link` | `{"hostids":["10084"],"action":"link","auto_match":true,"tier":"auto"}` 或指定 `key` | 批量安全叠加挂接（`host.massadd`，绝不覆盖原模板）或解绑（`host.massremove`）；`auto_match=true` 且 `tier="auto"` 时自动按主/被动匹配，优先挂接增强模板，目标主机无采集脚本时自动切到原生模板 |
| `GET` | `/api/zabbix/templates/health` | — | 巡检已关联内置模板主机的上报健康度（已上报 / 等待首次上报 / 不支持及精确 Zabbix 报错） |
| `GET` | `/api/zabbix/templates/{key}/download` | `history`（`1d`/`7d`/`30d`/`90d`，默认 `1d`） | 下载动态替换历史保留时长的内置模板 YAML（供 Zabbix 只读账号环境手工导入） |
| `GET` | `/api/agent/installer/linux` | `interval`（`1..1440` 分钟，默认 `15`） | 下载单文件离线客户机采集安装脚本 `install-linux.sh`（零改 `/etc/zabbix/`、零重启任何服务，支持 `--uninstall` 无痕卸载） |
