<div align="center">

# Service Radar

**专为 Zabbix 运维打造的零侵入业务服务可视化看板**

*不改客户机配置 · 不增 Zabbix 监控项 · 3 分钟看清全网服务、端口与真实版本*

[![Version](https://img.shields.io/badge/version-v1.1.0-14161a?style=flat-square)](VERSION)
[![Deploy](https://img.shields.io/badge/deploy-单目录离线即用-16a34a?style=flat-square)](#3-分钟快速安装)
[![Zabbix](https://img.shields.io/badge/Zabbix-6.x%20%7C%207.x-d40000?style=flat-square)](#兼容性与生产规模参考)
[![Platform](https://img.shields.io/badge/Linux-CentOS%207%2B%20%7C%20Ubuntu%20%7C%20麒麟%20%7C%20欧拉-2563eb?style=flat-square)](#兼容性与生产规模参考)

[为什么用它](#为什么选择-service-radar) · [功能架构](#四大核心模块) · [探测与协议](#探测机制与协议覆盖) · [3 分钟安装](#3-分钟快速安装) · [上手指南](#4-步上手指南) · [兼容性与规模](#兼容性与生产规模参考) · [常见问题](#生产部署常见问题-faq)

</div>

---

## 为什么选择 Service Radar？

在生产环境中通过 Zabbix 管理成百上千台主机时，传统手工端口监控往往面临“配置繁琐、改客户机风险高、只知通断不知版本”三大痛点：

| 对比维度 | 传统 Zabbix 手工端口监控 | Service Radar |
| :--- | :--- | :--- |
| **客户机改动** | 常需修改 Agent 配置或下发自定义脚本 | **零改动**，原生复用被动 Agent 或网络只读探测 |
| **Zabbix 负载** | 每台机增加大量监控项与触发器，拖慢 Server | **旁路只读**，默认不新增任何 Zabbix 监控项 |
| **发现与版本** | 只能盯提前写死的端口，不知道真实版本 | 自动发现全量/非标端口，识别主流服务与真实版本号 |
| **日常维护** | 端口上下线反复改模板、清误报 | Web 可视化纳管与分层策略，失联置顶、一键清理 |

---

## 四大核心模块

Service Radar 采用 **业务看板 / 服务检索 / 资产管理 / 系统管理** 四个平级一级模块设计，侧边栏提供一键 **「打开 Zabbix 主页」** 与 **浅色 / 深色 / 跟随系统** 全局颜色主题切换（覆盖侧边栏、内容区、图表及移动端导航，首屏防闪白）。

### 1. 业务看板
- **三级下钻视图**：`主机组总览 → 组内主机列表 → 单机服务详情`，顶部展示纳管主机组、主机总数、告警主机、在管服务端口、异常服务与告警服务（延迟）6 项核心指标。
- **单机服务详情与状态区分**：自动区分 `正常`、`延迟告警`、`失联（异常）`、`本机监听（外部不可达）` 与 `离线` 状态；支持 SSHD 独立分区、系统端口一键过滤、延迟趋势图与状态时间线抽屉、单端口实时重测及失联端口一键清理。
- **服务附属端口自动归类**：自动将 **15 类常见伴生端口**（如 MySQL-X `33060/33061`、ES 集群 `9300`、Redis 集群/哨兵 `16379/26379`、RabbitMQ 管理/集群 `15672/25672/4369`、ZooKeeper 选举 `2888/3888`、etcd `2380`、Tomcat `8005/8009` 等）分离至独立「服务附属端口」区，自动标注归属主服务与版本，既不干扰主业务视图，也不会因拉黑而漏监。

### 2. 服务检索
- 跨全部或指定主机组，按 **服务名、端口、协议（TCP/UDP）、产品名、版本号、运行状态、采集来源（Agent / Zabbix 模板 / 网络探测）与 Proxy 链路** 秒级全文检索。
- 支持一键 **「导出 JSON」** 与标准化资产接口 `GET /api/inventory/services`（含清洗纯版本号、发行版补丁、标准 CPE 2.3、采集来源 `discovery`、Proxy 归属 `proxy_name` 与宿主机 `uname`/`/etc/os-release` 画像，详见 [docs/API.md](docs/API.md)），便于直接对接漏洞匹配与 CMDB 平台。

### 3. 资产管理
- **两级精细纳管（纳管范围）**：按 `主机组 → 单机` 勾选纳管范围，只有纳入管理的主机才参与定时与全量扫描。
- **主机与分组工作台**：一体化双栏界面，支持主机组 **拖拽排序**（持久化并同步联动总览与资产列表）、新建/重命名/删除主机组、单机新建/编辑/删除/补录 IP、以及主机跨组移动（自动迁移已纳管状态，不误勾目标组旧主机）。
- **新增主机自动纳管**：可在系统管理中开启全局「自动纳管新增主机」（默认关闭）。开启瞬间自动为存量未纳管主机建立基线，仅对开启后 Zabbix 新接入的主机自动纳管、自动首扫并写入审计，不会误纳历史旧主机。
- **Zabbix 采集模板与自动挂主机**：内置 4 份兼容 Zabbix 6.0 / 7.0 的只读模板（原生被动/主动 + 源码增强被动/主动），可在 **「资产管理 → Zabbix 模板」** 查看导入状态与关联主机数、自定义 `history` 保留时长（`1d/7d/30d/90d`）一键导入/更新、点击 **「自动挂主机」** 自动按主机主/被动模式与脚本状态匹配模板（有采集脚本优先挂增强模板，无脚本自动切到原生模板），支持一键上报健康自检（弹窗逐项查看采集数据与报错）及直接下载客户机采集脚本 `install-linux.sh`。

### 4. 系统管理
- **采集策略三模式切换（支持全局 / 主机组 / 单机三级继承）**：
  - **自动混合（`hybrid`，默认推荐）**：优先只读消费 Zabbix 数据库中的采集结果（**有增强脚本优先用脚本，无脚本时由普通原生模板兜底，Radar 免扫仅展示并缓存到本地 SQLite**）；仅当目标机尚未接入任何 Zabbix 采集模板时，自动回退 Service Radar 直连探测补位。
  - **仅 Service Radar 探测（`radar`）**：仅使用平台自身 Agent 直连与网络只读探测，不消费 Zabbix 采集模板。
  - **仅 Zabbix 模板（`zabbix`，零网络发包）**：平台绝不向目标主机发起任何网络连接，纯只读消费 Zabbix 服务端汇总的模板数据，适合强安全审计与严隔离网段。
- **探测模式与并发调度**：
  - **温和模式（生产推荐）**：单机端口并发上限 `≤ 24`，每个探测间隔 `0–20ms` 随机抖动，对业务与防火墙极其友好。
  - **高速模式（内网快速）**：按设定并发（`1–256`）全速探测，无随机抖动，适合内网大端口段快速摸排。
  - 后台调度与手动批量/全量扫描均采用 **单进程 8 线程主机池**，支持 `5/10/15/30 分钟` 及 `1/6/12/24 小时` 扫描周期与后台自动扫描总开关。
- **三级分层策略**：支持 `全局 → 主机组 → 单机` 三级覆盖采集策略、端口清单（内置 46 个精选默认端口，单机支持最高 8000 端口）、协议、黑白名单与系统端口规则。
- **连接安全与操作审计**：支持单令牌或多账号令牌（`PORTAL_TOKENS` 区分操作人）、诊断自检，以及全流程操作审计（扫描、模板操作、配置变更、资产变动、危险操作，支持按分类/时间/关键字检索及 CSV 导出）。

---

## 探测机制与协议覆盖

### 四层零侵入探测链路（直连 · Proxy 隔离 · 单向 Active 全覆盖）
1. **原生被动 Agent 零扫发现（优先）**：对运行 Linux 被动模式 Zabbix Agent 的主机，直接读取本机监听表及宿主机 `uname`/`/etc/os-release` 系统画像，秒级拿到全量监听端口（含非标端口、指定网卡 IP 绑定及 `127.0.0.1` 仅本机监听端口），无需盲扫海量端口。
2. **只读协议指纹识别**：仅对已发现开放的端口发送轻量只读协议握手（不发送写命令、不爆破认证），自动提取应用协议与真实版本（含非标端口 HTTP 通用识别）；内置防透明代理 / 假握手熔断，避免异常网络污染看板。
3. **网络探测平滑回退**：Windows、Active 模式或无 Agent 主机自动平滑回退网络端口探测；Zabbix Server `10051` 零接触复用主机自身 `zabbix[version]` 监控项获取版本。
4. **Zabbix 模板采集兜底 / 零发包模式（Proxy 隔离 · 单向 Active 全覆盖）**：对于处于 Proxy 隔离网段、仅允许 `Agent → Server/Proxy:10051` 单向出站或禁止平台发包的主机，**无需修改客户机配置**，直接在看板 **「资产管理 → Zabbix 模板」** 一键导入并自动挂主机（自动按主/被动与脚本状态匹配：有脚本挂增强，无脚本切原生，均内置 ES5.1 预处理直接入库可读 JSON，可与官方 Linux 模板零冲突叠加）；如需识别源码编译/二进制/容器精确版本，可按需搭配单文件离线脚本 [install-linux.sh](agent/install-linux.sh)（零改 `/etc/zabbix/`、零重启任何服务）。

### 覆盖的主流服务与协议
- **Web 与监控**：Nginx、Apache httpd、IIS、Tomcat（含 AJP `8009`）、Grafana、Prometheus、Kubernetes API（`6443`）、InfluxDB、HTTP/HTTPS 通用应用
- **数据库**：MySQL / MariaDB（含 MySQL-X `33060` 协议帧）、MongoDB（支持认证/无密双路径）、PostgreSQL、SQL Server、Oracle TNS
- **中间件与消息队列**：Redis、Memcached、RabbitMQ（AMQP + 管理端口）、Elasticsearch、ZooKeeper、Kafka
- **基础设施与 Zabbix**：OpenSSH、FTP、SMTP / IMAP / POP3（含 TLS 内 Banner）、DNS（TCP + UDP `CHAOS version.bind`）、NTP、SNMP、SMB2/3、Zabbix Agent（`10050`）与 Zabbix Server（`10051`）

---

## 3 分钟快速安装

### 推荐方式：单目录离线安装（免装 Python · 免装数据库 · 无需联网）

离线发布包已内置独立可移植 Python 运行时与嵌入式 SQLite 数据库，**所有程序、命令、配置、数据与日志均集中安装在同一个目录内**：

```bash
# 1. 按服务器架构解压对应的离线发布包（x86_64 或 aarch64/ARM64）
tar -xzf service-radar-v1.1.0-linux-x86_64.tar.gz   # ARM64 服务器换为 linux-aarch64
cd service-radar-v1.1.0-linux-x86_64               # ARM64 服务器换为 linux-aarch64

# 2. 一键安装到指定目录（加 --systemd 自动注册开机自启）
sudo ./install.sh --prefix=/usr/local/service-radar --systemd

# 3. 修改配置文件，填入生产 Zabbix 地址与只读 API 账号
sudo vi /usr/local/service-radar/conf/portal.env

# 4. 启动服务
sudo systemctl start service-radar
```

安装完成后，浏览器访问 **`http://<服务器IP>:8080`**（默认仅监听 `127.0.0.1:8080`，生产推荐配 Nginx HTTPS 反向代理），输入安装结束时自动生成的初始令牌即可登录。

#### 常用管理命令

*(使用 `sudo ./install.sh` 安装后会自动写入 `/etc/profile.d/service-radar.sh` 全局变量 `SERVICE_RADAR_HOME` / `PATH` 并创建 `/usr/local/bin/service-radar` 软链接，在任意目录直接执行 `service-radar` 即可：)*

| 命令 | 作用 |
| :--- | :--- |
| `service-radar start` | 启动服务（`systemd` 托管时自动联动 `systemctl`） |
| `service-radar stop` / `restart` | 停止 / 重启服务 |
| `service-radar status` | 查看运行状态、监听地址与数据路径 |
| `service-radar logs` | 实时查看运行日志（`systemd` 托管时联动 `journalctl`） |
| `service-radar update [补丁包或URL]` | **一键热更新**（不带参数在线拉最新代码，或指定约 200 KB 离线补丁包；自动热备与失败回滚） |
| `service-radar rollback` | 一键回滚至最近一次热更新前的版本快照 |
| `service-radar backup` | 在线热备份 SQLite 数据库到 `backups/` |
| `service-radar check` | 自检内置运行时与配置文件完整性 |

> **极速热更新 & 无损升级**：日常代码更新无需重传完整离线包——连网环境直接执行 `service-radar update`（私有仓库可在 `conf/portal.env` 配置只读 `UPDATE_TOKEN`，内网统一发布源可配置 `UPDATE_URL`），离线环境只需传输约 **200 KB 的跨架构补丁包** `service-radar-app-v1.1.0.tar.gz` 执行 `service-radar update /tmp/service-radar-app-v1.1.0.tar.gz`；自动热备数据库、预检新代码并保留回滚快照，**绝不覆盖 `conf/portal.env` 与 `data/portal.db`**。

<details>
<summary><b>其他方式：从 Git 源码运行 / 自行构建离线发布包</b></summary>

#### 从源码运行（需 Python 3.10+）
```bash
git clone https://github.com/han123123-cpu/zabbix-service-radar.git
cd zabbix-service-radar
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp config/portal.env.example config/portal.env
# 编辑 config/portal.env 填入 PORTAL_TOKEN 与 Zabbix 连接信息
./scripts/run.sh
```

#### 自行构建 `linux-x86_64` / `linux-aarch64` 离线包与 `~200 KB` 热更新补丁包
```bash
bash deploy/build_bundle.sh --arch=all          # 一键打包 x86_64 + aarch64 + app 通用热更新补丁包
# 也可单独指定：--arch=x86_64、--arch=aarch64（同 arm64）或 --arch=app（约 200 KB）
# 产物输出至 dist/ 目录及对应 .sha256 校验文件
```

</details>

---

## 4 步上手指南

1. **输入令牌登录**：首次打开页面，在顶部输入 `conf/portal.env` 中的 `PORTAL_TOKEN`（多人协作可配置 `PORTAL_TOKENS="tokenA:张三,tokenB:李四"`，审计日志自动标记操作人）。
2. **配置纳管范围与采集模板**：进入 **「资产管理 → 纳管范围」** 勾选需要巡检的主机组与主机；若有 Proxy 隔离、单向 Active 或需零发包采集的主机，切到 **「资产管理 → Zabbix 模板」** 一键导入并点击「自动挂主机」。
3. **巡检看板与版本检索**：在 **「业务看板」** 下钻查看主机组健康度、服务版本、附属端口与延迟趋势；在 **「服务检索」** 一键跨机定位指定组件与版本。
4. **按需调整策略与外观**：在 **「系统管理」** 按环境选择温和/高速模式、扫描周期与端口范围；在左侧边栏底部自由切换 **浅色 / 深色 / 跟随系统** 颜色主题。

---

## 兼容性与生产规模参考

### 兼容矩阵

| 对象 | 支持范围 |
| :--- | :--- |
| **被监控客户机** | 全主流架构（x86_64 / ARM64 鲲鹏·飞腾 / LoongArch64 龙芯 / RISC-V）；全系列 Linux（CentOS 6–8 / RHEL 7–9 / Rocky / Alma / Ubuntu / Debian / 麒麟 V10 / 统信 UOS / openEuler / Anolis / SUSE / Alpine）；Windows 及无 Agent 主机自动回退网络探测；兼容 Zabbix Agent **5.x / 6.x / 7.0** |
| **看板部署主机** | 离线发布包同时提供 **`linux-x86_64`** 与 **`linux-aarch64`（ARM64 鲲鹏·飞腾）** 双架构，内置 `GLIBC 2.17+` 兼容运行时，开箱支持 **CentOS 7+、RHEL 7–9、Ubuntu 16–24、Debian 9–12、麒麟 V10、统信 UOS、openEuler** |
| **Zabbix 版本** | Zabbix **6.x / 7.x**（通过标准 JSON-RPC API 对接） |

### 生产资源与规模参考

| 指标 | 实测 / 设计参考 |
| :--- | :--- |
| **常驻资源占用** | 单进程运行，常驻内存约 **60–80 MB RSS**，内置 8 线程主机扫描池 |
| **500 台 Agent 主机扫描耗时** | 温和模式 + 8 线程并发下，单轮全量扫描约 **1.5–3 分钟**（视主机开放端口数与 RTT 而定）；建议生产扫描周期设为 `30 分钟`–`24 小时` |
| **对 Zabbix Server 影响** | 极低：看板以缓存只读调用 JSON-RPC 获取主机与告警，不创建监控项、不写入 Zabbix 数据库；端口发现由看板直连目标机完成 |

---

## 生产部署常见问题 FAQ

**Q1：部署后会对 Zabbix Server 造成压力吗？需要管理员权限的 Zabbix 账号吗？**
不会造成明显压力。看板默认仅以只读方式缓存读取主机清单与告警，**不向 Zabbix 创建任何监控项、不写 Zabbix 数据库、不重启客户机 Agent**。若无需通过页面做新建/删机/改组等写操作，生产上强烈建议分配一个 **Zabbix 只读 API 账号**，彻底隔离误操作风险。

**Q2：需要单独安装 MySQL 或 Redis 吗？**
不需要。看板内置 SQLite 单文件数据库，首次启动自动建表，默认存放在 `<安装目录>/data/portal.db`，日常备份只需执行 `service-radar backup` 即可完成在线热备。

**Q3：看板部署在哪台机器效果最好？**
建议部署在 **Zabbix Server 同机** 或具备同级内网访问权限的运维管理机上：天然位于客户机 Agent 的 `Server=` 白名单内，无需修改任何客户机即可直接启用最快的原生监听发现。

**Q4：为什么少数端口显示「未获取到版本」或「本机监听（外部不可达）」？**
- **未获取到版本**：部分服务在安全加固后会主动隐藏版本头（如 Nginx 开启 `server_tokens off`、Redis 启用密码认证、自定义业务端口不返回协议头），存活与延迟监测均正常工作。
- **本机监听（外部不可达）**：表示 Agent 已确认该端口在本机处于监听状态，但看板所在主机无法从外部连入（常见于仅监听 `127.0.0.1` 或防火墙限流），系统不会将其误报为失联。

**Q5：生产如何配置 Nginx HTTPS 反向代理？**
保持看板监听 `127.0.0.1:8080`，在 Nginx 中添加如下转发配置：

```nginx
server {
    listen 443 ssl;
    server_name radar.example.com;

    ssl_certificate     /etc/nginx/ssl/radar.crt;
    ssl_certificate_key /etc/nginx/ssl/radar.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
*(若通过自定义域名访问，请在 `conf/portal.env` 的 `PORTAL_CORS` 中同步加入 `https://radar.example.com`。)*

---

<details>
<summary><b>开发者参考（目录结构 · 环境变量 · 自动化测试）</b></summary>

- **目录结构**
  - `backend/`：FastAPI 后端、50 个 REST 接口（完整文档见 [docs/API.md](docs/API.md)，含漏洞匹配专用的 `GET /api/inventory/services` 与 Zabbix 模板管理接口）、8 线程调度器、三模式采集与多协议只读扫描引擎、SQLite 存储层
  - `frontend/`：原生 ES Module 前端（18 个模块，零构建打包依赖），支持全局浅色/深色主题、三模式采集切换与 Zabbix 模板自助管理
  - `docs/`：REST API 对接文档 [docs/API.md](docs/API.md)
  - `deploy/`：离线自包含构建脚本 `build_bundle.sh`、单目录安装脚本 `install.sh` 与运维控制命令 `service-radar`
  - `config/`：环境变量模板 [config/portal.env.example](config/portal.env.example)、systemd 服务模板与 4 份 Zabbix 6.0/7.0 兼容只读采集模板（`config/zabbix/`）
  - `agent/`：可选单文件离线只读采集安装脚本 [install-linux.sh](agent/install-linux.sh) 与采集器 [zabbix_port_info.py](agent/zabbix_port_info.py)（默认零侵入模式无需安装；安装时零改 `/etc/zabbix/`、零重启任何服务）
  - `tests/`：27 个测试文件、228 项自动化单元测试与 46 端口协议仿真验证矩阵
- **常用环境变量**：见 [config/portal.env.example](config/portal.env.example)（含 `PORTAL_TOKEN` / `PORTAL_TOKENS`、`PORTAL_HOST` / `PORTAL_PORT`、`PORTAL_CORS`、`PORTAL_DATA_DIR` / `PORTAL_DB`、`PORTAL_SCHEDULER`、`ZABBIX_URL` / `ZABBIX_USER` / `ZABBIX_PASSWORD` / `ZABBIX_FRONTEND`、`UPDATE_TOKEN` / `UPDATE_URL` / `UPDATE_REF`）。
- **运行自动化测试**（全程使用隔离临时库，不触碰生产数据）：
  ```bash
  pip install -r requirements-dev.txt
  pytest -q
  ```

</details>
