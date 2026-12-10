# 配置模板目录

本目录存放 Service Radar 的配置与 systemd 服务单元模板；生产环境的真实密钥、令牌与密码不应提交到 Git。

| 文件 | 用途 | 建议生效位置 |
|---|---|---|
| `portal.env.example` | 环境变量模板（令牌、监听端口、Zabbix API） | `<prefix>/conf/portal.env` 或 `/etc/zabbix-portal.env`（`chmod 600`） |
| `systemd/zabbix-portal.service` | 源码部署 systemd 单元模板（含 `@PROJECT_DIR@` / `@VENV@` 占位符） | `/etc/systemd/system/zabbix-portal.service` |
| `zabbix/template_service_radar_native_active.yaml` | **Zabbix 6.0 / 7.0 原生主动式（Active）采集模板**（零改客户机，内置 JS 预处理输出十进制 JSON） | 在 Zabbix 前端「数据采集 → 模板 → 导入」直接导入并叠加挂接 |
| `zabbix/template_service_radar_native_passive.yaml` | **Zabbix 6.0 / 7.0 原生被动式（Passive）采集模板**（零改客户机，内置 JS 预处理输出十进制 JSON） | 在 Zabbix 前端「数据采集 → 模板 → 导入」直接导入并叠加挂接 |
| `zabbix/template_service_radar_agent_enhanced_active.yaml` | **可选增强模板（主动式，原生只读 `ports.json`）**（配合 `agent/install-linux.sh`，零改 Agent 配置、零重启，采集源码/二进制/容器精确版本） | 仅叠加挂接在已安装 `agent/install-linux.sh` 的单向/Proxy 源码主机 |
| `zabbix/template_service_radar_agent_enhanced_passive.yaml` | **可选增强模板（被动式，原生只读 `ports.json`）**（配合 `agent/install-linux.sh`，零改 Agent 配置、零重启，采集源码/二进制/容器精确版本） | 仅叠加挂接在已安装 `agent/install-linux.sh` 的 Proxy 纯被动源码主机 |
| `../agent/userparameter_port_info.conf` | 可选 Linux Agent 增强采集器配置 | `/etc/zabbix/zabbix_agentd.d/userparameter_port_info.conf` |

> 若使用 `deploy/build_bundle.sh` 构建的离线发布包部署，直接运行 `./install.sh --prefix=/usr/local/service-radar --systemd` 即可自动生成配置与 systemd 单元，无需手工替换模板。
