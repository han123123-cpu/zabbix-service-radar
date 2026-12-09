# 配置模板目录

本目录存放 Service Radar 的配置与 systemd 服务单元模板；生产环境的真实密钥、令牌与密码不应提交到 Git。

| 文件 | 用途 | 建议生效位置 |
|---|---|---|
| `portal.env.example` | 环境变量模板（令牌、监听端口、Zabbix API） | `<prefix>/conf/portal.env` 或 `/etc/zabbix-portal.env`（`chmod 600`） |
| `systemd/zabbix-portal.service` | 源码部署 systemd 单元模板（含 `@PROJECT_DIR@` / `@VENV@` 占位符） | `/etc/systemd/system/zabbix-portal.service` |
| `../agent/userparameter_port_info.conf` | 可选 Linux Agent 增强采集器配置 | `/etc/zabbix/zabbix_agentd.d/userparameter_port_info.conf` |

> 若使用 `deploy/build_bundle.sh` 构建的离线发布包部署，直接运行 `./install.sh --prefix=/usr/local/service-radar --systemd` 即可自动生成配置与 systemd 单元，无需手工替换模板。
