/* 系统管理页：4 个平级页签（扫描与调度 / 端口管理 / 告警与扩展 / 操作审计），零嵌套。 */
import { STATE, SETTINGS_TABS, SEVERITY_FALLBACK } from "../state.js";
import { api } from "../api.js";
import { breadcrumb, setContent, esc, hydrateIcons, toast, timeAgo, icon } from "../ui.js";
import { bindPortField, renderPortView } from "../components/portEditor.js";
import { openModal, closeModal } from "../components/modal.js";
import { mountAuditPane } from "./audit.js";

const P = () => window.Portal;

const INTERVAL_PRESETS = [
  { sec: 60, label: "1 分钟" },
  { sec: 300, label: "5 分钟" },
  { sec: 900, label: "15 分钟" },
  { sec: 1800, label: "30 分钟" },
  { sec: 3600, label: "1 小时" },
  { sec: 21600, label: "6 小时" },
  { sec: 86400, label: "24 小时" },
];

function formatEffectiveConcurrency(mode, raw) {
  const num = parseInt(raw, 10);
  if (!Number.isFinite(num) || num < 1 || num > 256) {
    return "请输入 1–256 之间的整数";
  }
  if (mode === "gentle") {
    const eff = Math.min(num, 24);
    return num > 24
      ? `当前实际生效：${eff} 并发（温和模式自动封顶至 24，连接间 0–20ms 随机错峰）`
      : `当前实际生效：${eff} 并发（温和模式，连接间 0–20ms 随机错峰）`;
  }
  return `当前实际生效：${num} 并发（高速模式按设定值全速探测，无错峰延迟）`;
}

function formatDurationZh(raw) {
  const sec = parseInt(raw, 10);
  if (!Number.isFinite(sec) || sec <= 0) return "请输入 60–86400 秒";
  if (sec % 3600 === 0) return `每 ${sec / 3600} 小时自动扫描一次`;
  if (sec % 60 === 0) return `每 ${sec / 60} 分钟自动扫描一次`;
  return `每 ${sec} 秒自动扫描一次`;
}

function renderSchedulerBadge(sched, autoScanOn) {
  if (!autoScanOn) return '<span class="badge off">已暂停（仅手动）</span>';
  if (!sched) return '<span class="badge ok">已启用</span>';
  const running = (sched.running || []).length;
  const tick = sched.last_tick ? ` · 巡检于 ${timeAgo(sched.last_tick)}` : "";
  if (sched.alive === false) return '<span class="badge warn">调度线程未运行</span>';
  return `<span class="badge ok">运行中${running ? ` · 扫描中 ${running} 台` : ""}${tick}</span>`;
}

function countSpecPorts(spec) {
  let total = 0;
  for (const part of String(spec || "").split(/[,;\s]+/)) {
    const t = part.trim();
    if (!t) continue;
    if (t.includes("-")) {
      const [a, b] = t.split("-").map((n) => parseInt(n, 10));
      if (Number.isFinite(a) && Number.isFinite(b) && b >= a) total += (b - a + 1);
    } else if (/^\d+$/.test(t)) {
      total += 1;
    }
  }
  return total;
}

let activateSystemTab = null;

async function renderSettings(initialTab = null) {
  // 已在系统管理页时直接切页签或刷新审计，不重建表单避免冲掉正在编辑的字段
  if (document.getElementById("settingsTabs")) {
    if (initialTab && activateSystemTab) activateSystemTab(initialTab);
    else if (document.querySelector(".settings-tab.on")?.dataset.tab === "audit") {
      mountAuditPane(document.getElementById("auditPaneBody"));
    } else if (document.querySelector(".settings-tab.on")?.dataset.tab === "templates") {
      mountTemplatesPane(document.getElementById("templatesPaneBody"));
    }
    return;
  }
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.nav === "system"));
  breadcrumb([{ label: "系统管理" }]);
  setContent('<div class="loading-block"><span class="spinner"></span> 正在加载系统配置…</div>');
  try {
    const [data, sched] = await Promise.all([
      api("/api/settings"),
      api("/api/scheduler/status").catch(() => null),
    ]);
    const cfg = data.settings;
    const scanMode = ["standard", "gentle"].includes(cfg.scan_mode) ? cfg.scan_mode : "gentle";
    const collectMode = ["hybrid", "radar", "zabbix"].includes(cfg.collect_mode) ? cfg.collect_mode : "hybrid";
    const autoScanOn = String(cfg.auto_scan ?? "1") !== "0";
    const autoEnrollOn = String(cfg.auto_enroll ?? "0") === "1";
    const portCount = countSpecPorts(cfg.port_spec);
    const sysPortCount = countSpecPorts(cfg.system_ports);
    STATE.settings = cfg;
    const sev = data.severity_labels || SEVERITY_FALLBACK;
    setContent(`
      <div class="page-head settings-head">
        <div>
          <h2>系统管理</h2>
          <p>集中配置全局扫描调度、端口策略、告警规则与操作审计</p>
        </div>
        <div class="host-actions" id="settingsSaveActions" style="align-items:center">
          <span class="settings-save-feedback" id="settingsSaveFeedback" hidden></span>
          <span class="settings-dirty-flag" id="settingsDirtyFlag" hidden>有未保存修改</span>
          <button type="button" class="btn settings-save-btn" id="btnSaveGlobal" disabled>${icon("check")} 保存全局配置</button>
        </div>
      </div>

      <div class="settings-tabs" id="settingsTabs" role="tablist" aria-label="系统管理分区">
        ${SETTINGS_TABS.map((tab, index) => `<button type="button" role="tab" class="settings-tab ${index === 0 ? "on" : ""}" data-tab="${tab.id}" aria-selected="${index === 0 ? "true" : "false"}">${tab.label}</button>`).join("")}
      </div>

      <div class="settings-panes">
        <!-- 1. 扫描与调度 -->
        <section class="panel settings-pane" data-tab="probe">
          <div class="panel-body settings-subpanes">
            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>后台定时扫描</h4>
                  <p>由服务端定时触发探测并更新端口状态与版本指纹</p>
                </div>
                <span id="schedStatusBadge">${renderSchedulerBadge(sched, autoScanOn)}</span>
              </div>
              <div class="cfg-card-body">
                <div class="switch-row cfg-switch-box">
                  <div>
                    <div class="cfg-switch-title">启用后台自动扫描</div>
                    <div class="help" style="margin-top:2px">关闭后暂停全部主机的后台周期调度，仍可手动触发单机「立即扫描」或顶栏「全量扫描」。</div>
                  </div>
                  <label class="switch"><input type="checkbox" id="gAutoScan" ${autoScanOn ? "checked" : ""}/><span class="slider"></span></label>
                </div>
                <div class="switch-row cfg-switch-box" style="margin-top:10px">
                  <div>
                    <div class="cfg-switch-title">自动纳管新增主机</div>
                    <div class="help" style="margin-top:2px">开启后，当已纳管的主机组在 Zabbix 中新增主机时，自动纳入看板并进入扫描调度；此前手动取消勾选的主机不会被重新拉回。</div>
                  </div>
                  <label class="switch"><input type="checkbox" id="gAutoEnroll" ${autoEnrollOn ? "checked" : ""}/><span class="slider"></span></label>
                </div>
                <div class="field" style="margin-top:14px">
                  <label>后台定时扫描间隔（秒）</label>
                  <div class="interval-control">
                    <input class="input" id="gInterval" type="number" min="60" max="86400" step="30" value="${esc(cfg.interval)}" style="max-width:200px" />
                    <div class="chips" id="gIntervalPresets">
                      ${INTERVAL_PRESETS.map((p) => `<button type="button" class="chip ${String(cfg.interval) === String(p.sec) ? "on" : ""}" data-sec="${p.sec}">${p.label}</button>`).join("")}
                    </div>
                  </div>
                  <div class="help" id="gIntervalHint">${esc(formatDurationZh(cfg.interval))}（范围 60–86400 秒；分组或单主机未单独覆盖时默认生效）</div>
                </div>
              </div>
            </div>

            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>采集策略（三模式切换）</h4>
                  <p>全局默认生效；同时支持在「分组扫描配置」或「单机配置」中按网段单独覆盖</p>
                </div>
              </div>
              <div class="cfg-card-body">
                <input type="hidden" id="gCollectMode" value="${esc(collectMode)}" />
                <div class="mode-cards" id="gCollectModeCards" role="radiogroup" aria-label="采集策略" style="grid-template-columns:repeat(auto-fit,minmax(210px,1fr))">
                  <button type="button" class="mode-card ${collectMode === "hybrid" ? "on" : ""}" data-collect-mode="hybrid" role="radio" aria-checked="${collectMode === "hybrid" ? "true" : "false"}">
                    <div class="mode-card-head"><strong>自动混合模式</strong><span class="badge ok">推荐</span></div>
                    <p>优先读取 Zabbix 数据库采集结果（有增强脚本优先用脚本，普通原生模板兜底，Radar 免扫仅展示）；均未配置时再自动回退 Radar 直扫</p>
                  </button>
                  <button type="button" class="mode-card ${collectMode === "radar" ? "on" : ""}" data-collect-mode="radar" role="radio" aria-checked="${collectMode === "radar" ? "true" : "false"}">
                    <div class="mode-card-head"><strong>仅 Service Radar</strong><span class="badge off">纯直连探测</span></div>
                    <p>仅执行被动 Agent 零扫与旁路协议握手，不读取 Zabbix 采集模板</p>
                  </button>
                  <button type="button" class="mode-card ${collectMode === "zabbix" ? "on" : ""}" data-collect-mode="zabbix" role="radio" aria-checked="${collectMode === "zabbix" ? "true" : "false"}">
                    <div class="mode-card-head"><strong>仅 Zabbix 模板</strong><span class="badge warn">零网络发包</span></div>
                    <p>不向业务机发送任何探测包，100% 只读消费 Zabbix 数据库中的增强脚本/原生模板数据，Radar 仅做展示与本地 SQLite 检索缓存</p>
                  </button>
                </div>
              </div>
            </div>

            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>探测模式与并发控制</h4>
                  <p>支持 8 线程并行扫描多台主机；Linux 被动 Agent 优先读取 /proc/net 零扫，其余自动回退网络探测</p>
                </div>
              </div>
              <div class="cfg-card-body">
                <input type="hidden" id="gScanMode" value="${esc(scanMode)}" />
                <div class="field">
                  <label>探测模式</label>
                  <div class="mode-cards" id="gScanModeCards" role="radiogroup" aria-label="探测模式">
                    <button type="button" class="mode-card ${scanMode === "gentle" ? "on" : ""}" data-mode="gentle" role="radio" aria-checked="${scanMode === "gentle" ? "true" : "false"}">
                      <div class="mode-card-head"><strong>温和模式</strong><span class="badge ok">生产推荐</span></div>
                      <p>并发封顶 ≤ 24 且连接间 0–20ms 随机错峰，降低触发防火墙与云安全告警的风险</p>
                    </button>
                    <button type="button" class="mode-card ${scanMode === "standard" ? "on" : ""}" data-mode="standard" role="radio" aria-checked="${scanMode === "standard" ? "true" : "false"}">
                      <div class="mode-card-head"><strong>高速模式</strong><span class="badge off">内网快速</span></div>
                      <p>按下方设定并发全速探测、无错峰延迟，适合内网大端口段快速巡检</p>
                    </button>
                  </div>
                </div>
                <div class="field" style="margin-top:14px">
                  <label>单机并发连接数（范围 1–256）</label>
                  <input class="input" id="gConcurrency" type="number" min="1" max="256" value="${esc(cfg.scan_concurrency || "48")}" style="max-width:200px" />
                  <div class="help" id="gConcurrencyHint">${esc(formatEffectiveConcurrency(scanMode, cfg.scan_concurrency || "48"))}</div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 2. 端口管理（两种端口清单 + 黑白名单 + 分区规则全部集中在一处） -->
        <section class="panel settings-pane" data-tab="ports" hidden>
          <div class="panel-body settings-subpanes">
            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>端口清单</h4>
                  <p>统一管理回退扫描端口与系统端口分类，点击「查看端口」可展开完整清单</p>
                </div>
              </div>
              <div class="cfg-card-body" style="padding:6px 16px">
                <div class="port-item-row">
                  <div class="port-item-info">
                    <div class="cfg-switch-title">默认扫描端口范围</div>
                    <div class="help" style="margin-top:2px">无 Agent 或 Windows 主机自动回退使用；整机 UDP 仅探 53 / 123 / 161 / 1900 / 5353</div>
                  </div>
                  <div class="host-actions" style="gap:8px">
                    <button type="button" class="btn small" id="btnViewGPorts">查看端口 (${portCount})</button>
                    <button type="button" class="btn small" id="btnEditGPorts">编辑端口范围</button>
                  </div>
                  <div hidden>
                    <div class="port-view" id="gPortsView"></div>
                    <input type="hidden" id="gPorts" value="${esc(cfg.port_spec)}" />
                  </div>
                </div>

                <div class="port-item-row">
                  <div class="port-item-info">
                    <div class="cfg-switch-title">系统端口清单</div>
                    <div class="help" style="margin-top:2px">服务详情页开启「排除系统端口」后，这些端口将自动折叠不进入业务卡片</div>
                  </div>
                  <div class="host-actions" style="gap:8px">
                    <button type="button" class="btn small" id="btnViewGSystemPorts">查看端口 (${sysPortCount})</button>
                    <button type="button" class="btn small" id="btnEditGSystemPorts">编辑系统端口</button>
                  </div>
                  <div hidden>
                    <div class="port-view" id="gSystemPortsView"></div>
                    <input type="hidden" id="gSystemPorts" value="${esc(cfg.system_ports)}" />
                  </div>
                </div>
              </div>
            </div>

            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>全局黑 / 白名单与分区展示</h4>
                  <p>黑白名单对所有主机组生效，支持单端口与范围格式（如 <code>23,135-139</code>）</p>
                </div>
              </div>
              <div class="cfg-card-body">
                <div class="form-grid">
                  <div class="field">
                    <label>端口黑名单（全局排除）</label>
                    <input class="input mono" id="gBlacklist" placeholder="例如 23,135-139" value="${esc(cfg.blacklist)}" />
                    <div class="help">Agent 零扫发现与网络扫描均跳过黑名单端口，优先级高于白名单</div>
                  </div>
                  <div class="field">
                    <label>端口白名单（始终纳入）</label>
                    <input class="input mono" id="gWhitelist" placeholder="例如 3001,18080" value="${esc(cfg.whitelist)}" />
                    <div class="help">网络扫描时自动并入探测集；Agent 发现时豁免 49152+ 高位端口过滤</div>
                  </div>
                </div>

                <div class="switch-row cfg-switch-box" style="margin-top:14px">
                  <div>
                    <div class="cfg-switch-title">默认排除常见系统端口</div>
                    <div class="help" style="margin-top:2px">开启后，上方系统端口清单默认折叠不进入业务卡片，可在详情页随时展开恢复。</div>
                  </div>
                  <label class="switch"><input type="checkbox" id="gExclude" ${cfg.exclude_system === "1" ? "checked" : ""}/><span class="slider"></span></label>
                </div>

                <div class="field" style="margin-top:14px;max-width:360px">
                  <label>SSHD（22/TCP）展示方式</label>
                  <select class="select" id="gSshd">
                    <option value="separate" ${cfg.sshd_mode === "separate" ? "selected" : ""}>单独归类展示</option>
                    <option value="system" ${cfg.sshd_mode === "system" ? "selected" : ""}>归入系统端口</option>
                    <option value="hidden" ${cfg.sshd_mode === "hidden" ? "selected" : ""}>隐藏不展示</option>
                  </select>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 3. 告警与扩展 -->
        <section class="panel settings-pane" data-tab="display" hidden>
          <div class="panel-body settings-subpanes">
            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>告警阈值与页面刷新</h4>
                  <p>统一管理延迟警告线、失联判定默认值及浏览器页面刷新频率</p>
                </div>
              </div>
              <div class="cfg-card-body">
                <div class="form-grid">
                  <div class="field">
                    <label>响应延迟警告阈值（毫秒）</label>
                    <input class="input" id="gWarnRt" type="number" min="0" max="60000" value="${esc(cfg.warn_rt)}" />
                    <div class="help">TCP/UDP 响应耗时超过该阈值时服务卡标为「警告」（0–60000 ms）</div>
                  </div>
                  <div class="field">
                    <label>看板页面自动刷新间隔（秒）</label>
                    <input class="input" id="gRefresh" type="number" min="5" max="3600" value="${esc(cfg.refresh_interval)}" />
                    <div class="help">仅刷新浏览器页面展示数据，不会触发目标主机探测（5–3600 秒）</div>
                  </div>
                  <div class="field">
                    <label>端口失联时长（秒）</label>
                    <input class="input" id="gDuration" type="number" min="60" max="86400" step="30" value="${esc(cfg.alert_duration)}" />
                    <div class="help">开启下方 Zabbix 回写时用于生成触发器失联判定窗口（60–86400 秒）</div>
                  </div>
                  <div class="field">
                    <label>告警级别</label>
                    <select class="select" id="gSeverity">${Object.entries(sev).map(([v, l]) => `<option value="${v}" ${cfg.alert_severity === String(v) ? "selected" : ""}>${l}</option>`).join("")}</select>
                    <div class="help">对应 Zabbix 0–5 级告警严重性</div>
                  </div>
                </div>
              </div>
            </div>

            <div class="cfg-card">
              <div class="cfg-card-head">
                <div>
                  <h4>高级扩展与兼容开关</h4>
                  <p>默认全部关闭，无需改动客户主机或向 Zabbix 写入任何端口对象即可完整使用</p>
                </div>
              </div>
              <div class="cfg-card-body" style="display:flex;flex-direction:column;gap:12px">
                <div class="switch-row cfg-switch-box">
                  <div>
                    <div class="cfg-switch-title">Agent 只读补全（<code>biz.ports.info</code>）</div>
                    <div class="help" style="margin-top:2px">默认关闭。仅当目标机额外安装了 <code>agent/install-linux.sh</code> 时打开，用于补进程/PID/包版本；关闭不影响原生 <code>/proc/net</code> 零扫发现与协议指纹。</div>
                  </div>
                  <label class="switch"><input type="checkbox" id="gAgentEnrich" ${cfg.agent_enrich === "1" ? "checked" : ""}/><span class="slider"></span></label>
                </div>
                <div class="switch-row cfg-switch-box">
                  <div>
                    <div class="cfg-switch-title">向 Zabbix 回写端口 item（兼容旧告警）</div>
                    <div class="help" style="margin-top:2px">默认关闭：关闭状态下上方失联时长与告警级别仅保存在看板配置中，不会创建或改动 Zabbix 触发器。审计执行人由访问令牌自动映射。</div>
                  </div>
                  <label class="switch"><input type="checkbox" id="gZabbixPortItems" ${cfg.zabbix_port_items === "1" ? "checked" : ""}/><span class="slider"></span></label>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 4. 操作审计 -->
        <section class="panel settings-pane" data-tab="audit" hidden>
          <div class="panel-head">
            <h3>操作审计</h3>
          </div>
          <div class="panel-body" id="auditPaneBody"></div>
        </section>
      </div>`);
    hydrateIcons(document.getElementById("content"));
    activateSystemTab = bindSettingsTabs(initialTab);

    const saveBtn = document.getElementById("btnSaveGlobal");
    const dirtyFlag = document.getElementById("settingsDirtyFlag");
    const saveFeedback = document.getElementById("settingsSaveFeedback");
    let feedbackTimer = null;

    const collectGlobalPayload = () => ({
      port_spec: document.getElementById("gPorts").value.trim(),
      auto_scan: document.getElementById("gAutoScan").checked ? 1 : 0,
      auto_enroll: document.getElementById("gAutoEnroll").checked ? 1 : 0,
      interval: String(document.getElementById("gInterval").value ?? "").trim(),
      blacklist: document.getElementById("gBlacklist").value.trim(),
      whitelist: document.getElementById("gWhitelist").value.trim(),
      warn_rt: String(document.getElementById("gWarnRt").value ?? "").trim(),
      refresh_interval: String(document.getElementById("gRefresh").value ?? "").trim(),
      scan_mode: document.getElementById("gScanMode").value,
      collect_mode: document.getElementById("gCollectMode").value,
      scan_concurrency: String(document.getElementById("gConcurrency").value ?? "").trim(),
      agent_enrich: document.getElementById("gAgentEnrich").checked ? 1 : 0,
      exclude_system: document.getElementById("gExclude").checked ? 1 : 0,
      sshd_mode: document.getElementById("gSshd").value,
      system_ports: document.getElementById("gSystemPorts").value.trim(),
      alert_duration: String(document.getElementById("gDuration").value ?? "").trim(),
      alert_severity: String(document.getElementById("gSeverity").value ?? "").trim(),
      zabbix_port_items: document.getElementById("gZabbixPortItems").checked ? 1 : 0,
    });

    let savedSnapshot = JSON.stringify(collectGlobalPayload());
    let isSaving = false;

    const showSaveFeedback = (text, kind = "ok", autoHideMs = 4500) => {
      if (!saveFeedback) return;
      if (feedbackTimer) { clearTimeout(feedbackTimer); feedbackTimer = null; }
      saveFeedback.textContent = text;
      saveFeedback.className = `settings-save-feedback ${kind}`;
      saveFeedback.hidden = false;
      if (autoHideMs > 0) {
        feedbackTimer = setTimeout(() => { saveFeedback.hidden = true; }, autoHideMs);
      }
    };

    const syncDirtyState = () => {
      if (isSaving || !saveBtn) return;
      const dirty = JSON.stringify(collectGlobalPayload()) !== savedSnapshot;
      saveBtn.disabled = !dirty;
      saveBtn.classList.toggle("primary", dirty);
      if (dirtyFlag) dirtyFlag.hidden = !dirty;
      if (dirty && saveFeedback && saveFeedback.classList.contains("ok")) {
        saveFeedback.hidden = true;
      }
    };

    bindPortField({ inputId: "gPorts", viewId: "gPortsView", buttonId: "btnEditGPorts", title: "默认扫描端口范围", allowPresets: true });
    bindPortField({ inputId: "gSystemPorts", viewId: "gSystemPortsView", buttonId: "btnEditGSystemPorts", title: "系统端口清单" });

    // 统一绑定「查看端口 (N)」弹窗与计数同步
    const bindPortPreview = ({ inputId, viewId, viewBtnId, editBtnId, title, note }) => {
      const input = document.getElementById(inputId);
      const viewBtn = document.getElementById(viewBtnId);
      const hiddenView = document.getElementById(viewId);
      const syncCount = () => {
        if (viewBtn && input) viewBtn.textContent = `查看端口 (${countSpecPorts(input.value)})`;
      };
      if (viewBtn) {
        viewBtn.addEventListener("click", () => {
          openModal(
            title,
            `<div class="port-view" id="modalPortsPreview"></div>
             ${note ? `<div class="help" style="margin-top:10px">${note}</div>` : ""}`,
            `<button type="button" class="btn" id="modalPortsEdit">编辑</button><button type="button" class="btn primary" id="modalPortsClose">关闭</button>`,
          );
          renderPortView(document.getElementById("modalPortsPreview"), input ? input.value : "", input?.dataset.dirty === "1");
          document.getElementById("modalPortsClose")?.addEventListener("click", closeModal);
          document.getElementById("modalPortsEdit")?.addEventListener("click", () => {
            closeModal();
            document.getElementById(editBtnId)?.click();
          });
        });
      }
      if (hiddenView && typeof MutationObserver !== "undefined") {
        new MutationObserver(() => {
          syncCount();
          syncDirtyState();
        }).observe(hiddenView, { childList: true, subtree: true });
      }
    };

    bindPortPreview({
      inputId: "gPorts",
      viewId: "gPortsView",
      viewBtnId: "btnViewGPorts",
      editBtnId: "btnEditGPorts",
      title: "默认扫描端口范围",
      note: "无 Agent 或 Windows 主机自动回退使用此清单；整机 UDP 探测自动收敛至 53 / 123 / 161 / 1900 / 5353。",
    });
    bindPortPreview({
      inputId: "gSystemPorts",
      viewId: "gSystemPortsView",
      viewBtnId: "btnViewGSystemPorts",
      editBtnId: "btnEditGSystemPorts",
      title: "系统端口清单",
      note: "这些端口可在服务详情页一键排除，不纳入业务服务卡片。",
    });

    document.querySelectorAll(".settings-panes input, .settings-panes select").forEach((el) => {
      el.addEventListener("change", syncDirtyState);
      if (el.tagName === "INPUT" && el.type !== "checkbox" && el.type !== "hidden") {
        el.addEventListener("input", syncDirtyState);
      }
    });

    const collectInput = document.getElementById("gCollectMode");
    document.querySelectorAll("#gCollectModeCards [data-collect-mode]").forEach((card) => {
      card.addEventListener("click", () => {
        if (!collectInput) return;
        collectInput.value = card.dataset.collectMode;
        document.querySelectorAll("#gCollectModeCards [data-collect-mode]").forEach((c) => {
          const on = c === card;
          c.classList.toggle("on", on);
          c.setAttribute("aria-checked", on ? "true" : "false");
        });
        syncDirtyState();
      });
    });

    const modeInput = document.getElementById("gScanMode");
    const concInput = document.getElementById("gConcurrency");
    const concHint = document.getElementById("gConcurrencyHint");
    const syncConcurrencyHint = () => {
      if (concHint && modeInput && concInput) {
        concHint.textContent = formatEffectiveConcurrency(modeInput.value, concInput.value);
      }
    };
    document.querySelectorAll("#gScanModeCards [data-mode]").forEach((card) => {
      card.addEventListener("click", () => {
        if (!modeInput) return;
        modeInput.value = card.dataset.mode;
        document.querySelectorAll("#gScanModeCards [data-mode]").forEach((c) => {
          const on = c === card;
          c.classList.toggle("on", on);
          c.setAttribute("aria-checked", on ? "true" : "false");
        });
        syncConcurrencyHint();
        syncDirtyState();
      });
    });
    concInput?.addEventListener("input", syncConcurrencyHint);

    const intervalInput = document.getElementById("gInterval");
    const intervalHint = document.getElementById("gIntervalHint");
    const syncIntervalPresets = () => {
      const cur = String(intervalInput.value || "").trim();
      document.querySelectorAll("#gIntervalPresets [data-sec]").forEach((btn) => {
        btn.classList.toggle("on", btn.dataset.sec === cur);
      });
      intervalHint.textContent = `${formatDurationZh(cur)}（范围 60–86400 秒；分组或单主机未单独覆盖时默认生效）`;
    };
    intervalInput.addEventListener("input", syncIntervalPresets);
    document.querySelectorAll("#gIntervalPresets [data-sec]").forEach((btn) => {
      btn.addEventListener("click", () => {
        intervalInput.value = btn.dataset.sec;
        syncIntervalPresets();
        syncDirtyState();
      });
    });

    syncDirtyState();

    saveBtn.addEventListener("click", async () => {
      if (saveBtn.disabled || isSaving) return;
      const payload = collectGlobalPayload();
      const autoScan = payload.auto_scan;
      isSaving = true;
      saveBtn.disabled = true;
      saveBtn.innerHTML = '<span class="spinner"></span> 保存中…';
      try {
        await api("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
        await P().loadSettings(true);
        document.getElementById("gPorts").dataset.dirty = "0";
        document.getElementById("gSystemPorts").dataset.dirty = "0";
        savedSnapshot = JSON.stringify(collectGlobalPayload());
        const latestSched = await api("/api/scheduler/status").catch(() => null);
        const badgeEl = document.getElementById("schedStatusBadge");
        if (badgeEl) badgeEl.innerHTML = renderSchedulerBadge(latestSched, autoScan === 1);
        const scanDesc = autoScan ? formatDurationZh(payload.interval) : "后台自动扫描已暂停";
        const hhmmss = new Date().toTimeString().slice(0, 8);
        showSaveFeedback(`已保存 · ${hhmmss}`, "ok", 5000);
        toast(`全局配置已保存（${scanDesc}，页面刷新 ${STATE.refreshSeconds}s）`);
        saveBtn.classList.remove("primary");
        saveBtn.innerHTML = `${icon("check")} 已保存`;
        hydrateIcons(saveBtn);
        setTimeout(() => {
          if (isSaving) return;
          saveBtn.innerHTML = `${icon("check")} 保存全局配置`;
          hydrateIcons(saveBtn);
          syncDirtyState();
        }, 1600);
      } catch (err) {
        showSaveFeedback(`保存失败：${err.message}`, "bad", 6000);
        toast(err.message, "bad");
        saveBtn.innerHTML = `${icon("check")} 保存全局配置`;
        hydrateIcons(saveBtn);
      } finally {
        isSaving = false;
        syncDirtyState();
      }
    });
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state">加载失败：${esc(err.message)}</div>`);
  }
}

function bindSettingsTabs(initialTab = null) {
  const bar = document.getElementById("settingsTabs");
  if (!bar) return null;
  const buttons = [...bar.querySelectorAll(".settings-tab")];
  const panes = [...document.querySelectorAll(".settings-pane")];
  const ids = buttons.map((btn) => btn.dataset.tab);
  if (!ids.length) return null;
  let stored = null;
  try { stored = localStorage.getItem("portal.settings.tab"); } catch (err) { stored = null; }
  const labelMap = { probe: "扫描与调度", ports: "端口管理", display: "告警与扩展", audit: "操作审计" };
  const activate = (id) => {
    const target = ids.includes(id) ? id : ids[0];
    buttons.forEach((btn) => {
      const on = btn.dataset.tab === target;
      btn.classList.toggle("on", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    panes.forEach((pane) => { pane.hidden = pane.dataset.tab !== target; });
    const hideSave = target === "audit";
    const saveActions = document.getElementById("settingsSaveActions");
    if (saveActions) saveActions.hidden = hideSave;
    breadcrumb([{ label: "系统管理", hash: "#/system/probe" }, { label: labelMap[target] || target }]);
    if (target === "audit") mountAuditPane(document.getElementById("auditPaneBody"));
    try { localStorage.setItem("portal.settings.tab", target); } catch (err) { /* 忽略隐私模式写入失败 */ }
  };
  buttons.forEach((btn) => btn.addEventListener("click", () => activate(btn.dataset.tab)));
  activate(initialTab || stored || ids[0]);
  return activate;
}

export { renderSettings, bindSettingsTabs };
