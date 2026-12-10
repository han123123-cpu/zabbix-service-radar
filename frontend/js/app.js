/* 应用入口：鉴权、路由、自动刷新、扫描编排、配置抽屉与启动。
 * 视图与组件已拆到 views/ 与 components/，通过 window.Portal 共享动作。
 */
import { STATE, selectionFor, clearSelection, SEVERITY_FALLBACK, STATUS_TEXT } from "./state.js";
import { api, authToken, setUnauthorizedHandler } from "./api.js";
import {
  hydrateIcons, toast, esc, formatLocal, timeAgo, setContent, withDemo,
} from "./ui.js";
import {
  renderOverview, updateSideKpis, hydrateSideKpisCache, refreshSideKpis, clearSideKpis,
} from "./views/overview.js";
import { renderHosts } from "./views/hosts.js";
import { renderScope } from "./views/scope.js";
import { renderManage } from "./views/manage.js";
import { renderTemplates } from "./views/templates.js";
import { preferredAssetsTab } from "./views/assets.js";
import { renderSearch } from "./views/search.js";
import { renderServices } from "./views/services.js";
import { renderAudit } from "./views/audit.js";
import { renderSettings } from "./views/settings.js";
import { openDrawer, closeDrawer } from "./components/drawer.js";
import { openModal, closeModal, askConfirm } from "./components/modal.js";
import { renderChart, renderStatusStrip } from "./components/chart.js";
import { splitPortEntries, portEntrySize, openPortEditor, bindPortField } from "./components/portEditor.js";

function setAuthActionsEnabled(enabled) {
  if (!enabled) setScanBusy(false);
  ["btnRefresh", "btnScanAll"].forEach((id) => {
    const btn = document.getElementById(id);
    if (!btn) return;
    if (enabled) {
      btn.disabled = false;
      if (btn.dataset.authTitle !== undefined) {
        btn.title = btn.dataset.authTitle;
        delete btn.dataset.authTitle;
      }
    } else {
      if (btn.dataset.authTitle === undefined) btn.dataset.authTitle = btn.title || "";
      btn.disabled = true;
      btn.title = "需要访问令牌";
    }
  });
}

function unauthorizedState() {
  setContent(`<div class="empty-state auth-empty">
    <span class="big">🔒</span>
    <div style="font-weight:600;color:var(--ink-2)">这些数据需要访问令牌</div>
    <div style="margin-top:4px">令牌只保存在当前标签页，关闭后自动失效</div>
    <button class="btn primary" id="btnGoAuth" style="margin-top:12px">输入令牌</button>
  </div>`);
  setAuthActionsEnabled(false);
  const btn = document.getElementById("btnGoAuth");
  if (btn) btn.addEventListener("click", () => {
    showAuthBar("请输入访问令牌");
    const input = document.getElementById("authToken");
    if (input) input.focus();
  });
}

function showAuthBar(message) {
  const bar = document.getElementById("authBar");
  if (!bar) return;
  bar.hidden = false;
  const err = document.getElementById("authErr");
  // 不传 message 时保留已有提示，避免通用 401 覆盖“登录已过期”这类更具体的信息
  if (err && message !== undefined) err.textContent = message;
  const input = document.getElementById("authToken");
  if (input && !input.value) input.focus();
}

function hideAuthBar() {
  const bar = document.getElementById("authBar");
  if (bar) bar.hidden = true;
  const err = document.getElementById("authErr");
  if (err) err.textContent = "";
}

function applyZabbixHomeLink(url) {
  const link = document.getElementById("sideZabbixHome");
  if (!link) return;
  const clean = String(url || "").trim();
  if (clean && /^https?:\/\//i.test(clean)) {
    link.href = clean;
    link.hidden = false;
  } else {
    link.hidden = true;
  }
}

async function refreshSidebarDiagnostics() {
  try {
    if (!authToken()) {
      document.getElementById("sideMeta").textContent = "待令牌验证";
      applyZabbixHomeLink("");
      return;
    }
    const health = await api("/api/diagnostics");
    applyZabbixHomeLink(health.zabbix_frontend);
    let groupTotal = health.groups;
    let hostTotal = health.hosts;
    // 侧栏与顶部 KPI 同源：诊断接口报的是 Zabbix 全量主机，含未纳管/演示，不能直接当纳管数
    try {
      const summary = await api(withDemo("/api/summary"));
      groupTotal = summary.group_total;
      hostTotal = summary.host_total;
    } catch (e) { /* 摘要失败时退回 Zabbix 全量口径 */ }
    document.getElementById("sideMeta").textContent =
      `Zabbix ${health.zabbix_version || "?"} · ${groupTotal ?? "?"} 组 / ${hostTotal ?? "?"} 主机`;
  } catch (e) { /* ignore */ }
}

async function saveAuthToken() {
  const input = document.getElementById("authToken");
  const err = document.getElementById("authErr");
  const token = (input && input.value || "").trim();
  if (!token) {
    if (err) err.textContent = "请输入令牌";
    return;
  }
  try {
    const res = await fetch("/api/auth/check", { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) {
      if (err) err.textContent = "令牌无效，请重试";
      return;
    }
    sessionStorage.setItem("portal.token", token);
    STATE.authExpired = false;
    hideAuthBar();
    // 全站令牌后 /api/settings 也要鉴权：授权成功必须先补加载，否则倒计时和端口范围一直是兜底值
    try { await loadSettings(true); } catch (e) { /* 设置加载失败不阻断进入 */ }
    refreshSidebarDiagnostics();
    STATE.countdown = STATE.refreshSeconds;
    updateRefreshLabel();
    setAuthActionsEnabled(true);
    toast("令牌已验证");
    route();
  } catch (e) {
    if (err) err.textContent = "校验失败：网络异常";
  }
}

function initAuthBar() {
  const btn = document.getElementById("authSave");
  const input = document.getElementById("authToken");
  if (btn) btn.addEventListener("click", saveAuthToken);
  if (input) input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") saveAuthToken();
  });
  const stored = authToken();
  if (stored) {
    fetch("/api/auth/check", { headers: { Authorization: `Bearer ${stored}` } })
      .then((res) => {
        if (!res.ok) {
          sessionStorage.removeItem("portal.token");
          STATE.authExpired = true;
          clearSideKpis();
          showAuthBar("登录已过期，请重新输入令牌");
        }
      })
      .catch(() => {});
  }
}

/* ------------------------------------------------------------------ 路由 */
async function route() {
  const hash = location.hash.replace(/^#\/?/, "");
  const parts = hash.split("/").filter(Boolean);
  const head = parts[0] || "";
  const navKey = ["assets", "scope", "manage"].includes(head) ? "assets"
    : ["system", "settings", "audit"].includes(head) ? "system"
    : head === "search" ? "search"
    : "board";
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.nav === navKey));

  // 系统管理（兼容旧路由 #/settings 与 #/audit）
  if (head === "audit") { STATE.view = "system"; return renderSettings("audit"); }
  if (head === "settings") { STATE.view = "system"; return renderSettings(parts[1] || null); }
  if (head === "system") { STATE.view = "system"; return renderSettings(parts[1] || null); }

  // 资产管理（兼容旧路由 #/scope 与 #/manage）
  if (head === "scope") { STATE.view = "assets"; return renderScope(parts[1] || null); }
  if (head === "manage") { STATE.view = "assets"; return renderManage(parts[1] || null); }
  if (head === "assets") {
    STATE.view = "assets";
    const sub = parts[1] || preferredAssetsTab();
    if (sub === "manage") return renderManage(parts[2] || null);
    if (sub === "templates") return renderTemplates();
    return renderScope(parts[2] || null);
  }

  if (head === "search") { STATE.view = "search"; return renderSearch(); }
  if (head === "group" && parts[1]) { STATE.view = "board"; STATE.group = parts[1]; STATE.host = null; return renderHosts(parts[1]); }
  if (head === "host" && parts[1]) { STATE.view = "board"; STATE.host = parts[1]; STATE.group = null; return renderServices(parts[1]); }
  STATE.view = "board"; STATE.group = null; STATE.host = null;
  return renderOverview();
}

/* 只有真正发生导航才清空勾选；定时刷新走 route() 不会清 */
window.addEventListener("hashchange", () => {
  closeDrawer();
  closeModal();
  clearSelection();
  route();
});

document.addEventListener("click", (event) => {
  const nav = event.target.closest("[data-navhash]");
  if (nav) { location.hash = nav.dataset.navhash; return; }
  const navBtn = event.target.closest(".nav-item");
  if (navBtn) {
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.remove("active"));
    navBtn.classList.add("active");
    location.hash = navBtn.dataset.nav === "board" ? "#/groups" : `#/${navBtn.dataset.nav}`;
  }
});

/* ------------------------------------------------------------------ 自动刷新 */
function refreshSoft() {
  const y = window.scrollY;
  const run = Promise.resolve(route());
  return run.then(() => requestAnimationFrame(() => window.scrollTo(0, y)));
}

function initAutoRefresh() {
  document.getElementById("autoRefresh").addEventListener("change", (e) => {
    STATE.autoRefresh = e.target.checked;
    STATE.countdown = STATE.refreshSeconds;
    updateRefreshLabel();
  });
  document.getElementById("btnRefresh").addEventListener("click", () => {
    STATE.countdown = STATE.refreshSeconds;
    refreshSoft();
  });
  document.getElementById("btnScanAll").addEventListener("click", () => scanAllVisible());

  STATE.timer = setInterval(() => {
    if (!STATE.autoRefresh) { updateRefreshLabel(); return; }
    // 四个早退：标签页不可见、无令牌、不在看板页、有浮层或正在输入，都不发起请求
    if (document.hidden) return;
    if (!authToken()) { STATE.countdown = STATE.refreshSeconds; updateRefreshLabel(); return; }
    if (STATE.view !== "board") { STATE.countdown = STATE.refreshSeconds; updateRefreshLabel(); return; }
    if (STATE.scanning) { STATE.countdown = STATE.refreshSeconds; updateRefreshLabel(); return; }
    const active = document.activeElement;
    const typing = active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
    const overlay = document.querySelector(".drawer.show, .modal.show");
    if (typing || overlay) { STATE.countdown = STATE.refreshSeconds; updateRefreshLabel(); return; }
    STATE.countdown -= 1;
    if (STATE.countdown <= 0) {
      STATE.countdown = STATE.refreshSeconds;
      refreshSoft();
    }
    updateRefreshLabel();
  }, 1000);
}

function initDemoToggle() {
  // 演示环境入口已隐藏，强制关闭并清理历史残留状态，避免展示虚拟演示主机
  STATE.showDemo = false;
  try { localStorage.removeItem("portal.showDemo"); } catch (_) {}
  const input = document.getElementById("toggleDemo");
  const wrap = document.getElementById("demoToggleWrap");
  if (input) input.checked = false;
  if (wrap) {
    wrap.hidden = true;
    wrap.classList.remove("on");
  }
}

function updateRefreshLabel() {
  const label = document.getElementById("refreshLabel");
  if (!label) return;
  if (!STATE.autoRefresh) label.textContent = "手动刷新";
  else if (STATE.view !== "board") label.textContent = "看板外暂停";
  else label.textContent = `自动刷新 ${STATE.countdown}s`;
}

async function loadSettings(force = false) {
  if (STATE.settings.port_spec && !force) return STATE.settings;
  const data = await api("/api/settings");
  STATE.settings = data.settings;
  STATE.severityLabels = data.severity_labels || SEVERITY_FALLBACK;
  STATE.refreshSeconds = parseInt(data.settings.refresh_interval || "30", 10);
  STATE.countdown = STATE.refreshSeconds;
  updateRefreshLabel();
  return STATE.settings;
}


function portSpecCount(spec) {
  // 复用端口编辑器的条目计算，单端口和 1-1024 这类范围都算得进去
  return splitPortEntries(spec).reduce((sum, entry) => sum + portEntrySize(entry), 0);
}

function setScanBusy(busy) {
  STATE.scanning = busy;
  const btn = document.getElementById("btnScanAll");
  if (btn) { btn.disabled = busy; btn.classList.toggle("busy", busy); }
}

async function runScanRequest(hostids) {
  toast(`正在扫描 ${hostids.length} 台主机（端口探测）…`);
  const result = await api("/api/hosts/batch/scan", { method: "POST", body: JSON.stringify({ hostids }) });
  const results = result.results || [];
  const ok = results.filter((r) => r.ok).length;
  const failures = results.filter((r) => !r.ok);
  const open = results.reduce((sum, r) => sum + (r.open_ports || 0), 0);
  const truncated = results.filter((r) => r.truncated).length;
  if (!ok) {
    toast(`扫描失败：0/${hostids.length} 台成功`, "bad");
  } else {
    toast(`扫描完成：${ok}/${hostids.length} 台成功，共发现 ${open} 个开放端口${truncated ? `（${truncated} 台触发 8000 端口上限）` : ""}`, failures.length ? "warn" : "ok");
  }
  if (failures.length) showScanFailures(failures);
  refreshSideKpis();
  return result;
}

/* 扫描失败明细：逐台给原因；缺 IP 的直接给补录入口。 */
function showScanFailures(failures) {
  const names = {};
  (STATE.hosts || []).forEach((h) => { names[h.hostid] = h.name; });
  openModal(`扫描失败明细 · ${failures.length} 台`, `
    <table class="table"><thead><tr><th>主机</th><th>原因</th><th></th></tr></thead><tbody>
    ${failures.map((r) => {
      const needsIp = /IP/.test(r.message || "");
      return `<tr><td>${esc(names[r.hostid] || r.hostid)}</td><td>${esc(r.message || "未知原因")}</td>
        <td>${needsIp ? `<button class="link-btn" data-fix-ip="${esc(r.hostid)}">补录 IP</button>` : ""}</td></tr>`;
    }).join("")}
    </tbody></table>`,
    '<button class="btn primary" id="modalCancel">知道了</button>');
  document.getElementById("modalCancel").addEventListener("click", closeModal);
  document.querySelectorAll("#modalBody [data-fix-ip]").forEach((btn) => btn.addEventListener("click", async () => {
    closeModal();
    await openHostConfig(btn.dataset.fixIp);
    const ipInput = document.getElementById("cfgIp");
    if (ipInput) ipInput.focus();
  }));
}

async function scanHosts(hostids) {
  if (STATE.scanning) { toast("已有扫描任务进行中，请稍候", "bad"); return null; }
  setScanBusy(true);
  try { return await runScanRequest(hostids); } finally { setScanBusy(false); }
}

async function scanAllVisible() {
  if (STATE.scanning) { toast("已有扫描任务进行中，请稍候", "bad"); return; }
  setScanBusy(true);
  try {
    // 始终拉取无筛选的全量主机组与主机，避免受总览页搜索/状态筛选缓存影响
    const overview = await api(withDemo("/api/overview?q=&status=all"));
    const groups = overview.groups || [];
    const groupData = await Promise.all(groups.map((g) => api(withDemo(`/api/groups/${g.groupid}/hosts?q=&status=all`))));
    const allHosts = groupData.flatMap((g) => g.hosts || []);
    const hostids = [...new Set(allHosts.filter((h) => h.managed).map((h) => h.hostid))];
    const skipped = new Set(allHosts.map((h) => h.hostid)).size - hostids.length;
    if (!hostids.length) { toast("没有已纳管的主机，请先在「资产管理 → 纳管范围」中勾选主机组和主机", "bad"); return; }
    if (skipped) toast(`已跳过 ${skipped} 台未纳管主机`);
    const portCap = portSpecCount((STATE.settings && STATE.settings.port_spec) || "");
    const ok = await askConfirm(
      "确认全量扫描",
      `<p>即将对全部 <b>${hostids.length}</b> 台已纳管主机执行端口与版本探测（最多 8 线程并行）。</p>
       <ul class="confirm-list">
         <li>Linux 被动 Agent 优先零扫发现监听端口，其余主机按生效配置探测（单机上限 8000 端口${portCap ? `，当前全局 ${portCap} 个` : ""}）</li>
         <li>不修改客户机配置，默认不向 Zabbix 写入新监控项</li>
         <li>扫描期间自动刷新暂停，完成后恢复</li>
       </ul>`,
      `开始扫描 ${hostids.length} 台`,
    );
    if (!ok) return;
    await runScanRequest(hostids);
    await refreshSoft();
  } catch (err) { toast(err.message, "bad"); } finally { setScanBusy(false); }
}

async function retestPort(hostid, proto, port) {
  toast(`正在重测 ${port}/${proto.toUpperCase()}…`);
  try {
    const result = await api(`/api/hosts/${hostid}/scan`, {
      method: "POST",
      body: JSON.stringify({ ports: [Number(port)], protos: [proto] }),
    });
    const y = window.scrollY;
    await renderServices(hostid);
    requestAnimationFrame(() => window.scrollTo(0, y));
    if (result.ok) {
      const svc = (STATE.detail && STATE.detail.services || []).find(
        (s) => s.proto === proto && String(s.port) === String(port),
      );
      toast(`已重测 ${port}/${proto.toUpperCase()}：${svc ? STATUS_TEXT[svc.status] || svc.status : "已更新"}（本次仅探测 1 个端口）`);
    } else {
      toast(result.message, "bad");
    }
  } catch (err) { toast(err.message, "bad"); }
}

/* ------------------------------------------------------------------ 趋势弹窗 */
async function openHistory(hostid, proto, port, service) {
  openModal(`端口趋势 · ${port}/${proto.toUpperCase()} ${service ? "· " + esc(service) : ""}`, '<div class="loading-block"><span class="spinner"></span> 加载历史…</div>', "");
  try {
    const data = await api(`/api/hosts/${hostid}/history/${proto}/${port}`);
    const zabbixPoints = data.zabbix || [];
    const localPoints = (data.local || []).map((p) => ({ ts: new Date(p.ts.replace(" ", "T")).getTime(), value: p.rt_ms }));
    const useLocal = localPoints.length > 0 || !zabbixPoints.length;
    const points = useLocal ? localPoints : zabbixPoints.map((p) => ({ ts: p.clock * 1000, value: p.value }));
    const statuses = data.local.map((p) => ({ ts: new Date(p.ts.replace(" ", "T")).getTime(), status: p.status }));
    document.getElementById("modalBody").innerHTML = `
      <div class="kv">
        <dt>数据来源</dt><dd>${useLocal ? "看板探测历史（每次扫描记录）" : "Zabbix 历史库（biz.port.rt，无响应记为 0）"}</dd>
        <dt>采样点数</dt><dd>${points.length}</dd>
        <dt>当前状态</dt><dd>${statuses.length ? STATUS_TEXT[statuses[statuses.length - 1].status] || statuses[statuses.length - 1].status : "—"}</dd>
      </div>
      <div class="chart-box">
        <div class="chart-legend"><span>${useLocal ? "响应延迟（看板采集）" : "响应延迟（Zabbix 兜底，无响应记为 0）"} (ms)</span><span>最近 ${points.length} 次</span></div>
        ${renderChart(points)}
      </div>
      <div class="chart-box">
        <div class="chart-legend"><span>状态时间线</span><span>绿 正常 / 黄 警告 / 红 异常</span></div>
        ${renderStatusStrip(statuses)}
      </div>`;
  } catch (err) {
    document.getElementById("modalBody").innerHTML = `<div class="empty-state">加载失败：${esc(err.message)}</div>`;
  }
}

function fmtBytes(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(i ? 1 : 0)} ${units[i]}`;
}

function fmtUptime(value) {
  const total = Number(value);
  if (!Number.isFinite(total)) return String(value);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const mins = Math.floor((total % 3600) / 60);
  return `${days ? days + " 天 " : ""}${hours} 小时 ${mins} 分`;
}


async function openHostConfig(hostid) {
  try {
    const data = await api(`/api/hosts/${hostid}/config`);
    const cfg = data.config;
    document.getElementById("drawerTitle").textContent = `扫描与告警配置 · ${data.host.name}`;
    document.getElementById("drawerSub").textContent = "修改后仅影响该主机，保存即写入服务端扫描计划";
    document.getElementById("drawerBody").innerHTML = configForm(cfg, "host", data.settings, data.host, { ownCollectMode: (data.own && data.own.collect_mode) || "" });
    document.getElementById("drawerFoot").innerHTML = `
      <button class="btn small danger" id="btnDisableHost">${data.config.enabled ? "停用监控" : "启用监控"}</button>
      <div style="flex:1"></div>
      <button class="btn" id="btnCancelConfig">取消</button>
      <button class="btn primary" id="btnSaveConfig">保存并生效</button>`;
    bindConfigForm(hostid, "host");
    document.getElementById("btnSaveConfig").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const payload = collectConfigForm();
      btn.disabled = true; const orig = btn.textContent; btn.textContent = "保存中…";
      try {
        await api(`/api/hosts/${hostid}/config`, { method: "PUT", body: JSON.stringify(payload) });
        toast(payload.ip ? "配置已保存（探测 IP 以主机级为准）" : "配置已保存");
        closeDrawer();
        if (STATE.host) renderServices(STATE.host); else if (STATE.group) renderHosts(STATE.group);
      } catch (err) {
        toast(err.message, "bad");
        btn.disabled = false; btn.textContent = orig;
      }
    });
    document.getElementById("btnDisableHost").addEventListener("click", async () => {
      const disable = data.config.enabled;
      const ok = await askConfirm(disable ? "停用该主机监控" : "启用该主机监控", `<p>${disable ? "停用后将停止端口探测与告警生成。" : "启用后将恢复周期性探测。"}</p>`, disable ? "停用" : "启用", { danger: !!disable });
      if (!ok) return;
      try {
        await api(`/api/hosts/${hostid}/config`, { method: "PUT", body: JSON.stringify({ enabled: disable ? 0 : 1 }) });
        toast(disable ? "已停用" : "已启用");
        closeDrawer();
        if (STATE.host) renderServices(STATE.host); else if (STATE.group) renderHosts(STATE.group);
      } catch (err) { toast(err.message, "bad"); }
    });
    openDrawer();
  } catch (err) { toast(err.message, "bad"); }
}

async function openGroupConfig(groupid) {
  try {
    const [data, settings, hostsData] = await Promise.all([
      api(`/api/groups/${groupid}/config`), loadSettings(), api(`/api/groups/${groupid}/hosts`),
    ]);
    const managedCount = (hostsData.hosts || []).filter((h) => h.managed).length;
    const applicableCount = (hostsData.hosts || []).filter((h) => h.managed && h.cfg_source !== "host").length;
    const cfg = { ...settings, ...Object.fromEntries(Object.entries(data.config || {}).filter(([, v]) => v !== null)) };
    document.getElementById("drawerTitle").textContent = `分组扫描配置`;
    document.getElementById("drawerSub").textContent = "默认只保存分组默认值；是否下发到组内在管主机由你在底部勾选决定";
    document.getElementById("drawerBody").innerHTML = configForm(cfg, "group", settings, null, { managedCount, applicableCount, ownCollectMode: (data.config && data.config.collect_mode) || "" });
    document.getElementById("drawerFoot").innerHTML = `
      <div style="flex:1"></div>
      <button class="btn" id="btnCancelConfig">取消</button>
      <button class="btn primary" id="btnSaveConfig">保存</button>`;
    bindConfigForm(groupid, "group");
    document.getElementById("btnSaveConfig").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      const payload = collectConfigForm();
      payload.apply_to_hosts = document.getElementById("cfgApplyHosts").checked;
      btn.disabled = true; const orig = btn.textContent; btn.textContent = "保存中…";
      try {
        const res = await api(`/api/groups/${groupid}/config`, { method: "PUT", body: JSON.stringify(payload) });
        toast(payload.apply_to_hosts
          ? `分组配置已保存，并下发到 ${(res.apply && res.apply.hosts) ?? 0} 台在管主机`
          : "分组配置已保存（未下发到主机，仅影响未单独覆盖的主机）");
        closeDrawer();
        if (STATE.host) renderServices(STATE.host); else if (STATE.group) renderHosts(STATE.group);
      } catch (err) {
        toast(err.message, "bad");
        btn.disabled = false; btn.textContent = orig;
      }
    });
    openDrawer();
  } catch (err) { toast(err.message, "bad"); }
}

const CFG_FIELD_LABELS = {
  port_spec: "端口范围", interval: "扫描频率", protos: "探测协议", exclude_system: "系统端口",
  sshd_mode: "SSHD 展示", collect_mode: "采集策略", alert_duration: "失联时长", alert_severity: "告警级别", enabled: "监控开关",
  scan_mode: "探测模式", scan_concurrency: "并发连接数", blacklist: "端口黑名单",
  whitelist: "端口白名单", warn_rt: "延迟告警阈值", refresh_interval: "自动刷新间隔",
  system_ports: "系统端口清单", actor: "操作人",
};

/** 显示每个字段最终生效的层级：主机级 / 分组 X / 全局。 */
function configSourceNote(cfg, host) {
  const sources = cfg.sources || {};
  const names = {};
  ((host && host.groups) || []).forEach((g) => { names[g.groupid] = g.name; });
  const hostFields = [];
  const globalFields = [];
  const groupBuckets = {};
  Object.entries(sources).forEach(([field, src]) => {
    const label = CFG_FIELD_LABELS[field] || field;
    if (src.level === "host") hostFields.push(label);
    else if (src.level === "group") {
      const gid = src.groupid;
      if (!groupBuckets[gid]) groupBuckets[gid] = { name: names[gid] || `分组 ${gid}`, fields: [] };
      groupBuckets[gid].fields.push(label);
    } else globalFields.push(label);
  });
  const parts = [];
  if (hostFields.length) parts.push(`主机级（${hostFields.join("、")}）`);
  Object.values(groupBuckets).forEach((g) => parts.push(`${g.name}（${g.fields.join("、")}）`));
  if (globalFields.length) parts.push(`全局（${globalFields.join("、")}）`);
  if (!parts.length) return "";
  return `<div class="cfg-source">当前生效：${parts.join(" · ")}</div>`;
}

function configForm(cfg, kind, settings, host, extra = {}) {
  const sev = STATE.severityLabels && Object.keys(STATE.severityLabels).length ? STATE.severityLabels : SEVERITY_FALLBACK;
  const enabled = cfg.enabled === 0 ? false : true;
  return `
    ${kind === "host" ? configSourceNote(cfg, host) : ""}
    ${kind === "host" ? `
    <div class="form-section">
      <h4>探测目标</h4>
      ${host && !host.ip ? '<div class="scope-warning">该主机还没有 IP，无法执行扫描。请补录 IP 或域名后保存。</div>' : ""}
      <div class="field">
        <label for="cfgIp">探测 IP / 域名（主机级）</label>
        <input class="input" id="cfgIp" value="${esc((host && host.ip) || "")}" placeholder="如 192.168.1.10 或 db.internal" />
        <div class="help">默认使用 Zabbix 登记的接口 IP；此处填写后以主机级为准，仅看板使用，不回写 Zabbix。</div>
      </div>
    </div>` : ""}
    <div class="form-section">
      <h4>扫描范围与频率</h4>
      <p>默认纯扫描：端口探测和版本识别都在看板侧完成，业务主机不需要安装任何东西。启用 Agent 只读补全后，才会额外读取监听端口对应的进程与包版本。</p>
      <div class="field" style="margin-bottom:12px">
        <label for="cfgCollectMode">采集策略（三模式可覆盖）</label>
        <select class="select" id="cfgCollectMode">
          <option value="" ${!extra.ownCollectMode ? "selected" : ""}>继承上级（当前生效：${cfg.collect_mode === "zabbix" ? "仅 Zabbix 模板（零发包）" : cfg.collect_mode === "radar" ? "仅 Service Radar" : "自动混合"}）</option>
          <option value="hybrid" ${extra.ownCollectMode === "hybrid" ? "selected" : ""}>自动混合（增强脚本优先 → 原生模板兜底 → 无模板时 Radar 直扫）</option>
          <option value="radar" ${extra.ownCollectMode === "radar" ? "selected" : ""}>仅 Service Radar 探测（纯直连，不读模板）</option>
          <option value="zabbix" ${extra.ownCollectMode === "zabbix" ? "selected" : ""}>仅 Zabbix 模板（零网络发包）</option>
        </select>
      </div>
      <div class="field">
        <label>扫描端口范围</label>
        <div class="port-view" id="cfgPortsView"></div>
        <input type="hidden" id="cfgPorts" value="${esc(cfg.port_spec || "")}" />
        <div style="margin-top:8px"><button class="btn small" id="btnEditCfgPorts">编辑端口范围</button></div>
        <div class="help">单端口填 8080；端口范围填 8000-8090，一行一个。</div>
      </div>
      <div class="form-grid">
        <div class="field">
          <label>扫描频率（秒）</label>
          <input class="input" id="cfgInterval" type="number" min="30" step="10" value="${esc(cfg.interval || 300)}" />
          <div class="preset-row">
            <button data-interval="60">1 分钟</button><button data-interval="300">5 分钟</button><button data-interval="900">15 分钟</button>
          </div>
        </div>
        <div class="field">
          <label>探测协议</label>
          <div class="chips" id="cfgProtos">
            <button class="chip ${String(cfg.protos || "").includes("tcp") ? "on" : ""}" data-proto="tcp">TCP</button>
            <button class="chip ${String(cfg.protos || "").includes("udp") ? "on" : ""}" data-proto="udp">UDP</button>
          </div>
          <div class="help">UDP 仅记录有响应的端口（DNS / SNMP / NTP 等）。</div>
        </div>
        ${kind === "group" ? `
        <div class="field">
          <label>端口黑名单（全局生效，永不探测）</label>
          <input class="input" id="cfgBlacklist" value="${esc(settings.blacklist || "")}" placeholder="如 135,139,445" />
        </div>
        <div class="field">
          <label>端口白名单（全局生效，强制纳入）</label>
          <input class="input" id="cfgWhitelist" value="${esc(settings.whitelist || "")}" placeholder="如 8443" />
        </div>` : ""}
      </div>
    </div>

    <div class="form-section">
      <h4>端口分类与展示</h4>
      <p>系统端口可一键排除；SSHD 支持单独归类，也可以隐藏。</p>
      <div class="switch-row">
        <span id="cfgExcludeSystemLabel">排除常见系统端口（不进入业务卡片）</span>
        <label class="switch"><input type="checkbox" id="cfgExcludeSystem" aria-labelledby="cfgExcludeSystemLabel" ${cfg.exclude_system === 1 ? "checked" : ""}/><span class="slider"></span></label>
      </div>
      <div class="field" style="margin-top:10px">
        <label>SSHD（22/TCP）展示方式</label>
        <select class="select" id="cfgSshdMode">
          <option value="separate" ${cfg.sshd_mode === "separate" ? "selected" : ""}>单独归类展示</option>
          <option value="system" ${cfg.sshd_mode === "system" ? "selected" : ""}>归入系统端口</option>
          <option value="hidden" ${cfg.sshd_mode === "hidden" ? "selected" : ""}>隐藏不展示</option>
        </select>
      </div>
      ${kind === "group" ? `<div class="field"><label>系统端口清单（全局生效）</label><div class="port-view" id="cfgSystemPortsView"></div><input type="hidden" id="cfgSystemPorts" value="${esc(settings.system_ports || "")}" /><div style="margin-top:8px"><button class="btn small" id="btnEditCfgSystemPorts">编辑系统端口</button></div></div>` : ""}
    </div>

    <div class="form-section">
      <h4>告警规则</h4>
      <p>${settings.zabbix_port_items === "1"
        ? "无需编写表达式，保存后自动同步到 Zabbix 触发器。"
        : "当前为纯扫描模式（未启用 Zabbix 回写）：以下配置仅保存在看板内，不会改动 Zabbix 触发器。"}</p>
      <div class="form-grid">
        <div class="field">
          <label>端口失联判定时长（秒）</label>
          <input class="input" id="cfgAlertDuration" type="number" min="60" max="86400" step="30" value="${esc(cfg.alert_duration || 300)}" />
          <div class="help">持续无响应超过该时长即判定失联。</div>
        </div>
        <div class="field">
          <label>告警级别</label>
          <select class="select" id="cfgAlertSeverity">
            ${Object.entries(sev).map(([value, label]) => `<option value="${value}" ${String(cfg.alert_severity) === String(value) ? "selected" : ""}>${label}</option>`).join("")}
          </select>
        </div>
      </div>
    </div>

    <div class="form-section ${enabled ? "" : "danger-zone"}">
      <h4>监控开关</h4>
      <div class="switch-row">
        <span id="cfgEnabledLabel">${enabled ? "当前已启用端口探测" : "当前已停用，不产生新数据"}</span>
        <label class="switch"><input type="checkbox" id="cfgEnabled" aria-labelledby="cfgEnabledLabel" ${enabled ? "checked" : ""}/><span class="slider"></span></label>
      </div>
    </div>
    ${kind === "group" ? `
    <div class="form-section">
      <h4>保存范围</h4>
      <label class="hint-inline" style="cursor:pointer;display:flex;gap:8px;align-items:flex-start">
        <input type="checkbox" class="checkbox" id="cfgApplyHosts" />
        <span>同时下发到组内未单独覆盖的在管主机（当前 <b>${extra.applicableCount ?? 0}</b> 台；已单独配置的主机不受影响）</span>
      </label>
      <div class="help">不勾选则只保存分组默认值，供未覆盖主机继承。黑名单 / 白名单 / 系统端口清单属于全局策略，保存即对所有主机生效。</div>
    </div>` : ""}`;
}

function bindConfigForm(id, kind) {
  const body = document.getElementById("drawerBody");
  bindPortField({
    inputId: "cfgPorts",
    viewId: "cfgPortsView",
    buttonId: "btnEditCfgPorts",
    title: `扫描端口范围 · ${kind === "group" ? "分组" : "主机"}`,
    allowPresets: true,
  });
  bindPortField({
    inputId: "cfgSystemPorts",
    viewId: "cfgSystemPortsView",
    buttonId: "btnEditCfgSystemPorts",
    title: "系统端口清单",
  });
  body.querySelectorAll("[data-interval]").forEach((btn) => btn.addEventListener("click", () => {
    document.getElementById("cfgInterval").value = btn.dataset.interval;
  }));
  body.querySelectorAll("#cfgProtos .chip").forEach((chip) => chip.addEventListener("click", () => chip.classList.toggle("on")));
  document.getElementById("btnCancelConfig").addEventListener("click", closeDrawer);
}

function collectConfigForm() {
  const protos = [...document.querySelectorAll("#cfgProtos .chip.on")].map((c) => c.dataset.proto).join(",");
  const payload = {
    port_spec: document.getElementById("cfgPorts").value.trim(),
    interval: parseInt(document.getElementById("cfgInterval").value || "300", 10),
    protos: protos || "tcp",
    exclude_system: document.getElementById("cfgExcludeSystem").checked ? 1 : 0,
    sshd_mode: document.getElementById("cfgSshdMode").value,
    alert_duration: parseInt(document.getElementById("cfgAlertDuration").value || "300", 10),
    alert_severity: parseInt(document.getElementById("cfgAlertSeverity").value || "4", 10),
    enabled: document.getElementById("cfgEnabled").checked ? 1 : 0,
  };
  const collectSel = document.getElementById("cfgCollectMode");
  if (collectSel) payload.collect_mode = collectSel.value;
  const blacklist = document.getElementById("cfgBlacklist");
  const whitelist = document.getElementById("cfgWhitelist");
  if (blacklist) payload.blacklist = blacklist.value.trim();
  if (whitelist) payload.whitelist = whitelist.value.trim();
  const sysPorts = document.getElementById("cfgSystemPorts");
  if (sysPorts) payload.system_ports = sysPorts.value.trim();
  const ip = document.getElementById("cfgIp");
  if (ip) payload.ip = ip.value.trim();
  return payload;
}

function openBatchAlert(hostids, groupid) {
  const sev = STATE.severityLabels && Object.keys(STATE.severityLabels).length ? STATE.severityLabels : SEVERITY_FALLBACK;
  const writeback = STATE.settings && STATE.settings.zabbix_port_items === "1";
  const help = writeback
    ? "保存后会更新所选主机的告警配置，并立即同步 Zabbix 失联触发器的阈值与级别。"
    : "当前为纯扫描模式（未启用 Zabbix 回写）：保存仅更新看板内的告警配置，不会改动 Zabbix 触发器。";
  openModal(`批量告警规则 · ${hostids.length} 台主机`, `
    <div class="form-grid">
      <div class="field"><label>端口失联判定时长（秒）</label><input class="input" id="batchDuration" type="number" min="60" max="86400" step="30" value="300" /></div>
      <div class="field"><label>告警级别</label><select class="select" id="batchSeverity">${Object.entries(sev).map(([v, l]) => `<option value="${v}" ${v === "4" ? "selected" : ""}>${l}</option>`).join("")}</select></div>
    </div>
    <p class="help">${help}</p>`,
    `<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="modalConfirm">应用到 ${hostids.length} 台主机</button>`);
  document.getElementById("modalCancel").addEventListener("click", closeModal);
  document.getElementById("modalConfirm").addEventListener("click", async () => {
    const duration = parseInt(document.getElementById("batchDuration").value || "300", 10);
    const severity = parseInt(document.getElementById("batchSeverity").value || "4", 10);
    try {
      const res = await api("/api/hosts/batch/alert", { method: "POST", body: JSON.stringify({ hostids, alert_duration: duration, alert_severity: severity }) });
      const succeeded = res.succeeded ?? res.updated ?? 0;
      const failed = res.failed ?? 0;
      const failures = (res.results || []).filter((r) => !r.ok);
      if (!succeeded) {
        toast(`告警配置未生效：0 台成功${failed ? `，${failed} 台失败` : ""}`, "bad");
      } else {
        const sync = res.zabbix_writeback ? `，同步触发器 ${res.trigger_synced || 0} 条` : "（触发器未改动）";
        toast(`告警配置已保存 ${succeeded} 台${failed ? `，失败 ${failed} 台` : ""}${sync}`, failed ? "warn" : "ok");
      }
      closeModal();
      if (failures.length) {
        openModal(`告警配置失败明细 · ${failures.length} 台`, `
          <table class="table"><thead><tr><th>主机 ID</th><th>原因</th></tr></thead><tbody>
          ${failures.map((r) => `<tr><td>${esc(r.hostid)}</td><td>${esc(r.reason || "未知原因")}</td></tr>`).join("")}
          </tbody></table>`,
          '<button class="btn primary" id="modalCancel">知道了</button>');
        document.getElementById("modalCancel").addEventListener("click", closeModal);
      }
      if (groupid) renderHosts(groupid);
    } catch (err) { toast(err.message, "bad"); }
  });
}



function openAgentInfo(svc) {
  let info = {};
  try { info = JSON.parse(svc.agent_info || "{}"); } catch (err) { info = {}; }
  const rows = [];
  const add = (label, value) => {
    if (value === undefined || value === null || value === "") return;
    rows.push(`<dt>${label}</dt><dd>${esc(String(value))}</dd>`);
  };
  add("进程", info.process);
  add("PID", info.pid);
  add("启动命令", info.cmdline);
  add("软件包", info.package);
  const primaryVer = info.version || svc.version || "";
  add("版本", primaryVer);
  add("版本来源", info.version_source === "dpkg" ? "系统包数据库（dpkg）"
    : info.version_source === "rpm" ? "系统包数据库（rpm）" : info.version_source);
  add("监听地址", info.address);
  add("容器", info.container);
  const agentVer = info.agent_version || (info.uname ? info.version : "");
  if (agentVer && String(agentVer) !== String(primaryVer)) {
    add("Agent 版本", agentVer);
  }
  add("主机名", info.hostname);
  add("内核 / 发行版", info.uname);
  if (info.uptime) add("运行时长", fmtUptime(info.uptime));
  if (Number.isFinite(Number(info.cpu_load_1m))) {
    add("CPU 1 分钟负载", Number(info.cpu_load_1m).toFixed(2));
  }
  if (info.mem_total) {
    add("内存", `${fmtBytes(info.mem_available)} 可用 / ${fmtBytes(info.mem_total)} 总`);
  }
  if (info.root_free_pct) add("根分区可用", `${Number(info.root_free_pct).toFixed(1)}%`);
  add("采集时间", formatLocal(svc.last_checked));
  if (!rows.length) rows.push('<dt>结果</dt><dd>未取到可读字段</dd>');
  openModal(
    `Agent 只读信息 · ${svc.port}/${svc.proto.toUpperCase()}`,
    `<div class="kv">${rows.join("")}</div>
     <div class="panel-note" style="margin-top:12px">Agent 只读采集本机监听端口、进程与软件包版本；未向业务端口发包、未执行命令、未修改 Agent 配置。</div>`,
  );
}

/* 视图/组件通过同一入口调用跨模块动作，避免 ESM 循环依赖。 */
window.Portal = {
  STATE, api, authToken, clearSelection,
  unauthorizedState, scanHosts, scanAllVisible, openHostConfig, openGroupConfig,
  retestPort, openHistory, openAgentInfo, openBatchAlert, loadSettings, refreshSideKpis,
  openPortEditor, toast,
};

setUnauthorizedHandler(() => {
  if (STATE.authExpired) showAuthBar("登录已过期，请重新输入令牌");
  else showAuthBar(authToken() ? undefined : "请输入访问令牌");
  clearSideKpis();
});


/* ------------------------------------------------------------------ 颜色主题 */
const THEME_STORAGE_KEY = "portal.theme";

function applyThemeMode(mode) {
  const valid = ["light", "dark", "system"].includes(mode) ? mode : "system";
  const mq = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
  const isDark = valid === "dark" || (valid === "system" && Boolean(mq && mq.matches));
  document.documentElement.dataset.theme = isDark ? "dark" : "light";
  document.documentElement.dataset.themeMode = valid;
  document.querySelectorAll("#sideTheme [data-theme-opt]").forEach((btn) => {
    const on = btn.dataset.themeOpt === valid;
    btn.classList.toggle("on", on);
    btn.setAttribute("aria-checked", on ? "true" : "false");
  });
}

function initThemeSwitcher() {
  let saved = "system";
  try { saved = localStorage.getItem(THEME_STORAGE_KEY) || "system"; } catch (e) { saved = "system"; }
  applyThemeMode(saved);
  document.querySelectorAll("#sideTheme [data-theme-opt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.themeOpt;
      try { localStorage.setItem(THEME_STORAGE_KEY, mode); } catch (e) { /* 隐私模式忽略 */ }
      applyThemeMode(mode);
    });
  });
  const mq = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
  if (mq && mq.addEventListener) {
    mq.addEventListener("change", () => {
      if ((document.documentElement.dataset.themeMode || "system") === "system") {
        applyThemeMode("system");
      }
    });
  }
}

/* ------------------------------------------------------------------ 启动 */
window.addEventListener("DOMContentLoaded", async () => {
  initThemeSwitcher();
  hydrateIcons(document);
  hydrateSideKpisCache();
  document.getElementById("drawerClose").addEventListener("click", closeDrawer);
  document.getElementById("drawerMask").addEventListener("click", closeDrawer);
  document.getElementById("modalClose").addEventListener("click", closeModal);
  document.getElementById("modalMask").addEventListener("click", (event) => { if (event.target.id === "modalMask") closeModal(); });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    // 只关最上层：弹窗优先；弹窗没开才关抽屉
    if (document.getElementById("modal").classList.contains("show")) closeModal();
    else if (document.getElementById("drawer").classList.contains("show")) closeDrawer();
  });
  // 焦点圈定：浮层打开时 Tab / Shift+Tab 只在最上层浮层内循环，不会跑到背景页面
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Tab") return;
    const layer = document.getElementById("modal").classList.contains("show")
      ? document.getElementById("modal")
      : document.getElementById("drawer").classList.contains("show")
        ? document.getElementById("drawer") : null;
    if (!layer) return;
    const focusables = [...layer.querySelectorAll(
      "a[href], button:not([disabled]), input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])",
    )].filter((el) => el.getClientRects().length > 0);
    if (!focusables.length) { event.preventDefault(); layer.focus({ preventScroll: true }); return; }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (event.shiftKey && (active === first || !layer.contains(active))) {
      event.preventDefault(); last.focus({ preventScroll: true });
    } else if (!event.shiftKey && (active === last || !layer.contains(active))) {
      event.preventDefault(); first.focus({ preventScroll: true });
    }
  });
  initAutoRefresh();
  initDemoToggle();
  initAuthBar();
  if (authToken()) {
    try { await loadSettings(); } catch (e) { /* 页面仍可加载 */ }
  }
  await refreshSidebarDiagnostics();
  // 总览页由 renderOverview 的 summary 直接填侧栏，避免首屏再跑一遍完整 overview
  if (location.hash && !/^#\/?(groups)?$/.test(location.hash)) refreshSideKpis();
  if (!location.hash) location.hash = "#/groups";
  route();
});
