/* 主机组总览 + 侧栏 KPI。 */
import { STATE } from "../state.js";
import { api, authToken } from "../api.js";
import { breadcrumb, setContent, esc, icon, debounce, timeAgo, withDemo, emptyState } from "../ui.js";
import { openModal, closeModal } from "../components/modal.js";

const P = () => window.Portal;

function openRecentScansModal(logs) {
  const list = logs || [];
  const rows = list.length
    ? `<table class="table">
        <thead><tr><th>主机</th><th>结果</th><th>时间</th></tr></thead>
        <tbody>${list.map((log) => `
          <tr>
            <td><b>${esc(log.host || "-")}</b></td>
            <td style="color:${log.ok ? "var(--ok)" : "var(--danger)"}">${log.ok ? (log.open_ports ? `开放 ${log.open_ports} 个端口` : "无开放端口") : esc(log.message || "扫描失败")}</td>
            <td class="mono">${timeAgo(log.ts)}</td>
          </tr>`).join("")}
        </tbody>
      </table>`
    : '<div class="panel-note" style="padding:16px 0;text-align:center">暂无最近扫描记录</div>';
  openModal(
    "最近扫描任务",
    `<div style="max-height:52vh;overflow:auto">${rows}</div>`,
    `<button type="button" class="btn" id="modalScanNow">${icon("radar")} 触发全量扫描</button><button type="button" class="btn primary" id="modalScanClose">关闭</button>`,
  );
  document.getElementById("modalScanClose")?.addEventListener("click", closeModal);
  document.getElementById("modalScanNow")?.addEventListener("click", () => {
    closeModal();
    P().scanAllVisible();
  });
}

async function renderOverview() {
  breadcrumb([{ label: "主机组总览" }]);
  setContent('<div class="loading-block"><span class="spinner"></span> 正在汇总 Zabbix 主机组…</div>');
  try {
    const data = await api(withDemo(`/api/overview?q=${encodeURIComponent(STATE.overviewFilters.q)}&status=${STATE.overviewFilters.status}`));
    STATE.groups = data.groups;
    STATE.settings = data.settings;
    updateSideKpis(data.summary);
    updateSideMeta(data.settings, data.scan_logs);
    const summary = data.summary;
    const fault = summary.service_fault ?? ((summary.service_abnormal || 0) + (summary.service_unreachable || 0));
    const kpis = `
      <div class="kpi-grid">
        <div class="kpi"><span>${summary.group_total}</span><em>纳管主机组</em></div>
        <div class="kpi"><span>${summary.host_total}</span><em>主机总数</em></div>
        <div class="kpi ${summary.host_alert ? "bad" : ""}"><span>${summary.host_alert}</span><em>告警主机</em></div>
        <div class="kpi"><span>${summary.service_total}</span><em>在管服务端口</em></div>
        <div class="kpi ${fault ? "bad" : "good"}" title="失联 ${summary.service_abnormal || 0} · 不可达 ${summary.service_unreachable || 0}"><span>${fault}</span><em>异常服务</em></div>
        <div class="kpi ${summary.service_warning ? "warn" : ""}"><span>${summary.service_warning}</span><em>告警服务（延迟）</em></div>
      </div>`;

    const counts = data.counts || {
      all: data.groups.length,
      alert: data.groups.filter((g) => g.health !== "ok").length,
      ok: data.groups.filter((g) => g.health === "ok").length,
    };
    const recentLogs = data.scan_logs || [];
    const cards = data.groups.map(groupCard).join("") || emptyState("暂无可展示的主机组", "请先在「资产管理 → 纳管范围」中勾选主机组与主机");
    const body = `
      ${kpis}
      <section class="panel" id="workspace" data-scope="overview">
        <div class="panel-head">
          <h3>主机组总览</h3>
          <div class="head-actions">
            <button type="button" class="btn small" id="btnRecentScans" title="查看最近后台与手动扫描流水">${icon("clock")} 最近扫描${recentLogs.length ? ` (${recentLogs.length})` : ""}</button>
          </div>
        </div>
        <div class="panel-toolbar">
          <div class="chips" id="groupStatusChips">
            ${["all:全部", "alert:有异常", "ok:健康"].map((pair) => {
              const [value, label] = pair.split(":");
              return `<button type="button" class="chip ${STATE.overviewFilters.status === value ? "on" : ""}" data-status="${value}">${label}<span class="count">${counts[value]}</span></button>`;
            }).join("")}
          </div>
          <div class="toolbar-divider"></div>
          <div class="input-affix toolbar-search">${icon("search")}<input class="input" id="groupSearch" placeholder="按名称搜索主机组…" value="${esc(STATE.overviewFilters.q)}" /></div>
        </div>
        <div class="panel-body"><div class="group-grid" id="groupGrid">${cards}</div></div>
      </section>`;
    setContent(body);
    document.getElementById("groupSearch").addEventListener("input", debounce((e) => {
      STATE.overviewFilters.q = e.target.value.trim();
      renderOverview();
      setTimeout(() => { const input = document.getElementById("groupSearch"); if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); } }, 0);
    }, 380));
    document.querySelectorAll("#groupStatusChips .chip").forEach((chip) => chip.addEventListener("click", () => {
      STATE.overviewFilters.status = chip.dataset.status;
      renderOverview();
    }));
    document.querySelectorAll(".group-card").forEach((card) => card.addEventListener("click", () => {
      location.hash = `#/group/${card.dataset.groupid}`;
    }));
    document.getElementById("btnRecentScans")?.addEventListener("click", () => openRecentScansModal(recentLogs));
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state"><span class="big">⚠</span>加载失败：${esc(err.message)}</div>`);
  }
}

function groupCard(group) {
  const onlineRatio = group.host_total ? Math.round((group.host_online / group.host_total) * 100) : 0;
  const fault = group.service_fault ?? ((group.service_abnormal || 0) + (group.service_unreachable || 0));
  const badge = !group.host_managed
    ? '<span class="badge off">未纳管</span>'
    : group.health === "critical" ? '<span class="badge bad">需处理</span>'
    : group.health === "warning" ? '<span class="badge warn">有告警</span>'
    : '<span class="badge ok">运行正常</span>';
  return `
    <button class="group-card health-${group.health}" data-groupid="${group.groupid}">
      <div class="group-card-top">
        <div>
          <div class="group-name">${esc(group.name)}</div>
          <div class="group-sub">${group.host_total} 台在管 · 组内共 ${group.host_scope_total ?? group.host_total} 台 · 在线 ${group.host_online} 台${group.host_offline ? ` · 离线 ${group.host_offline} 台` : ""}</div>
        </div>
        ${badge}
      </div>
      <div class="group-metrics">
        <div class="metric"><b>${group.host_total}</b><small>主机</small></div>
        <div class="metric"><b>${group.host_online}</b><small>在线</small></div>
        <div class="metric ${group.host_alert ? "alert" : ""}" title="Zabbix 告警、端口失联与主机不可达合并计数"><b>${group.host_alert}</b><small>告警/失联</small></div>
        <div class="metric ${fault ? "alert" : ""}" title="失联 ${group.service_abnormal || 0} · 不可达 ${group.service_unreachable || 0}"><b>${fault}</b><small>异常服务</small></div>
      </div>
      <div class="health-bar"><i style="width:${onlineRatio}%"></i></div>
      <div class="group-foot"><span>开放 ${group.service_total}${group.service_abnormal ? ` · 失联 ${group.service_abnormal}` : ""}${group.service_unreachable ? ` · 不可达 ${group.service_unreachable}` : ""}</span><span>${group.last_scan ? "扫描于 " + timeAgo(group.last_scan) : "尚未扫描"}</span></div>
    </button>`;
}

function applySideSummary(summary) {
  if (!summary) return;
  const foot = document.getElementById("sideFoot");
  if (foot) foot.hidden = false;
  const fault = summary.service_fault ?? ((summary.service_abnormal || 0) + (summary.service_unreachable || 0));
  document.getElementById("miniGroups").textContent = summary.group_total ?? "-";
  document.getElementById("miniHosts").textContent = summary.host_total ?? "-";
  document.getElementById("miniAbnormal").textContent = fault;
  try { localStorage.setItem("portal.sideSummary", JSON.stringify(summary)); } catch (err) { /* 隐私模式忽略 */ }
}

function updateSideKpis(summary) {
  applySideSummary(summary);
}

function hydrateSideKpisCache() {
  if (!authToken()) return;
  try {
    const raw = localStorage.getItem("portal.sideSummary");
    if (raw) applySideSummary(JSON.parse(raw));
  } catch (err) { /* 缓存损坏时等接口刷新 */ }
}

function clearSideKpis() {
  const foot = document.getElementById("sideFoot");
  if (foot) foot.hidden = true;
  ["miniGroups", "miniHosts", "miniAbnormal"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.textContent = "—";
  });
}

async function refreshSideKpis() {
  try {
    const summary = await api(withDemo("/api/summary"));
    applySideSummary(summary);
  } catch (err) {
    if (err.code === "UNAUTHORIZED") clearSideKpis();
  }
}

function updateSideMeta(settings, logs) {
  const last = logs && logs[0];
  document.getElementById("sideMeta").textContent = last
    ? `最近任务：${last.host || "-"} · ${timeAgo(last.ts)}`
    : `默认周期 ${Math.round((parseInt(settings.interval || "300", 10)) / 60)} 分钟`;
}

export { renderOverview, groupCard, applySideSummary, updateSideKpis, hydrateSideKpisCache, clearSideKpis, refreshSideKpis, updateSideMeta };
