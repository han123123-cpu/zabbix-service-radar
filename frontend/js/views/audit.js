/* 操作审计：分类筛选、时间范围、关键字检索、真分页、长明细折叠与 CSV 导出。 */
import { api } from "../api.js";
import { breadcrumb, setContent, esc, formatLocal, emptyState, icon, debounce, hydrateIcons, toast } from "../ui.js";

const P = () => window.Portal;

const AUDIT_FIELD_LABELS = {
  ip: "IP", port_spec: "端口范围", auto_scan: "后台自动扫描", interval: "后台扫描间隔", protos: "探测协议",
  exclude_system: "系统端口", sshd_mode: "SSHD 展示", system_ports: "系统端口清单",
  alert_duration: "失联时长", alert_severity: "告警级别", warn_rt: "延迟告警阈值",
  blacklist: "端口黑名单", whitelist: "端口白名单", auto_refresh: "自动刷新",
  refresh_interval: "刷新间隔", scan_mode: "探测模式", scan_concurrency: "并发连接数",
  agent_enrich: "Agent 只读补全", zabbix_port_items: "Zabbix 端口回写",
  enabled: "监控开关", actor: "操作人", hostid: "主机 ID", host: "技术名",
  groupids: "所属组", from: "原分组", to: "新分组", purged: "联动清理",
};

const AUDIT_CATEGORIES = [
  { id: "all", label: "全部" },
  { id: "scan", label: "扫描探测" },
  { id: "config", label: "配置变更" },
  { id: "asset", label: "资产与纳管" },
  { id: "danger", label: "危险操作" },
];

const auditState = {
  q: "",
  category: "all",
  days: 0,
  page: 1,
  pageSize: 30,
  total: 0,
  counts: { all: 0, scan: 0, config: 0, asset: 0, danger: 0 },
};

let auditReqSeq = 0;

function formatAuditValue(value) {
  if (value === true) return "是";
  if (value === false) return "否";
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

/** 纯文本格式（用于 CSV 导出及兼容外部调用）。 */
function formatAuditDetail(detail) {
  const text = String(detail || "").trim();
  if (!text.startsWith("{") || !text.endsWith("}")) return text;
  try {
    const data = JSON.parse(text);
    if (!data || typeof data !== "object" || Array.isArray(data)) return text;
    const parts = Object.entries(data).map(([key, value]) => {
      const label = AUDIT_FIELD_LABELS[key] || key;
      return `${label} ${formatAuditValue(value)}`;
    });
    return parts.length ? parts.join(" · ") : text;
  } catch (err) {
    return text;
  }
}

/** 表格明细渲染：JSON 字段转键值标签，长字段支持点击展开/收起，防止单行撑爆页面。 */
function renderAuditDetailHtml(detail) {
  const text = String(detail || "").trim();
  if (!text) return '<span class="panel-note">—</span>';
  if (text.startsWith("{") && text.endsWith("}")) {
    try {
      const data = JSON.parse(text);
      if (data && typeof data === "object" && !Array.isArray(data)) {
        const entries = Object.entries(data);
        if (entries.length) {
          return `<div class="audit-kv-list">${entries.map(([key, val]) => {
            const label = AUDIT_FIELD_LABELS[key] || key;
            const full = formatAuditValue(val);
            if (full.length > 56) {
              const short = `${full.slice(0, 48)}…`;
              return `<span class="audit-kv long" data-full="${esc(full)}" data-short="${esc(short)}" data-expanded="0"><b>${esc(label)}</b><span class="audit-kv-val">${esc(short)}</span><button type="button" class="audit-expand-btn">展开</button></span>`;
            }
            return `<span class="audit-kv"><b>${esc(label)}</b><span class="audit-kv-val">${esc(full)}</span></span>`;
          }).join("")}</div>`;
        }
      }
    } catch (err) { /* 非标准 JSON 回退纯文本 */ }
  }
  if (text.length > 140) {
    const short = `${text.slice(0, 120)}…`;
    return `<div class="audit-text-long" data-full="${esc(text)}" data-short="${esc(short)}" data-expanded="0"><span class="audit-kv-val">${esc(short)}</span> <button type="button" class="audit-expand-btn">展开</button></div>`;
  }
  return `<span>${esc(text)}</span>`;
}

function categoryOf(item) {
  if (item.category) return item.category;
  const action = String(item.action || "");
  if (/删除|停用|移除|清理|熔断/.test(action)) return "danger";
  if (/扫描|探测|重测/.test(action)) return "scan";
  if (/配置|告警|策略|排序|布局|启停/.test(action)) return "config";
  if (/纳管|主机|分组/.test(action)) return "asset";
  return "config";
}

function auditRowHtml(item) {
  const cat = categoryOf(item);
  const tagClass = cat === "danger" ? "danger" : cat === "scan" ? "scan" : cat === "asset" ? "asset" : "config";
  return `
    <tr>
      <td class="mono" style="white-space:nowrap">${esc(formatLocal(item.ts))}</td>
      <td style="white-space:nowrap">${esc(item.actor)}</td>
      <td style="white-space:nowrap"><span class="tag ${tagClass}">${esc(item.action)}</span></td>
      <td><span class="audit-target">${esc(item.target)}</span></td>
      <td class="audit-detail-cell">${renderAuditDetailHtml(item.detail || "")}</td>
    </tr>`;
}

function buildAuditQuery(extra = {}) {
  const limit = extra.limit ?? auditState.pageSize;
  const offset = extra.offset ?? (auditState.page - 1) * auditState.pageSize;
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(Math.max(0, offset)),
    category: auditState.category,
    days: String(auditState.days),
  });
  if (auditState.q) params.set("q", auditState.q);
  return `/api/audit?${params.toString()}`;
}

function paintCategoryChips() {
  const box = document.getElementById("auditCatChips");
  if (!box) return;
  const c = auditState.counts || {};
  box.innerHTML = AUDIT_CATEGORIES.map((cat) => {
    const cls = cat.id === "danger" ? "danger" : "";
    return `<button type="button" class="chip ${cls} ${auditState.category === cat.id ? "on" : ""}" data-audit-cat="${cat.id}">${cat.label}<span class="count">${c[cat.id] ?? 0}</span></button>`;
  }).join("");
  box.querySelectorAll("[data-audit-cat]").forEach((chip) => {
    chip.addEventListener("click", () => {
      auditState.category = chip.dataset.auditCat;
      auditState.page = 1;
      loadAuditPage();
    });
  });
}

function paintPager() {
  const bar = document.getElementById("auditPager");
  if (!bar) return;
  const total = auditState.total;
  const pages = Math.max(1, Math.ceil(total / auditState.pageSize));
  if (auditState.page > pages) auditState.page = pages;
  const start = total ? (auditState.page - 1) * auditState.pageSize + 1 : 0;
  const end = Math.min(total, auditState.page * auditState.pageSize);
  bar.innerHTML = `
    <span class="panel-note">共 <b>${total}</b> 条记录${total ? ` · 当前显示 ${start}–${end}` : ""}</span>
    <div class="audit-pager-controls">
      <label class="panel-note" style="display:inline-flex;align-items:center;gap:6px">每页
        <select class="select" id="auditPageSize" style="width:74px;padding:4px 8px;font-size:12px">
          ${[20, 30, 50, 100].map((n) => `<option value="${n}" ${auditState.pageSize === n ? "selected" : ""}>${n} 条</option>`).join("")}
        </select>
      </label>
      <button type="button" class="btn small" id="auditPrev" ${auditState.page <= 1 ? "disabled" : ""}>上一页</button>
      <span class="mono" style="font-size:12px;color:var(--ink-2)">${auditState.page} / ${pages}</span>
      <button type="button" class="btn small" id="auditNext" ${auditState.page >= pages ? "disabled" : ""}>下一页</button>
    </div>`;
  document.getElementById("auditPageSize").addEventListener("change", (e) => {
    auditState.pageSize = parseInt(e.target.value, 10) || 30;
    auditState.page = 1;
    loadAuditPage();
  });
  document.getElementById("auditPrev").addEventListener("click", () => {
    if (auditState.page > 1) { auditState.page -= 1; loadAuditPage(); }
  });
  document.getElementById("auditNext").addEventListener("click", () => {
    if (auditState.page < pages) { auditState.page += 1; loadAuditPage(); }
  });
}

async function loadAuditPage() {
  const tbody = document.querySelector("#auditTable tbody");
  if (!tbody) return;
  const seq = ++auditReqSeq;
  try {
    const data = await api(buildAuditQuery());
    if (seq !== auditReqSeq) return;
    auditState.total = data.total ?? (data.items || []).length;
    if (data.counts) auditState.counts = data.counts;
    paintCategoryChips();
    const items = data.items || [];
    tbody.innerHTML = items.map(auditRowHtml).join("")
      || `<tr><td colspan="5">${auditState.q || auditState.category !== "all" || auditState.days
        ? emptyState("没有匹配的审计记录", "尝试放宽时间范围、切换分类或清空关键字")
        : emptyState("暂无审计记录", "扫描、配置变更与资产操作都会自动记录在这里")}</td></tr>`;
    paintPager();
  } catch (err) {
    if (seq !== auditReqSeq) return;
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    tbody.innerHTML = `<tr><td colspan="5">加载失败：${esc(err.message)}</td></tr>`;
  }
}

async function exportAuditCsv() {
  try {
    const data = await api(buildAuditQuery({ limit: 500, offset: 0 }));
    const items = data.items || [];
    if (!items.length) {
      toast("当前筛选条件下没有可导出的记录", "warn");
      return;
    }
    const csvCell = (val) => `"${String(val ?? "").replace(/"/g, '""')}"`;
    const header = ["时间", "执行人", "分类", "操作", "对象", "明细"];
    const catName = { scan: "扫描探测", config: "配置变更", asset: "资产与纳管", danger: "危险操作" };
    const lines = [
      header.map(csvCell).join(","),
      ...items.map((it) => [
        formatLocal(it.ts),
        it.actor || "",
        catName[categoryOf(it)] || "",
        it.action || "",
        it.target || "",
        formatAuditDetail(it.detail || ""),
      ].map(csvCell).join(",")),
    ];
    const blob = new Blob([`\uFEFF${lines.join("\r\n")}`], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const d = new Date();
    const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
    a.href = url;
    a.download = `service-radar-audit-${stamp}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast(`已导出 ${items.length} 条审计记录（CSV）`);
  } catch (err) {
    toast(`导出失败：${err.message}`, "bad");
  }
}

function mountAuditPane(container) {
  if (!container) return;
  // 已挂载过则仅增量刷新当前页数据，保留搜索输入与筛选条件
  if (container.querySelector("#auditTable")) {
    return loadAuditPage();
  }
  container.innerHTML = `
    <div class="audit-toolbar">
      <div class="chips" id="auditCatChips"></div>
      <div class="audit-filters-right">
        <select class="select" id="auditDays" style="width:124px" aria-label="时间范围">
          <option value="0" ${auditState.days === 0 ? "selected" : ""}>全部时间</option>
          <option value="1" ${auditState.days === 1 ? "selected" : ""}>近 24 小时</option>
          <option value="7" ${auditState.days === 7 ? "selected" : ""}>近 7 天</option>
          <option value="30" ${auditState.days === 30 ? "selected" : ""}>近 30 天</option>
        </select>
        <div class="input-affix" style="width:230px">
          ${icon("search")}<input class="input" id="auditSearch" placeholder="搜索操作 / 对象 / 明细" value="${esc(auditState.q)}" />
        </div>
        <button type="button" class="btn small" id="btnAuditRefresh">${icon("refresh")} 刷新</button>
        <button type="button" class="btn small" id="btnAuditExport">导出 CSV</button>
      </div>
    </div>
    <div class="table-wrap" style="border-radius:10px">
      <table class="log-table" id="auditTable">
        <thead><tr>
          <th style="width:155px">时间</th>
          <th style="width:86px">执行人</th>
          <th style="width:136px">操作</th>
          <th style="width:168px">对象</th>
          <th>明细</th>
        </tr></thead>
        <tbody><tr><td colspan="5"><div class="loading-block" style="padding:20px 6px"><span class="spinner"></span> 正在加载审计记录…</div></td></tr></tbody>
      </table>
    </div>
    <div class="audit-pager" id="auditPager"></div>`;
  hydrateIcons(container);
  paintCategoryChips();

  container.querySelector("#auditDays").addEventListener("change", (e) => {
    auditState.days = parseInt(e.target.value, 10) || 0;
    auditState.page = 1;
    loadAuditPage();
  });
  container.querySelector("#auditSearch").addEventListener("input", debounce((e) => {
    auditState.q = e.target.value.trim();
    auditState.page = 1;
    loadAuditPage();
  }, 320));
  container.querySelector("#btnAuditRefresh").addEventListener("click", () => loadAuditPage());
  container.querySelector("#btnAuditExport").addEventListener("click", () => exportAuditCsv());
  container.querySelector("#auditTable").addEventListener("click", (e) => {
    const btn = e.target.closest(".audit-expand-btn");
    if (!btn) return;
    const host = btn.closest("[data-full]");
    if (!host) return;
    const expanded = host.dataset.expanded === "1";
    const valEl = host.querySelector(".audit-kv-val");
    if (valEl) valEl.textContent = expanded ? host.dataset.short : host.dataset.full;
    host.dataset.expanded = expanded ? "0" : "1";
    btn.textContent = expanded ? "展开" : "收起";
  });

  return loadAuditPage();
}

async function refreshAuditRows(q = "") {
  auditState.q = String(q || "").trim();
  auditState.page = 1;
  return loadAuditPage();
}

async function renderAudit() {
  breadcrumb([{ label: "系统管理", hash: "#/system/probe" }, { label: "操作审计" }]);
  setContent('<div class="panel"><div class="panel-body" id="standaloneAudit"></div></div>');
  return mountAuditPane(document.getElementById("standaloneAudit"));
}

export { auditRowHtml, refreshAuditRows, renderAudit, mountAuditPane, formatAuditDetail };
