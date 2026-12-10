/* 服务检索：跨主机组按服务名/端口/产品/版本找服务，扁平列表呈现。 */
import { api } from "../api.js";
import { STATE, STATUS_TEXT } from "../state.js";
import { esc, toast, setContent, icon, emptyState, breadcrumb, hydrateIcons, statusClass, timeAgo, withDemo } from "../ui.js";

const P = () => window.Portal;
const searchState = { q: "", scope: "all", selected: new Set(), proto: "all", status: "all", discovery: "all", proxy: "all" };

async function renderSearch() {
  breadcrumb([{ label: "服务检索" }]);
  setContent('<div class="loading-block"><span class="spinner"></span> 正在检索服务…</div>');
  try {
    const [gdata, data] = await Promise.all([
      api("/api/manage/groups"),
      fetchResults(),
    ]);
    paint(gdata.groups || [], data);
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state"><span class="big">⚠</span>加载失败：${esc(err.message)}</div>`);
  }
}

function fetchResults() {
  if (searchState.scope === "custom" && searchState.selected.size === 0) {
    return Promise.resolve({ rows: [], matched: 0, counts: { all: 0, normal: 0, warning: 0, abnormal: 0, offline: 0 } });
  }
  const params = new URLSearchParams({
    q: searchState.q,
    proto: searchState.proto,
    status: searchState.status,
    discovery: searchState.discovery,
    proxy: searchState.proxy,
  });
  if (searchState.scope === "custom") params.set("groupids", [...searchState.selected].join(","));
  return api(withDemo(`/api/services/search?${params.toString()}`));
}

async function refreshResults() {
  const live = document.getElementById("ssQuery");
  if (live) searchState.q = live.value.trim();
  const panel = document.getElementById("ssResultPanel");
  if (panel) panel.innerHTML = '<div class="loading-block"><span class="spinner"></span> 正在检索…</div>';
  try {
    const data = await fetchResults();
    paintStatusChips(data.counts);
    paintResults(data);
  } catch (err) {
    toast(err.message, "bad");
    if (panel) panel.innerHTML = `<div class="empty-state">${esc(err.message)}</div>`;
  }
}

function paint(groups, data) {
  const scopeSeg = ["all:全部主机组", "custom:指定主机组"].map((p) => {
    const [v, l] = p.split(":");
    return `<button type="button" class="${searchState.scope === v ? "on" : ""}" data-scope="${v}">${l}</button>`;
  }).join("");
  const groupChips = groups.map((g) =>
    `<button type="button" class="chip ${searchState.selected.has(g.groupid) ? "on" : ""}" data-ss-group="${g.groupid}">${esc(g.name)}<span class="count">${g.host_total}</span></button>`).join("");
  const protoSeg = ["all:全部", "tcp:TCP", "udp:UDP"].map((p) => {
    const [v, l] = p.split(":");
    return `<button type="button" class="${searchState.proto === v ? "on" : ""}" data-ss-proto="${v}">${l}</button>`;
  }).join("");
  setContent(`
    <div class="page-head">
      <div>
        <h2>服务检索</h2>
        <p>跨主机检索全网已发现的服务、端口与版本</p>
      </div>
      <div class="host-actions">
        <button type="button" class="btn" id="ssExportJson" title="导出标准 JSON 资产清单（含主机 uname -a、/etc/os-release、IP、端口、服务版本与 CPE 2.3）">${icon("download")} 导出 JSON</button>
      </div>
    </div>
    <section class="panel" id="ssWorkspace">
      <div class="panel-head">
        <h3>检索结果</h3>
        <span class="panel-note" id="ssSummaryNote"></span>
      </div>
      <div class="panel-toolbar">
        <div class="input-affix" style="flex:1;min-width:220px;max-width:420px">${icon("search")}<input class="input" id="ssQuery" placeholder="服务名 / 端口 / 产品 / 版本，如 mysql、8080、OpenSSH…" value="${esc(searchState.q)}" /></div>
        <button type="button" class="btn primary small" id="ssGo">${icon("search")} 搜索</button>
        <div class="toolbar-divider"></div>
        <div class="seg" id="ssProto" aria-label="传输协议">${protoSeg}</div>
        <div class="seg" id="ssScope" aria-label="检索范围">${scopeSeg}</div>
        <select class="select" id="ssDiscovery" style="width:142px" title="按采集来源筛选">
          <option value="all" ${searchState.discovery === "all" ? "selected" : ""}>全部采集来源</option>
          <option value="agent_proc" ${searchState.discovery === "agent_proc" ? "selected" : ""}>被动 Agent 零扫</option>
          <option value="zabbix_active" ${searchState.discovery === "zabbix_active" ? "selected" : ""}>Zabbix 模板上报</option>
          <option value="network" ${searchState.discovery === "network" ? "selected" : ""}>网络探测</option>
        </select>
        <select class="select" id="ssProxy" style="width:146px" title="按 Proxy / 直连链路筛选">
          <option value="all" ${searchState.proxy === "all" ? "selected" : ""}>全部链路</option>
          <option value="direct" ${searchState.proxy === "direct" ? "selected" : ""}>仅直连主机</option>
          <option value="proxy" ${searchState.proxy === "proxy" ? "selected" : ""}>仅 Proxy 主机</option>
          ${(data.proxies || []).map((p) => `<option value="${esc(p.name)}" ${searchState.proxy === p.name ? "selected" : ""}>Proxy: ${esc(p.name)}</option>`).join("")}
        </select>
      </div>
      <div class="panel-toolbar-sub" id="ssGroupWrap" style="${searchState.scope === "custom" ? "" : "display:none"}">
        <span class="panel-toolbar-label">勾选主机组：</span>
        <div class="chips" id="ssGroups">${groupChips || '<span class="panel-note">暂无主机组</span>'}</div>
      </div>
      <div class="panel-toolbar-sub">
        <span class="panel-toolbar-label">服务状态：</span>
        <div class="chips" id="ssStatus"></div>
      </div>
      <div class="panel-body" id="ssResultPanel"></div>
    </section>`);
  hydrateIcons(document.getElementById("content"));
  bindFilters();
  paintStatusChips(data.counts);
  paintResults(data);
}

function bindFilters() {
  const input = document.getElementById("ssQuery");
  if (input) {
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); refreshResults(); }
    });
  }
  document.getElementById("ssGo")?.addEventListener("click", () => refreshResults());
  document.getElementById("ssExportJson")?.addEventListener("click", () => exportInventoryJson());
  document.querySelectorAll("#ssScope button").forEach((btn) => btn.addEventListener("click", () => {
    searchState.scope = btn.dataset.scope;
    document.querySelectorAll("#ssScope button").forEach((b) => b.classList.toggle("on", b === btn));
    document.getElementById("ssGroupWrap").style.display = searchState.scope === "custom" ? "" : "none";
    refreshResults();
  }));
  document.querySelectorAll("#ssGroups .chip").forEach((chip) => chip.addEventListener("click", () => {
    const gid = chip.dataset.ssGroup;
    if (searchState.selected.has(gid)) searchState.selected.delete(gid);
    else searchState.selected.add(gid);
    chip.classList.toggle("on");
    refreshResults();
  }));
  document.querySelectorAll("#ssProto button").forEach((btn) => btn.addEventListener("click", () => {
    searchState.proto = btn.dataset.ssProto;
    document.querySelectorAll("#ssProto button").forEach((b) => b.classList.toggle("on", b === btn));
    refreshResults();
  }));
  document.getElementById("ssDiscovery")?.addEventListener("change", (e) => {
    searchState.discovery = e.target.value;
    refreshResults();
  });
  document.getElementById("ssProxy")?.addEventListener("change", (e) => {
    searchState.proxy = e.target.value;
    refreshResults();
  });
}

function paintStatusChips(counts) {
  const c = counts || { all: 0, normal: 0, warning: 0, abnormal: 0, offline: 0 };
  const pairs = [["all", "全部"], ["normal", "正常"], ["warning", "警告"], ["abnormal", "异常"], ["offline", "离线"]];
  const box = document.getElementById("ssStatus");
  if (!box) return;
  box.innerHTML = pairs.map(([v, l]) =>
    `<button type="button" class="chip ${v === "abnormal" ? "danger" : v === "warning" ? "warn" : v === "normal" ? "ok" : ""} ${searchState.status === v ? "on" : ""}" data-ss-status="${v}">${l}<span class="count">${c[v] ?? 0}</span></button>`).join("");
  box.querySelectorAll(".chip").forEach((chip) => chip.addEventListener("click", () => {
    searchState.status = chip.dataset.ssStatus;
    box.querySelectorAll(".chip").forEach((x) => x.classList.toggle("on", x === chip));
    refreshResults();
  }));
}

function paintResults(data) {
  const panel = document.getElementById("ssResultPanel");
  if (!panel) return;
  const rows = data.rows || [];
  const scopeText = searchState.scope === "custom"
    ? (searchState.selected.size ? `已选 ${searchState.selected.size} 个主机组` : "未勾选主机组")
    : "全部主机组";
  const note = document.getElementById("ssSummaryNote");
  if (note) {
    note.textContent = `${scopeText} · 匹配 ${data.matched ?? rows.length} 条${data.matched > rows.length ? `（显示前 ${rows.length}）` : ""}`;
  }
  const body = rows.length ? `
    <div class="table-wrap">
      <table class="host-table ss-table">
        <thead><tr>
          <th>IP</th><th>主机 / 主机组</th><th>端口·协议</th><th>服务名</th><th>版本</th><th>状态</th><th>延迟</th><th>最近探测</th><th style="text-align:right">操作</th>
        </tr></thead>
        <tbody id="ssTbody">${rows.map(rowHtml).join("")}</tbody>
      </table>
    </div>` : emptyState(
      searchState.scope === "custom" && !searchState.selected.size ? "请先在上方勾选主机组" : "没有匹配的服务",
      searchState.q ? `换个关键字试试（当前：${searchState.q}）` : "输入服务名 / 端口 / 产品 / 版本开始检索");
  panel.innerHTML = body;
  hydrateIcons(panel);
  panel.querySelectorAll("#ssTbody [data-ss-open]").forEach((btn) => btn.addEventListener("click", (event) => {
    event.stopPropagation();
    location.hash = `#/host/${btn.dataset.ssOpen}`;
  }));
}

function rowHtml(r) {
  const groups = (r.groups || []).map((g) => esc(g.name)).join("、") || "—";
  const proxyTag = r.proxy_name ? ` <span class="badge warn" style="font-size:10px">Proxy: ${esc(r.proxy_name)}</span>` : "";
  const discMap = { agent_proc: "零扫", zabbix_active: "Zabbix模板", network: "网络" };
  const discTag = r.discovery && discMap[r.discovery] ? ` <span class="ss-sub">· ${discMap[r.discovery]}</span>` : "";
  const rt = r.rt_ms != null ? `${Math.round(r.rt_ms)} ms` : "—";
  const compTag = r.is_companion
    ? ` <span class="tag companion" title="${esc(r.companion_desc || "主服务附属端口")}">${esc(r.companion_parent ? `${r.companion_parent} 附属` : "附属")}</span>`
    : "";
  const verHtml = r.version
    ? esc(r.version)
    : (r.is_companion && r.companion_desc
      ? `<span class="ss-sub">${esc(r.companion_desc)}</span>`
      : '<span class="ss-sub">未获取到版本</span>');
  return `
    <tr data-hostid="${esc(r.hostid)}">
      <td class="mono">${r.ip ? esc(r.ip) : '<span class="badge warn">无 IP</span>'}</td>
      <td><div class="host-name">${esc(r.host_name)}${proxyTag}</div><div class="ss-sub">${groups}${discTag}</div></td>
      <td class="mono">${r.port}<span class="ss-proto">${r.proto.toUpperCase()}</span></td>
      <td><div class="host-name">${esc(r.service || "未知服务")}${compTag}</div>${r.protocol ? `<div class="ss-sub">${esc(r.protocol)}</div>` : ""}</td>
      <td><div class="ss-ver" title="${esc(r.version || r.companion_desc || "")}">${verHtml}</div></td>
      <td><span class="badge ${statusClass(r.status)}">${STATUS_TEXT[r.status] || r.status}</span></td>
      <td class="mono">${rt}</td>
      <td>${r.last_checked ? timeAgo(r.last_checked) : "—"}</td>
      <td><div class="row-actions"><button type="button" class="btn small" data-ss-open="${esc(r.hostid)}">详情</button></div></td>
    </tr>`;
}

export { renderSearch };

async function exportInventoryJson() {
  if (searchState.scope === "custom" && searchState.selected.size === 0) {
    toast("请先勾选要导出的主机组，或切换到「全部主机组」", "bad");
    return;
  }
  const btn = document.getElementById("ssExportJson");
  if (btn) { btn.disabled = true; btn.classList.add("busy"); }
  try {
    const items = [];
    let offset = 0;
    const limit = 5000;
    let generatedAt = "";
    let total = 0;
    while (true) {
      const params = new URLSearchParams({
        state: "open",
        limit: String(limit),
        offset: String(offset),
        discovery: searchState.discovery,
        proxy: searchState.proxy,
      });
      if (searchState.scope === "custom") params.set("groupids", [...searchState.selected].join(","));
      const page = await api(withDemo(`/api/inventory/services?${params.toString()}`));
      generatedAt = page.generated_at || generatedAt;
      total = page.total ?? items.length;
      const chunk = page.items || [];
      items.push(...chunk);
      if (!page.has_more || chunk.length === 0) break;
      offset += chunk.length;
    }
    const payload = {
      generated_at: generatedAt,
      total: items.length,
      scope: searchState.scope === "custom" ? [...searchState.selected] : "all",
      items,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const d = new Date();
    const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
    a.href = url;
    a.download = `service-radar-inventory-${stamp}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast(`已导出 ${items.length} 条服务资产（含内核与发行版信息）`);
  } catch (err) {
    toast(`导出失败：${err.message}`, "bad");
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove("busy"); }
  }
}