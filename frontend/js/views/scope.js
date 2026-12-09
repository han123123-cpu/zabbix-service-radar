/* 两级纳管范围：先选主机组，再在组内逐台勾选主机。 */
import { api } from "../api.js";
import { esc, toast, setContent, icon, emptyState, breadcrumb, debounce, hydrateIcons, timeAgo } from "../ui.js";
import { assetsTabsHtml, bindAssetsTabs } from "./assets.js";

const P = () => window.Portal;
let session = null;

async function renderScope(groupid) {
  breadcrumb([{ label: "资产管理", hash: "#/assets/scope" }, { label: "纳管范围" }]);
  setContent('<div class="loading-block"><span class="spinner"></span> 正在加载主机组与纳管范围…</div>');
  try {
    const data = await api("/api/scope");
    const groups = data.groups || [];
    session = {
      groups,
      configured: !!data.configured,
      autoEnroll: !!data.auto_enroll,
      groupSelected: new Map(groups.map((g) => [g.groupid, !!g.selected])),
      hostCache: new Map(),
      hostDrafts: new Map(),
      dirty: new Set(),
      active: null,
      groupQuery: "",
      hostQuery: "",
    };
    const preferred = groups.find((g) => g.groupid === groupid)
      || groups.find((g) => g.selected && g.host_managed > 0)
      || groups.find((g) => g.selected)
      || groups[0];
    session.active = preferred ? preferred.groupid : null;
    if (session.active) await loadHosts(session.active, true);
    paint();
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state"><span class="big">⚠</span>加载失败：${esc(err.message)}</div>`);
  }
}

async function loadHosts(groupid, force = false) {
  if (!force && session.hostCache.has(groupid)) return;
  const data = await api(`/api/scope/groups/${groupid}/hosts`);
  session.hostCache.set(groupid, data.hosts || []);
  if (!session.dirty.has(groupid)) {
    session.groupSelected.set(groupid, !!data.group.selected);
  }
  if (!session.hostDrafts.has(groupid)) {
    session.hostDrafts.set(groupid, new Set((data.hosts || []).filter((h) => h.scope_selected).map((h) => h.hostid)));
  }
}

function paint() {
  const groups = session.groups.filter((g) => !session.groupQuery || g.name.toLowerCase().includes(session.groupQuery));
  const groupRows = groups.map(groupRow).join("") || `<div class="panel-note" style="padding:12px">没有匹配的主机组</div>`;
  setContent(`
    <div class="page-head">
      <div>
        <h2>资产管理</h2>
        <p>配置纳入业务看板与扫描调度的主机组与主机范围</p>
      </div>
      <div class="host-actions">
        <button class="btn" id="scopeSaveAll" ${session.dirty.size ? "" : "disabled"}>保存全部修改${session.dirty.size ? `（${session.dirty.size}）` : ""}</button>
        <button class="btn primary" id="scopeGoBoard">${icon("grid")} 返回看板</button>
      </div>
    </div>
    ${assetsTabsHtml("scope")}
    <div class="split-panel" id="scopeWorkspace">
      <aside class="split-side" data-panel="filters">
        <div class="panel-head"><h3>主机组</h3><span class="panel-note">候选范围</span></div>
        <div class="panel-body">
          ${session.configured ? "" : '<div class="scope-warning">当前为旧数据兼容模式：保存任意组后，只有勾选的主机组和主机保留在纳管范围。</div>'}
          <div class="field">
            <label>搜索主机组</label>
            <div class="input-affix">${icon("search")}<input class="input" id="scopeGroupSearch" placeholder="输入主机组名称…" value="${esc(session.groupQuery)}" /></div>
          </div>
          <div class="scope-group-list" id="scopeGroupList">${groupRows}</div>
          <div class="form-section" style="margin-top:14px">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px">
              <h4 style="margin:0">纳管规则</h4>
              <a class="link-btn" href="#/system/probe" style="padding:2px 4px;text-decoration:none" title="前往系统管理 → 扫描与调度修改">${session.autoEnroll ? '<span class="badge ok">自动纳管新主机：已开启</span>' : '<span class="badge off">自动纳管新主机：已关闭</span>'}</a>
            </div>
            <p>勾选主机组时，如果组内一台主机都没勾，会自动把全组主机设为纳管；组内已有勾选则保留。${session.autoEnroll ? "当前已开启「自动纳管新增主机」，已选主机组在 Zabbix 新增主机时将自动纳入并开扫。" : "当前为手动确认模式，Zabbix 新增主机需手动勾选或前往系统管理开启自动纳管。"}</p>
          </div>
        </div>
      </aside>
      <section class="split-main" data-panel="main">
        <div id="scopeHostPanel"></div>
      </section>
    </div>`);
  hydrateIcons(document.getElementById("scopeWorkspace"));
  bindAssetsTabs();
  document.getElementById("scopeGroupSearch").addEventListener("input", debounce((e) => {
    session.groupQuery = e.target.value.trim().toLowerCase();
    paint();
    setTimeout(() => {
      const input = document.getElementById("scopeGroupSearch");
      if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); }
    }, 0);
  }, 300));
  document.getElementById("scopeGoBoard").addEventListener("click", () => { location.hash = "#/groups"; });
  document.getElementById("scopeSaveAll").addEventListener("click", saveAll);
  bindGroupList();
  renderHostPanel();
}

function groupRow(group) {
  const selected = session.groupSelected.get(group.groupid);
  const dirty = session.dirty.has(group.groupid);
  const draft = session.hostDrafts.get(group.groupid);
  const sub = dirty && draft
    ? `共 ${group.host_total} 台 · 已勾选 ${draft.size} 台`
    : `共 ${group.host_total} 台 · 已纳管 ${group.host_managed} 台`;
  return `
    <div class="scope-group-row ${session.active === group.groupid ? "active" : ""} ${selected ? "selected" : ""}" data-groupid="${group.groupid}">
      <input type="checkbox" class="checkbox scope-group-check" data-groupid="${group.groupid}" ${selected ? "checked" : ""} aria-label="纳入候选 ${esc(group.name)}" />
      <div class="scope-group-main">
        <div class="scope-group-name">${esc(group.name)} ${dirty ? '<span class="badge warn">未保存</span>' : ""}</div>
        <div class="scope-group-sub">${sub}</div>
      </div>
      <span class="badge scope-group-state ${selected ? "ok" : "off"}">${selected ? "候选" : "未选"}</span>
    </div>`;
}

function updateGroupSub(groupid) {
  const row = document.querySelector(`.scope-group-row[data-groupid="${groupid}"]`);
  if (!row) return;
  const group = session.groups.find((g) => g.groupid === groupid);
  const draft = session.hostDrafts.get(groupid);
  const sub = row.querySelector(".scope-group-sub");
  if (group && sub && draft && session.dirty.has(groupid)) {
    sub.textContent = `共 ${group.host_total} 台 · 已勾选 ${draft.size} 台`;
  }
}

function bindGroupList() {
  const list = document.getElementById("scopeGroupList");
  if (!list) return;
  list.addEventListener("change", async (event) => {
    const cb = event.target.closest(".scope-group-check");
    if (!cb) return;
    const groupid = cb.dataset.groupid;
    const checked = cb.checked;
    session.groupSelected.set(groupid, checked);
    session.dirty.add(groupid);
    let autoCount = 0;
    if (checked) {
      try {
        await loadHosts(groupid);
        const draft = session.hostDrafts.get(groupid) || new Set();
        if (draft.size === 0) {
          (session.hostCache.get(groupid) || []).forEach((h) => draft.add(h.hostid));
          session.hostDrafts.set(groupid, draft);
          autoCount = draft.size;
        }
      } catch (err) {
        toast(err.message, "bad");
        session.groupSelected.set(groupid, false);
        session.dirty.delete(groupid);
        cb.checked = false;
      }
    }
    const row = cb.closest(".scope-group-row");
    if (row) {
      const active = session.groupSelected.get(groupid);
      row.classList.toggle("selected", active);
      const badge = row.querySelector(".scope-group-state");
      if (badge) { badge.className = `badge scope-group-state ${active ? "ok" : "off"}`; badge.textContent = active ? "候选" : "未选"; }
    }
    if (autoCount) toast(`组内未勾选主机，已自动同步纳管全组 ${autoCount} 台`);
    if (groupid === session.active) renderHostPanel();
    updateGroupSub(groupid);
    refreshSaveAll();
  });
  list.addEventListener("click", async (event) => {
    if (event.target.closest("input")) return;
    const row = event.target.closest(".scope-group-row");
    if (!row) return;
    const groupid = row.dataset.groupid;
    if (groupid === session.active) return;
    session.active = groupid;
    session.hostQuery = "";
    document.querySelectorAll(".scope-group-row").forEach((r) => r.classList.toggle("active", r.dataset.groupid === groupid));
    const panel = document.getElementById("scopeHostPanel");
    if (panel) panel.innerHTML = '<div class="loading-block"><span class="spinner"></span> 正在加载主机…</div>';
    try {
      await loadHosts(groupid);
      updateGroupSub(groupid);
      renderHostPanel();
    } catch (err) {
      toast(err.message, "bad");
      panel.innerHTML = `<div class="empty-state">${esc(err.message)}</div>`;
    }
  });
}

function refreshSaveAll() {
  const saveAll = document.getElementById("scopeSaveAll");
  if (!saveAll) return;
  saveAll.disabled = !session.dirty.size;
  saveAll.textContent = `保存全部修改${session.dirty.size ? `（${session.dirty.size}）` : ""}`;
}

function ensureGroupSelected(groupid) {
  if (session.groupSelected.get(groupid)) return false;
  session.groupSelected.set(groupid, true);
  session.dirty.add(groupid);
  const row = document.querySelector(`.scope-group-row[data-groupid="${groupid}"]`);
  if (row) {
    row.classList.add("selected");
    const cb = row.querySelector(".scope-group-check");
    if (cb) cb.checked = true;
    const badge = row.querySelector(".scope-group-state");
    if (badge) { badge.className = "badge scope-group-state ok"; badge.textContent = "候选"; }
  }
  refreshSaveAll();
  return true;
}

function renderHostPanel() {
  const panel = document.getElementById("scopeHostPanel");
  if (!panel) return;
  if (!session.active) {
    panel.innerHTML = `<div class="panel-body">${emptyState("没有可选择的主机组", "请先在 Zabbix 中创建主机组")}</div>`;
    return;
  }
  const group = session.groups.find((g) => g.groupid === session.active);
  if (!group) { panel.innerHTML = ""; return; }
  const hosts = session.hostCache.get(session.active) || [];
  const draft = session.hostDrafts.get(session.active) || new Set();
  const selectedGroup = session.groupSelected.get(session.active);
  const query = session.hostQuery;
  const filtered = hosts.filter((h) => !query || h.name.toLowerCase().includes(query) || (h.ip || "").includes(query) || h.host.toLowerCase().includes(query));
  const rows = filtered.map((host) => hostRow(host, draft.has(host.hostid))).join("");
  const allFiltered = filtered.length > 0 && filtered.every((h) => draft.has(h.hostid));
  const count = draft.size;
  panel.innerHTML = `
    <div class="panel-head">
      <div>
        <h3>${esc(group.name)}</h3>
        <p>${hosts.length} 台主机 · 本组已勾选 ${count} 台${selectedGroup ? "" : " · 组未加入候选"}</p>
      </div>
    </div>
    <div class="panel-body">
      ${selectedGroup
        ? (count === 0 ? '<div class="scope-warning">本组已加入候选但未勾选任何主机：保存后该组不会纳管主机。点“全选当前结果”可重新勾选。</div>' : "")
        : '<div class="scope-warning">该主机组未加入候选范围：保存后组内勾选会保留，但不会进入扫描调度。重新勾选该组即可恢复。</div>'}
      <div class="scope-toolbar">
        <div class="input-affix scope-host-search">${icon("search")}<input class="input" id="scopeHostSearch" placeholder="主机名 / IP" value="${esc(query)}" /></div>
        <button class="btn small" id="scopeSelectAll">全选当前结果</button>
        <button class="btn small ghost" id="scopeClear">清空本组</button>
        <button class="btn small primary" id="scopeSave">保存本组</button>
      </div>
      <div class="table-wrap">
        <table class="host-table scope-host-table">
          <thead><tr>
            <th style="width:34px"><input type="checkbox" class="checkbox" id="scopeHostCheckAll" ${allFiltered ? "checked" : ""} /></th>
            <th>主机</th><th>IP</th><th>Agent</th><th>纳管状态</th><th>最近扫描</th>
          </tr></thead>
          <tbody id="scopeHostTbody">${rows || `<tr><td colspan="6">${emptyState("没有匹配的主机", "调整搜索条件")}</td></tr>`}</tbody>
        </table>
      </div>
    </div>`;
  hydrateIcons(panel);
  document.getElementById("scopeHostSearch").addEventListener("input", debounce((e) => {
    session.hostQuery = e.target.value.trim().toLowerCase();
    renderHostPanel();
    setTimeout(() => {
      const input = document.getElementById("scopeHostSearch");
      if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); }
    }, 0);
  }, 260));
  document.getElementById("scopeSelectAll").addEventListener("click", () => {
    filtered.forEach((h) => draft.add(h.hostid));
    session.hostDrafts.set(session.active, draft);
    session.dirty.add(session.active);
    ensureGroupSelected(session.active);
    refreshSaveAll();
    updateGroupSub(session.active);
    renderHostPanel();
  });
  document.getElementById("scopeClear").addEventListener("click", () => {
    draft.clear();
    session.hostDrafts.set(session.active, draft);
    session.dirty.add(session.active);
    refreshSaveAll();
    updateGroupSub(session.active);
    renderHostPanel();
  });
  document.getElementById("scopeSave").addEventListener("click", () => saveGroup(session.active));
  document.getElementById("scopeHostCheckAll").addEventListener("change", (event) => {
    filtered.forEach((h) => {
      if (event.target.checked) draft.add(h.hostid); else draft.delete(h.hostid);
    });
    session.hostDrafts.set(session.active, draft);
    session.dirty.add(session.active);
    if (event.target.checked) ensureGroupSelected(session.active);
    refreshSaveAll();
    updateGroupSub(session.active);
    renderHostPanel();
  });
  panel.querySelectorAll("#scopeHostTbody tr[data-hostid]").forEach((tr) => {
    tr.addEventListener("click", (event) => {
      if (event.target.closest("input,button,a")) return;
      location.hash = `#/host/${tr.dataset.hostid}`;
    });
    const cb = tr.querySelector(".scope-host-check");
    if (cb) cb.addEventListener("change", () => {
      if (cb.checked) draft.add(tr.dataset.hostid); else draft.delete(tr.dataset.hostid);
      tr.classList.toggle("selected", cb.checked);
      session.hostDrafts.set(session.active, draft);
      session.dirty.add(session.active);
      const autoSelected = cb.checked && ensureGroupSelected(session.active);
      updateGroupSub(session.active);
      if (autoSelected) {
        renderHostPanel();
        return;
      }
      const head = panel.querySelector(".panel-head p");
      if (head) head.textContent = `${hosts.length} 台主机 · 本组已勾选 ${draft.size} 台${session.groupSelected.get(session.active) ? "" : " · 组未加入候选"}`;
      refreshSaveAll();
      renderHostPanel();
    });
  });
}

function hostRow(host, selected) {
  const agent = host.agent.code === "online" ? '<span class="badge ok">在线</span>'
    : host.agent.code === "offline" ? '<span class="badge bad">离线</span>'
    : host.agent.code === "disabled" ? '<span class="badge off">已停用</span>'
    : '<span class="badge off">未登记</span>';
  return `
    <tr data-hostid="${host.hostid}" class="${selected ? "selected" : ""}">
      <td><input type="checkbox" class="checkbox scope-host-check" ${selected ? "checked" : ""} /></td>
      <td>
        <div class="host-name">${esc(host.name)}</div>
        ${host.host && host.host !== host.ip ? `<div class="host-tech">${esc(host.host)}</div>` : ""}
      </td>
      <td class="mono">${host.ip ? esc(host.ip) : '<span class="badge warn" title="没有 IP 的主机纳管后无法扫描，可在主机列表补录">无 IP</span>'}</td>
      <td>${agent}</td>
      <td>${host.managed ? '<span class="badge ok">已纳管</span>' : '<span class="badge off">未纳管</span>'}</td>
      <td>${host.last_scan ? timeAgo(host.last_scan) : '<span style="color:var(--muted)">未扫描</span>'}</td>
    </tr>`;
}

async function saveGroup(groupid) {
  const btn = document.getElementById("scopeSave");
  if (btn) { btn.disabled = true; btn.textContent = "保存中…"; }
  try {
    const draft = session.hostDrafts.get(groupid) || new Set();
    await api(`/api/scope/groups/${groupid}`, {
      method: "PUT",
      body: JSON.stringify({ selected: session.groupSelected.get(groupid), hostids: [...draft] }),
    });
    session.dirty.delete(groupid);
    const noIp = countNoIp(groupid);
    toast(noIp
      ? `纳管范围已保存；其中 ${noIp} 台无 IP，无法扫描，请在主机列表点「补录 IP」`
      : "纳管范围已保存，等待下一轮调度扫描", noIp ? "warn" : "ok");
    await renderScope(groupid);
  } catch (err) {
    toast(err.message, "bad");
    if (btn) { btn.disabled = false; btn.textContent = "保存本组"; }
  }
}

function countNoIp(groupid) {
  if (!session.groupSelected.get(groupid)) return 0;
  const draft = session.hostDrafts.get(groupid) || new Set();
  return (session.hostCache.get(groupid) || []).filter((h) => draft.has(h.hostid) && !h.ip).length;
}

async function saveAll() {
  const btn = document.getElementById("scopeSaveAll");
  if (btn) { btn.disabled = true; btn.textContent = "保存中…"; }
  let ok = 0;
  const noIp = [...session.dirty].reduce((n, gid) => n + countNoIp(gid), 0);
  try {
    for (const groupid of [...session.dirty]) {
      const body = { selected: session.groupSelected.get(groupid) };
      if (session.hostDrafts.has(groupid)) body.hostids = [...session.hostDrafts.get(groupid)];
      await api(`/api/scope/groups/${groupid}`, { method: "PUT", body: JSON.stringify(body) });
      ok += 1;
    }
    toast(noIp
      ? `已保存 ${ok} 个主机组；其中 ${noIp} 台无 IP，无法扫描，请在主机列表点「补录 IP」`
      : `已保存 ${ok} 个主机组的范围，等待下一轮调度扫描`, noIp ? "warn" : "ok");
    await renderScope(session.active);
  } catch (err) {
    toast(`已保存 ${ok} 组，后续失败：${err.message}`, "bad");
    if (btn) { btn.disabled = false; btn.textContent = `保存全部修改（${session.dirty.size}）`; }
  }
}

export { renderScope };
