/* 主机管理：直接维护 Zabbix 主机组与主机（新建 / 删除 / 重命名 / 拖拽换组）。 */
import { api } from "../api.js";
import { esc, toast, setContent, icon, emptyState, breadcrumb, debounce, hydrateIcons } from "../ui.js";
import { openModal, closeModal, askConfirm } from "../components/modal.js";
import { assetsTabsHtml, bindAssetsTabs } from "./assets.js";

const P = () => window.Portal;
let session = null;
let dragPayload = null; // {type: "host", hostid, from} | {type: "group", groupid, system}

async function renderManage(groupid) {
  breadcrumb([{ label: "资产管理", hash: "#/assets/scope" }, { label: "主机与分组" }]);
  setContent('<div class="loading-block"><span class="spinner"></span> 正在加载主机组与主机…</div>');
  try {
    const data = await api("/api/manage/groups");
    const groups = data.groups || [];
    session = {
      groups,
      hostCache: new Map(),
      active: null,
      groupQuery: "",
    };
    const preferred = groups.find((g) => g.groupid === groupid)
      || groups.find((g) => g.host_total > 0)
      || groups[0];
    session.active = preferred ? preferred.groupid : null;
    if (session.active) await loadHosts(session.active);
    paint();
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state"><span class="big">⚠</span>加载失败：${esc(err.message)}</div>`);
  }
}

async function loadHosts(groupid) {
  const data = await api(`/api/manage/groups/${groupid}/hosts`);
  session.hostCache.set(groupid, data.hosts || []);
}

async function reload() {
  const active = session ? session.active : null;
  await renderManage(active);
}

function paint() {
  const visible = session.groups.filter((g) => !session.groupQuery || g.name.toLowerCase().includes(session.groupQuery));
  const custom = visible.filter((g) => !g.system);
  const system = visible.filter((g) => g.system);
  const section = (title, list) => list.length ? `
    <div class="mg-section-title">${title}<span>${list.length}</span></div>
    ${list.map(groupRow).join("")}` : "";
  const rows = section("自建主机组", custom) + section("系统主机组", system)
    || `<div class="panel-note" style="padding:12px">没有匹配的主机组</div>`;
  setContent(`
    <div class="page-head">
      <div>
        <h2>资产管理</h2>
        <p>维护 Zabbix 主机组与主机资产，支持分组排序与主机换组</p>
      </div>
      <div class="host-actions">
        <button class="btn primary" id="mgNewGroup">${icon("plus")} 新建主机组</button>
      </div>
    </div>
    ${assetsTabsHtml("manage")}
    <div class="split-panel" id="mgWorkspace">
      <aside class="split-side" data-panel="filters">
        <div class="panel-head"><h3>主机组</h3><span class="panel-note">${session.groups.length} 个</span></div>
        <div class="panel-body">
          <div class="field">
            <label for="mgGroupSearch">搜索主机组</label>
            <div class="input-affix">${icon("search")}<input class="input" id="mgGroupSearch" placeholder="输入主机组名称…" value="${esc(session.groupQuery)}" /></div>
          </div>
          <div class="scope-group-list" id="mgGroupList">${rows}</div>
          <div class="mg-newgroup-drop" id="mgNewGroupDrop" title="把主机拖到这里，新建一个主机组并移入">
            ${icon("plus")}<span>新建分组 · 拖入主机</span>
          </div>
        </div>
      </aside>
      <section class="split-main" data-panel="main">
        <div id="mgHostPanel"></div>
      </section>
    </div>`);
  hydrateIcons(document.getElementById("mgWorkspace"));
  bindAssetsTabs();
  document.getElementById("mgNewGroup").addEventListener("click", openNewGroup);
  document.getElementById("mgGroupSearch").addEventListener("input", debounce((e) => {
    session.groupQuery = e.target.value.trim().toLowerCase();
    paint();
    setTimeout(() => {
      const input = document.getElementById("mgGroupSearch");
      if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); }
    }, 0);
  }, 300));
  bindGroupList();
  bindDrag();
  renderHostPanel();
}

/* 拖拽交互：支持左侧主机组卡片互相换位，以及右侧主机行拖到左侧组/「新建分组」换组。 */
function bindDrag() {
  const list = document.getElementById("mgGroupList");
  const zone = document.getElementById("mgNewGroupDrop");
  const clearTargets = () => {
    document.querySelectorAll(".scope-group-row.drop-target, .scope-group-row.drop-before, .scope-group-row.drop-after, .mg-newgroup-drop.drop-target")
      .forEach((el) => el.classList.remove("drop-target", "drop-before", "drop-after"));
  };
  if (list) {
    list.addEventListener("dragstart", (event) => {
      if (event.target.closest("button")) {
        event.preventDefault();
        return;
      }
      const row = event.target.closest(".scope-group-row[data-groupid]");
      if (!row) return;
      dragPayload = {
        type: "group",
        groupid: row.dataset.groupid,
        system: row.dataset.system === "1",
      };
      event.dataTransfer.effectAllowed = "move";
      try { event.dataTransfer.setData("text/plain", `group:${row.dataset.groupid}`); } catch (e) { /* ignore */ }
      row.classList.add("group-dragging");
      document.body.classList.add("mg-group-dragging");
    });
    list.addEventListener("dragend", endDrag);
    list.addEventListener("dragover", (event) => {
      const row = event.target.closest(".scope-group-row");
      if (!row || !dragPayload) return;
      if (dragPayload.type === "host") {
        if (row.dataset.groupid === dragPayload.from) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = "move";
        clearTargets();
        row.classList.add("drop-target");
        return;
      }
      if (dragPayload.type === "group") {
        if (row.dataset.groupid === dragPayload.groupid) return;
        if ((row.dataset.system === "1") !== dragPayload.system) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = "move";
        const fromIdx = session.groups.findIndex((g) => g.groupid === dragPayload.groupid);
        const toIdx = session.groups.findIndex((g) => g.groupid === row.dataset.groupid);
        const after = fromIdx < toIdx;
        clearTargets();
        row.classList.add(after ? "drop-after" : "drop-before");
      }
    });
    list.addEventListener("dragleave", (event) => {
      const row = event.target.closest(".scope-group-row");
      if (row && !row.contains(event.relatedTarget)) {
        row.classList.remove("drop-target", "drop-before", "drop-after");
      }
    });
    list.addEventListener("drop", (event) => {
      const row = event.target.closest(".scope-group-row");
      if (!row || !dragPayload) return;
      event.preventDefault();
      const payload = dragPayload;
      if (payload.type === "host") {
        clearTargets();
        const to = row.dataset.groupid;
        if (to === payload.from) return;
        const host = (session.hostCache.get(payload.from) || []).find((h) => h.hostid === payload.hostid);
        if (host) openMove(host, to);
        return;
      }
      if (payload.type === "group") {
        clearTargets();
        if (row.dataset.groupid === payload.groupid) return;
        if ((row.dataset.system === "1") !== payload.system) return;
        const fromIdx = session.groups.findIndex((g) => g.groupid === payload.groupid);
        const toIdx = session.groups.findIndex((g) => g.groupid === row.dataset.groupid);
        reorderGroup(payload.groupid, row.dataset.groupid, fromIdx < toIdx);
      }
    });
  }
  if (zone) {
    zone.addEventListener("dragover", (event) => {
      if (!dragPayload || dragPayload.type !== "host") return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "move";
      clearTargets();
      zone.classList.add("drop-target");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("drop-target"));
    zone.addEventListener("drop", (event) => {
      if (!dragPayload || dragPayload.type !== "host") return;
      event.preventDefault();
      clearTargets();
      const host = (session.hostCache.get(dragPayload.from) || []).find((h) => h.hostid === dragPayload.hostid);
      if (host) openMove(host, "__new__");
    });
    zone.addEventListener("click", () => openNewGroup());
  }
}

function endDrag() {
  dragPayload = null;
  document.body.classList.remove("mg-dragging", "mg-group-dragging");
  document.querySelectorAll(".scope-group-row.drop-target, .scope-group-row.drop-before, .scope-group-row.drop-after, .mg-newgroup-drop.drop-target")
    .forEach((el) => el.classList.remove("drop-target", "drop-before", "drop-after"));
  document.querySelectorAll(".mg-host-table tr.dragging, .scope-group-row.group-dragging")
    .forEach((el) => el.classList.remove("dragging", "group-dragging"));
}

function refreshGroupListDom() {
  const list = document.getElementById("mgGroupList");
  if (!list || !session) return;
  const visible = session.groups.filter((g) => !session.groupQuery || g.name.toLowerCase().includes(session.groupQuery));
  const custom = visible.filter((g) => !g.system);
  const system = visible.filter((g) => g.system);
  const section = (title, items) => items.length ? `
    <div class="mg-section-title">${title}<span>${items.length}</span></div>
    ${items.map(groupRow).join("")}` : "";
  list.innerHTML = section("自建主机组", custom) + section("系统主机组", system)
    || `<div class="panel-note" style="padding:12px">没有匹配的主机组</div>`;
  hydrateIcons(list);
}

async function reorderGroup(fromId, toId, insertAfter) {
  if (!session || fromId === toId) return;
  const prev = [...session.groups];
  const fromIdx = session.groups.findIndex((g) => g.groupid === fromId);
  if (fromIdx < 0) return;
  const [moved] = session.groups.splice(fromIdx, 1);
  const toIdx = session.groups.findIndex((g) => g.groupid === toId);
  if (toIdx < 0) {
    session.groups = prev;
    return;
  }
  const nextIdx = insertAfter ? toIdx + 1 : toIdx;
  session.groups.splice(nextIdx, 0, moved);
  // 若最终顺序与移动前完全一致则不发请求
  if (session.groups.every((g, i) => g.groupid === prev[i].groupid)) return;
  refreshGroupListDom();
  const groupids = [
    ...session.groups.filter((g) => !g.system).map((g) => g.groupid),
    ...session.groups.filter((g) => g.system).map((g) => g.groupid),
  ];
  try {
    await api("/api/manage/groups/order", { method: "PUT", body: JSON.stringify({ groupids }) });
    toast("主机组排序已保存");
  } catch (err) {
    session.groups = prev;
    refreshGroupListDom();
    toast(err.message, "bad");
  }
}

function groupRow(group) {
  const active = session.active === group.groupid;
  const empty = group.host_total === 0;
  return `
    <div class="scope-group-row mg-group-card ${active ? "active" : ""}" draggable="true" tabindex="0" aria-keyshortcuts="Alt+ArrowUp Alt+ArrowDown" data-groupid="${group.groupid}" data-system="${group.system ? "1" : "0"}" title="拖动可调整主机组顺序；聚焦后按 Alt+↑/↓ 移动">
      <span class="mg-group-handle" aria-hidden="true">⋮⋮</span>
      <div class="scope-group-main">
        <div class="scope-group-name">${esc(group.name)}</div>
        <div class="scope-group-sub">${group.host_total} 台主机</div>
      </div>
      <div class="row-actions" style="flex-shrink:0">
        <button type="button" class="link-btn" data-mg-rename="${group.groupid}">重命名</button>
        <button type="button" class="link-btn danger" data-mg-delgroup="${group.groupid}" ${empty ? "" : 'disabled title="组内还有主机，请先删除或移出主机"'}>删除</button>
      </div>
    </div>`;
}

function bindGroupList() {
  const list = document.getElementById("mgGroupList");
  if (!list) return;
  list.addEventListener("keydown", (event) => {
    if (!event.altKey || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
    const row = event.target.closest(".scope-group-row[data-groupid]");
    if (!row) return;
    const sys = row.dataset.system === "1";
    const same = [...list.querySelectorAll(`.scope-group-row[data-system="${sys ? "1" : "0"}"]`)];
    const idx = same.indexOf(row);
    const target = event.key === "ArrowUp" ? same[idx - 1] : same[idx + 1];
    if (!target) return;
    event.preventDefault();
    const gid = row.dataset.groupid;
    reorderGroup(gid, target.dataset.groupid, event.key === "ArrowDown").then(() => {
      const el = list.querySelector(`.scope-group-row[data-groupid="${gid}"]`);
      if (el) el.focus({ preventScroll: true });
    });
  });
  list.addEventListener("click", async (event) => {
    const rename = event.target.closest("[data-mg-rename]");
    if (rename) {
      event.stopPropagation();
      const group = session.groups.find((g) => g.groupid === rename.dataset.mgRename);
      if (group) openRenameGroup(group);
      return;
    }
    const del = event.target.closest("[data-mg-delgroup]");
    if (del) {
      event.stopPropagation();
      if (del.disabled) return;
      const group = session.groups.find((g) => g.groupid === del.dataset.mgDelgroup);
      if (group) deleteGroup(group);
      return;
    }
    const row = event.target.closest(".scope-group-row");
    if (!row) return;
    const groupid = row.dataset.groupid;
    if (groupid === session.active) return;
    session.active = groupid;
    document.querySelectorAll(".scope-group-row").forEach((r) => r.classList.toggle("active", r.dataset.groupid === groupid));
    const panel = document.getElementById("mgHostPanel");
    if (panel) panel.innerHTML = '<div class="loading-block"><span class="spinner"></span> 正在加载主机…</div>';
    try {
      await loadHosts(groupid);
      renderHostPanel();
    } catch (err) {
      toast(err.message, "bad");
      panel.innerHTML = `<div class="empty-state">${esc(err.message)}</div>`;
    }
  });
}

function renderHostPanel() {
  const panel = document.getElementById("mgHostPanel");
  if (!panel) return;
  if (!session.active) {
    panel.innerHTML = `<div class="panel-body">${emptyState("还没有主机组", "点右上角「新建主机组」开始")}</div>`;
    return;
  }
  const group = session.groups.find((g) => g.groupid === session.active);
  if (!group) { panel.innerHTML = ""; return; }
  const hosts = session.hostCache.get(session.active) || [];
  const rows = hosts.map(hostRow).join("");
  panel.innerHTML = `
    <div class="panel-head">
      <div>
        <h3>${esc(group.name)}</h3>
        <p>${hosts.length} 台主机 · 可视化名称只影响展示，技术主机名保持不变</p>
      </div>
      <div class="head-actions">
        <button class="btn small primary" id="mgNewHost">${icon("plus")} 新建主机</button>
      </div>
    </div>
    <div class="panel-body">
      <div class="table-wrap">
        <table class="host-table mg-host-table">
          <thead><tr>
            <th>可视化名称</th><th>技术主机名</th><th>IP</th><th>纳管状态</th><th style="text-align:right">操作</th>
          </tr></thead>
          <tbody id="mgHostTbody">${rows || `<tr><td colspan="5">${emptyState("该组暂无主机", "点「新建主机」添加")}</td></tr>`}</tbody>
        </table>
      </div>
    </div>`;
  hydrateIcons(panel);
  document.getElementById("mgNewHost").addEventListener("click", () => openNewHost(group));
  panel.querySelectorAll("[data-mg-renamehost]").forEach((btn) => btn.addEventListener("click", () => {
    const host = hosts.find((h) => h.hostid === btn.dataset.mgRenamehost);
    if (host) openRenameHost(host);
  }));
  panel.querySelectorAll("[data-mg-delhost]").forEach((btn) => btn.addEventListener("click", () => {
    const host = hosts.find((h) => h.hostid === btn.dataset.mgDelhost);
    if (host) deleteHost(host);
  }));
  panel.querySelectorAll("[data-mg-movehost]").forEach((btn) => btn.addEventListener("click", () => {
    const host = hosts.find((h) => h.hostid === btn.dataset.mgMovehost);
    if (host) openMove(host);
  }));
  panel.querySelectorAll("#mgHostTbody tr[draggable]").forEach((tr) => {
    tr.addEventListener("dragstart", (event) => {
      dragPayload = { type: "host", hostid: tr.dataset.hostid, from: session.active };
      event.dataTransfer.effectAllowed = "move";
      event.dataTransfer.setData("text/plain", tr.dataset.hostid);
      tr.classList.add("dragging");
      document.body.classList.add("mg-dragging");
    });
    tr.addEventListener("dragend", endDrag);
  });
}

function hostRow(host) {
  return `
    <tr data-hostid="${host.hostid}" draggable="true" title="拖动到左侧主机组可换组">
      <td><div class="host-name"><span class="mg-drag-handle" aria-hidden="true">⋮⋮</span>${esc(host.name || host.host)}</div></td>
      <td class="mono">${esc(host.host)}</td>
      <td class="mono">${host.ip ? esc(host.ip) : '<span class="badge warn">无 IP</span>'}</td>
      <td>${host.managed ? '<span class="badge ok">已纳管</span>' : '<span class="badge off">未纳管</span>'}</td>
      <td>
        <div class="row-actions" style="justify-content:flex-end">
          <button class="link-btn" data-mg-movehost="${host.hostid}">移动</button>
          <button class="link-btn" data-mg-renamehost="${host.hostid}">重命名</button>
          <button class="link-btn danger" data-mg-delhost="${host.hostid}">删除</button>
        </div>
      </td>
    </tr>`;
}

/* ------------------------------------------------------------------ 主机组动作 */

function openNewGroup() {
  openModal("新建主机组", `
    <div class="field">
      <label for="mgName">主机组名称</label>
      <input class="input" id="mgName" maxlength="255" placeholder="如：核心业务系统" />
      <div class="help">名称在 Zabbix 内唯一，创建后可随时改名。</div>
    </div>`,
    '<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="mgOk">创建</button>');
  document.getElementById("mgName").focus();
  document.getElementById("mgOk").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const name = document.getElementById("mgName").value.trim();
    if (!name) { toast("请输入主机组名称", "bad"); return; }
    btn.disabled = true;
    try {
      const res = await api("/api/manage/groups", { method: "POST", body: JSON.stringify({ name }) });
      toast(`主机组「${name}」已创建`);
      closeModal();
      session.active = res.groupid;
      await reload();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
  });
}

function openRenameGroup(group) {
  openModal(`主机组重命名 · ${esc(group.name)}`, `
    <div class="field">
      <label for="mgName">新名称</label>
      <input class="input" id="mgName" maxlength="255" value="${esc(group.name)}" />
      <div class="help">只改 Zabbix 主机组名称，组内主机与纳管范围不受影响。</div>
    </div>`,
    '<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="mgOk">保存</button>');
  document.getElementById("mgName").focus();
  document.getElementById("mgOk").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const name = document.getElementById("mgName").value.trim();
    if (!name) { toast("请输入主机组名称", "bad"); return; }
    btn.disabled = true;
    try {
      await api(`/api/manage/groups/${group.groupid}`, { method: "PUT", body: JSON.stringify({ name }) });
      toast(`主机组已重命名为「${name}」`);
      closeModal();
      await reload();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
  });
}

async function deleteGroup(group) {
  const ok = await askConfirm(
    `删除主机组「${esc(group.name)}」`,
    `<p>该组当前没有主机。删除后：</p>
     <ul class="confirm-list">
       <li>Zabbix 中的主机组被移除</li>
       <li>看板侧该组的纳管范围与分组配置一并清理</li>
       <li>操作不可恢复，会记录到审计日志</li>
     </ul>`,
    "删除主机组", { danger: true },
  );
  if (!ok) return;
  try {
    await api(`/api/manage/groups/${group.groupid}`, { method: "DELETE" });
    toast(`主机组「${group.name}」已删除`);
    if (session.active === group.groupid) session.active = null;
    await reload();
  } catch (err) { toast(err.message, "bad"); }
}

/* ------------------------------------------------------------------ 主机动作 */

function openNewHost(group) {
  const chips = session.groups.map((g) =>
    `<button class="chip ${g.groupid === group.groupid ? "on" : ""}" data-mg-group="${g.groupid}">${esc(g.name)}</button>`).join("");
  openModal(`新建主机 · ${esc(group.name)}`, `
    <div class="form-grid">
      <div class="field">
        <label for="mhHost">技术主机名</label>
        <input class="input" id="mhHost" maxlength="128" placeholder="如 web-prod-01" />
        <div class="help">Zabbix 内部唯一标识，创建后不可修改。</div>
      </div>
      <div class="field">
        <label for="mhName">可视化名称</label>
        <input class="input" id="mhName" maxlength="128" placeholder="留空则与技术主机名相同" />
        <div class="help">看板与 Zabbix 列表展示的名称，之后可随时改。</div>
      </div>
    </div>
    <div class="field">
      <label>所属主机组（可多选）</label>
      <div class="chips" id="mhGroups">${chips}</div>
    </div>
    <div class="field">
      <label for="mhIp">探测 IP（可选）</label>
      <input class="input" id="mhIp" placeholder="如 192.168.1.10，留空则稍后补录" />
      <div class="help">填写后会同时在 Zabbix 登记 Agent 接口；留空的主机纳管后需补录 IP 才能扫描。</div>
    </div>`,
    '<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="mgOk">创建主机</button>');
  document.querySelectorAll("#mhGroups .chip").forEach((chip) => chip.addEventListener("click", () => chip.classList.toggle("on")));
  document.getElementById("mhHost").focus();
  document.getElementById("mgOk").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const host = document.getElementById("mhHost").value.trim();
    const name = document.getElementById("mhName").value.trim();
    const ip = document.getElementById("mhIp").value.trim();
    const groupids = [...document.querySelectorAll("#mhGroups .chip.on")].map((c) => c.dataset.mgGroup);
    if (!host) { toast("请输入技术主机名", "bad"); return; }
    if (!groupids.length) { toast("请至少选择一个主机组", "bad"); return; }
    btn.disabled = true;
    try {
      await api("/api/manage/hosts", { method: "POST", body: JSON.stringify({ host, name, groupids, ip }) });
      toast(`主机「${name || host}」已创建${ip ? "" : "（未填 IP，扫描前请先补录）"}`, ip ? "ok" : "warn");
      closeModal();
      await reload();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
  });
}

function openRenameHost(host) {
  openModal(`主机重命名 · ${esc(host.host)}`, `
    <div class="field">
      <label for="mhName">可视化名称</label>
      <input class="input" id="mhName" maxlength="128" value="${esc(host.name || host.host)}" />
      <div class="help">只修改展示名称；技术主机名 <b class="mono">${esc(host.host)}</b> 保持不变，触发器与历史数据不受影响。</div>
    </div>`,
    '<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="mgOk">保存</button>');
  document.getElementById("mhName").focus();
  document.getElementById("mgOk").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const name = document.getElementById("mhName").value.trim();
    if (!name) { toast("请输入可视化名称", "bad"); return; }
    btn.disabled = true;
    try {
      await api(`/api/manage/hosts/${host.hostid}`, { method: "PUT", body: JSON.stringify({ name }) });
      toast(`主机已重命名为「${name}」`);
      closeModal();
      await reload();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
  });
}

async function deleteHost(host) {
  const ok = await askConfirm(
    `删除主机「${esc(host.name || host.host)}」`,
    `<p>技术主机名 <b class="mono">${esc(host.host)}</b>${host.ip ? ` · IP ${esc(host.ip)}` : " · 无 IP"}。删除后：</p>
     <ul class="confirm-list">
       <li>Zabbix 中该主机的监控项、触发器与历史数据全部移除</li>
       <li>看板侧探测记录、纳管勾选与主机配置一并清理</li>
       <li>操作不可恢复，会记录到审计日志</li>
     </ul>`,
    "删除主机", { danger: true },
  );
  if (!ok) return;
  try {
    await api(`/api/manage/hosts/${host.hostid}`, { method: "DELETE" });
    toast(`主机「${host.name || host.host}」已删除`);
    await reload();
  } catch (err) { toast(err.message, "bad"); }
}

/* 移动主机换组：拖拽投放或「移动」按钮统一入口。preset 为预选目标组或 "__new__"。 */
function openMove(host, preset) {
  const from = session.active;
  const fromGroup = session.groups.find((g) => g.groupid === from);
  const others = (host.groups || []).filter((g) => g.groupid !== from);
  const chips = session.groups.map((g) => {
    const isFrom = g.groupid === from;
    const on = preset === g.groupid && !isFrom;
    return `<button class="chip ${on ? "on" : ""}" data-mg-target="${g.groupid}" ${isFrom ? "disabled" : ""}>${esc(g.name)}${isFrom ? "（当前）" : ""}</button>`;
  }).join("");
  const newOn = preset === "__new__";
  openModal(`移动主机 · ${esc(host.name || host.host)}`, `
    <div class="field">
      <label>目标主机组（单选）</label>
      <div class="chips" id="mgTargets">
        ${chips}
        <button class="chip ${newOn ? "on" : ""}" data-mg-target="__new__">＋ 新建分组</button>
      </div>
    </div>
    <div class="field" id="mgNewNameWrap" style="${newOn ? "" : "display:none"}">
      <label for="mgNewName">新分组名称</label>
      <input class="input" id="mgNewName" maxlength="255" placeholder="如：核心业务系统" />
    </div>
    <div class="help" id="mgMoveSummary"></div>`,
    '<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="mgOk">移动主机</button>');

  const summary = document.getElementById("mgMoveSummary");
  const newWrap = document.getElementById("mgNewNameWrap");
  const updateSummary = () => {
    const sel = document.querySelector("#mgTargets .chip.on");
    const target = sel ? sel.dataset.mgTarget : null;
    const keep = others.length ? `其他所属组保留：${others.map((g) => esc(g.name)).join("、")}` : "无其他所属组";
    const scopeHint = host.managed ? "；已纳管状态将自动保留到目标组" : "";
    if (target === "__new__") {
      summary.innerHTML = `从「${esc(fromGroup ? fromGroup.name : from)}」移出，加入<b>新建分组</b>；${keep}${scopeHint}。`;
    } else if (target) {
      const tg = session.groups.find((g) => g.groupid === target);
      summary.innerHTML = `从「${esc(fromGroup ? fromGroup.name : from)}」移出，加入「${esc(tg ? tg.name : target)}」；${keep}${scopeHint}。`;
    } else {
      summary.innerHTML = `请选择目标主机组。${keep}。`;
    }
  };
  document.querySelectorAll("#mgTargets .chip").forEach((chip) => chip.addEventListener("click", () => {
    if (chip.disabled) return;
    document.querySelectorAll("#mgTargets .chip").forEach((c) => c.classList.remove("on"));
    chip.classList.add("on");
    const isNew = chip.dataset.mgTarget === "__new__";
    newWrap.style.display = isNew ? "" : "none";
    if (isNew) document.getElementById("mgNewName").focus();
    updateSummary();
  }));
  updateSummary();
  if (newOn) document.getElementById("mgNewName").focus();

  document.getElementById("mgOk").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const sel = document.querySelector("#mgTargets .chip.on");
    if (!sel) { toast("请选择目标主机组", "bad"); return; }
    let target = sel.dataset.mgTarget;
    btn.disabled = true;
    try {
      if (target === "__new__") {
        const name = document.getElementById("mgNewName").value.trim();
        if (!name) { toast("请输入新分组名称", "bad"); btn.disabled = false; return; }
        const res = await api("/api/manage/groups", { method: "POST", body: JSON.stringify({ name }) });
        target = res.groupid;
      }
      const newIds = [...new Set([...(host.groups || []).map((g) => g.groupid).filter((id) => id !== from), target])];
      const moved = await api(`/api/manage/hosts/${host.hostid}/groups`, { method: "PUT", body: JSON.stringify({ groupids: newIds }) });
      const tg = session.groups.find((g) => g.groupid === target);
      toast(`主机「${host.name || host.host}」已移动到「${tg ? tg.name : "新分组"}」${moved.scope_migrated ? "（已保持纳管状态）" : ""}`);
      closeModal();
      P().refreshSideKpis();
      session.active = target;
      await reload();
    } catch (err) { toast(err.message, "bad"); btn.disabled = false; }
  });
}

export { renderManage };