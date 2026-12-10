/* 服务详情、筛选、卡片排序与趋势入口。 */
import { STATE, selectionFor, detailFiltersFor, STATUS_TEXT } from "../state.js";
import { api } from "../api.js";
import { esc, toast, timeAgo, setContent, statusClass, breadcrumb, icon, hydrateIcons, debounce, emptyState } from "../ui.js";
import { openDrawer } from "../components/drawer.js";
import { openModal, closeModal, askConfirm } from "../components/modal.js";

const P = () => window.Portal;

async function renderServices(hostid) {
  setContent('<div class="loading-block"><span class="spinner"></span> 正在加载服务卡片…</div>');
  try {
    const detail = await api(`/api/hosts/${hostid}/services`);
    STATE.detail = detail;
    const host = detail.host;
    const cfg = detail.config;
    const filters = detailFiltersFor(hostid);
    breadcrumb([
      { label: "主机组总览", hash: "#/groups" },
      { label: (host.groups[0] || {}).name || "主机组", hash: `#/group/${(host.groups[0] || {}).groupid || ""}` },
      { label: host.name },
    ]);

    const agentBadge = host.agent.code === "online" ? '<span class="badge ok">Agent 在线</span>'
      : host.agent.code === "none" ? '<span class="badge off">Agent 未登记</span>'
      : host.agent.code === "offline" ? '<span class="badge bad">Agent 离线</span>' : '<span class="badge off">Agent 未知</span>';
    const discoveryBadge = host.discovery === "zabbix_active"
      ? '<span class="badge ok" title="由 Zabbix 原生/增强模板采集并由 Service Radar 自动解析">Zabbix 模板上报</span>'
      : host.discovery === "agent_proc"
      ? '<span class="badge" title="直连被动 Agent 零扫发现全量监听端口">被动 Agent 零扫</span>'
      : host.discovery === "network"
      ? '<span class="badge" title="旁路网络只读探测与协议指纹识别">网络探测</span>'
      : "";
    const proxyBadge = host.proxy_name ? `<span class="badge warn" title="该主机归属 Zabbix Proxy 监控">Proxy: ${esc(host.proxy_name)}</span>` : "";
    const modeBadge = host.agent_mode === "active" ? '<span class="badge ok" title="主动式 Agent">主动式</span>'
      : host.agent_mode === "passive" ? '<span class="badge off" title="被动式 Agent">被动式</span>' : "";

    const html = `
      <div class="page-head" style="align-items:flex-start">
        <div>
          <h2>${esc(host.name)}</h2>
          <div class="host-meta">
            <span>IP <b class="mono">${host.ip ? esc(host.ip) : '<button class="link-btn" id="btnFixIp" title="没有 IP 无法扫描，点击补录">补录 IP</button>'}</b></span>
            <span>${agentBadge}</span>
            ${proxyBadge ? `<span>${proxyBadge}</span>` : ""}
            ${modeBadge ? `<span>${modeBadge}</span>` : ""}
            ${discoveryBadge ? `<span>${discoveryBadge}</span>` : ""}
            <span>开放端口 <b>${detail.counts.open ?? detail.counts.total}</b></span>
            ${detail.counts.companion > 0 ? `<span>附属端口 <b>${detail.counts.companion}</b></span>` : ""}
            <span style="color:var(--danger)">异常 <b>${detail.counts.abnormal}</b></span>
            <span style="color:var(--muted)">不可达 <b>${detail.counts.unreachable ?? 0}</b></span>
            <span style="color:var(--warn)">告警 <b>${detail.counts.warning}</b></span>
            <span>最近扫描 <b>${host.last_scan ? timeAgo(host.last_scan) : "未扫描"}</b></span>
          </div>
        </div>
        <div class="host-actions">
          <button class="btn" id="btnBackGroup">← 返回主机列表</button>
          <button class="btn" id="btnHostConfig">${icon("settings")} 扫描配置</button>
          ${detail.counts.abnormal > 0 ? `<button class="btn danger" id="btnClearAbnormal" title="移除全部已失联（异常）端口卡片">清理失联 (${detail.counts.abnormal})</button>` : ""}
          <a class="btn" href="${detail.zabbix_url}" target="_blank" rel="noopener">${icon("link")} Zabbix 详情</a>
          <button class="btn primary" id="btnScanHost">${icon("radar")} 立即扫描</button>
        </div>
      </div>

      <div class="toolbar">
        <div class="seg" id="protoSeg">
          ${["all:全部", "tcp:TCP", "udp:UDP"].map((pair) => { const [v, l] = pair.split(":"); return `<button data-proto="${v}" class="${(filters.proto || "all") === v ? "on" : ""}">${l}</button>`; }).join("")}
        </div>
        <div class="divider"></div>
        <div class="chips" id="svcStatusChips">
          ${["normal:正常", "abnormal:异常", "warning:警告", "offline:离线"].map((pair) => {
            const [v, l] = pair.split(":");
            const active = (filters.status || new Set()).has(v);
            return `<button class="chip ${v === "abnormal" ? "danger" : v === "warning" ? "warn" : v === "normal" ? "ok" : ""} ${active ? "on" : ""}" data-svcstatus="${v}">${l}<span class="count">${detail.counts[v] ?? 0}</span></button>`;
          }).join("")}
        </div>
        <div class="divider"></div>
        <select class="select" id="serviceFilter" style="width:136px">
          <option value="">全部服务类型</option>
          ${[...new Set(detail.services.map((s) => s.service).filter(Boolean))].sort().map((s) => `<option value="${esc(s)}" ${filters.service === s ? "selected" : ""}>${esc(s)}</option>`).join("")}
        </select>
        <input class="input" id="portFilter" placeholder="端口 / 关键字" style="width:132px" value="${esc(filters.port || "")}" />
        <div class="grow"></div>
        <label class="hint-inline" style="cursor:pointer;white-space:nowrap"><input type="checkbox" class="checkbox" id="toggleHideSystem" ${(filters.hideSystem ?? (cfg.exclude_system === 1)) ? "checked" : ""}/> 排除系统端口</label>
        <select class="select" id="sshdMode" style="width:136px">
          <option value="separate" ${(filters.sshd || cfg.sshd_mode) === "separate" ? "selected" : ""}>SSHD 单独展示</option>
          <option value="system" ${(filters.sshd || cfg.sshd_mode) === "system" ? "selected" : ""}>SSHD 归入系统端口</option>
          <option value="hidden" ${(filters.sshd || cfg.sshd_mode) === "hidden" ? "selected" : ""}>隐藏 SSHD</option>
        </select>
        <button class="btn small" id="btnSaveOrder" style="white-space:nowrap" title="拖拽排序后自动保存">${icon("check")} 保存排序</button>
      </div>
      <div id="serviceSections"></div>`;

    const wrap = document.createElement("div");
    wrap.innerHTML = html;
    const content = document.getElementById("content");
    content.innerHTML = "";
    content.appendChild(wrap);
    hydrateIcons(content);
    renderServiceSections(hostid);
    bindServiceToolbar(hostid, detail);

    document.getElementById("btnBackGroup").addEventListener("click", () => {
      const gid = (host.groups[0] || {}).groupid;
      location.hash = gid ? `#/group/${gid}` : "#/groups";
    });
    document.getElementById("btnHostConfig").addEventListener("click", () => P().openHostConfig(hostid));
    const fixIp = document.getElementById("btnFixIp");
    if (fixIp) fixIp.addEventListener("click", async () => {
      await P().openHostConfig(hostid);
      const ipInput = document.getElementById("cfgIp");
      if (ipInput) ipInput.focus();
    });
    const clearAbn = document.getElementById("btnClearAbnormal");
    if (clearAbn) clearAbn.addEventListener("click", async () => {
      const ok = await askConfirm(
        `清理失联端口 · ${host.name}`,
        `<p>将移除该主机当前全部 <b>${detail.counts.abnormal}</b> 个已失联（异常）端口及其探测历史。</p>
         <p class="panel-note" style="margin-top:8px">适用于确认服务已下线或清理网络误报残留；如果端口仍在运行，下一次扫描会自动重新发现。</p>`,
        `确认清理 ${detail.counts.abnormal} 个`,
      );
      if (!ok) return;
      clearAbn.disabled = true;
      try {
        const res = await api(`/api/hosts/${hostid}/services/abnormal`, { method: "DELETE" });
        toast(`已清理 ${res.removed ?? 0} 个失联端口`);
        P().refreshSideKpis();
        renderServices(hostid);
      } catch (err) {
        toast(err.message, "bad");
        clearAbn.disabled = false;
      }
    });
    document.getElementById("btnScanHost").addEventListener("click", async (e) => {
      e.currentTarget.disabled = true;
      e.currentTarget.innerHTML = '<span class="spinner"></span> 扫描中…';
      try {
        const result = await api(`/api/hosts/${hostid}/scan`, { method: "POST" });
        if (result.ok) {
          toast(`扫描完成：开放 ${result.open_ports}，异常 ${result.abnormal_ports}`);
        } else if (/IP/.test(result.message || "")) {
          toast("该主机没有 IP，无法扫描：请点「扫描配置」补录探测 IP", "bad");
        } else {
          toast(result.message, "bad");
        }
        renderServices(hostid);
      } catch (err) {
        toast(err.message, "bad");
        e.currentTarget.disabled = false;
      }
    });
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state"><span class="big">⚠</span>加载失败：${esc(err.message)}</div>`);
  }
}

function bindServiceToolbar(hostid, detail) {
  const filters = detailFiltersFor(hostid);
  document.querySelectorAll("#protoSeg button").forEach((btn) => btn.addEventListener("click", () => {
    filters.proto = btn.dataset.proto;
    document.querySelectorAll("#protoSeg button").forEach((b) => b.classList.toggle("on", b === btn));
    renderServiceSections(hostid);
  }));
  document.querySelectorAll("[data-svcstatus]").forEach((chip) => chip.addEventListener("click", () => {
    const set = filters.status || new Set();
    const value = chip.dataset.svcstatus;
    if (set.has(value)) set.delete(value); else set.add(value);
    filters.status = set;
    chip.classList.toggle("on");
    renderServiceSections(hostid);
  }));
  document.getElementById("serviceFilter").addEventListener("change", (e) => {
    filters.service = e.target.value;
    renderServiceSections(hostid);
  });
  document.getElementById("portFilter").addEventListener("input", debounce((e) => {
    filters.port = e.target.value.trim();
    renderServiceSections(hostid);
  }, 240));
  document.getElementById("toggleHideSystem").addEventListener("change", (e) => {
    filters.hideSystem = e.target.checked;
    renderServiceSections(hostid);
  });
  document.getElementById("sshdMode").addEventListener("change", (e) => {
    filters.sshd = e.target.value;
    renderServiceSections(hostid);
  });
  document.getElementById("btnSaveOrder").addEventListener("click", () => persistCardOrder(hostid, true));
}

function filterServices(detail, hostid, includeStatus = true) {
  const f = detailFiltersFor(hostid);
  const statusSet = f.status || new Set();
  const portKey = (f.port || "").trim().toLowerCase();
  return detail.services.filter((svc) => {
    if (f.proto && f.proto !== "all" && svc.proto !== f.proto) return false;
    if (includeStatus && statusSet.size && !statusSet.has(svc.status)) return false;
    if (f.service && svc.service !== f.service) return false;
    if (portKey) {
      const hay = `${svc.port} ${svc.service || ""} ${svc.version || ""} ${svc.companion_parent || ""} ${svc.companion_desc || ""}`.toLowerCase();
      if (!hay.includes(portKey)) return false;
    }
    return true;
  }).sort(cardSort);
}

function cardSort(a, b) {
  const rank = { abnormal: 0, warning: 1, normal: 2, offline: 3 };
  const ra = rank[a.status] ?? 4;
  const rb = rank[b.status] ?? 4;
  if (ra !== rb) return ra - rb;
  const pa = a.pos ?? 9999;
  const pb = b.pos ?? 9999;
  if (pa !== pb) return pa - pb;
  return a.port - b.port;
}

function renderServiceSections(hostid) {
  const detail = STATE.detail;
  const f = detailFiltersFor(hostid);
  const hideSystem = f.hideSystem ?? (detail.config.exclude_system === 1);
  const sshdMode = f.sshd || detail.config.sshd_mode || "separate";
  const list = filterServices(detail, hostid);

  const isSshd = (s) => s.is_sshd;
  const isSystem = (s) => s.is_system;
  const isCompanion = (s) => Boolean(s.is_companion);

  // 同步刷新顶部状态芯片计数（反映当前协议/关键字/排除系统端口/SSHD 模式下的真实可见数量）
  const baseForCounts = filterServices(detail, hostid, false).filter((s) => {
    if (isSshd(s)) {
      if (sshdMode === "hidden") return false;
      if (sshdMode === "system" && hideSystem) return false;
      return true;
    }
    if (!isCompanion(s) && hideSystem && isSystem(s)) return false;
    return true;
  });
  const dynCounts = { normal: 0, abnormal: 0, warning: 0, offline: 0 };
  baseForCounts.forEach((s) => { if (s.status in dynCounts) dynCounts[s.status] += 1; });
  document.querySelectorAll("#svcStatusChips [data-svcstatus]").forEach((chip) => {
    const cnt = chip.querySelector(".count");
    if (cnt) cnt.textContent = String(dynCounts[chip.dataset.svcstatus] ?? 0);
  });

  let sshdCards = [];
  let rest;
  if (sshdMode === "separate") {
    sshdCards = list.filter(isSshd);
    rest = list.filter((s) => !isSshd(s));
  } else if (sshdMode === "hidden") {
    rest = list.filter((s) => !isSshd(s));
  } else {
    // system：SSHD 归入系统端口分区，仍然可见；只有勾选“排除系统端口”才隐藏。
    rest = list.map((s) => (isSshd(s) ? { ...s, is_system: true } : s));
  }

  const companionCards = rest.filter(isCompanion).sort(cardSort);
  const business = rest.filter((s) => !isCompanion(s));

  const systemCards = business.filter((s) => isSystem(s));
  const bizCards = hideSystem ? business.filter((s) => !isSystem(s)) : business;

  const tcp = bizCards.filter((s) => s.proto === "tcp").sort(cardSort);
  const udp = bizCards.filter((s) => s.proto === "udp").sort(cardSort);
  const showTcp = f.proto !== "udp";
  const showUdp = f.proto !== "tcp";

  const sections = [];
  if (sshdCards.length) {
    sections.push(section("ssh", "SSHD 系统端口", "单独归类 · 可通过上方下拉切换展示方式", sshdCards));
  }
  if (showTcp) {
    sections.push(section("tcp", "TCP 端口服务", `${tcp.length} 个服务 · 异常自动置顶`, tcp));
  }
  if (showUdp) {
    sections.push(section("udp", "UDP 端口服务", `${udp.length} 个服务 · 仅展示有响应的 UDP 端口`, udp));
  }
  if (companionCards.length) {
    sections.push(section("companion", "服务附属端口", `${companionCards.length} 个附属端口 · 主服务伴生插件 / 集群 / 管理端口，异常自动置顶`, companionCards));
  }

  let systemNote = "";
  if (hideSystem && systemCards.length) {
    systemNote = `
      <div class="section">
        <div class="section-head">
          <span class="section-dot sys"></span><h4>系统端口已排除</h4>
          <span class="section-count">${systemCards.length} 个系统端口不纳入业务卡片</span>
          <div class="line"></div>
          <button class="btn small" id="btnShowSystem">查看清单</button>
        </div>
        <div class="panel-note">${systemCards.slice(0, 14).map((s) => `<span class="pill">${s.port}/${s.proto}</span>`).join(" ")}${systemCards.length > 14 ? " …" : ""}</div>
      </div>`;
  }

  const html = sections.join("") || emptyState("没有匹配的服务", "尝试调整筛选条件，或确认端口范围是否覆盖到这些服务");
  document.getElementById("serviceSections").innerHTML = html + systemNote;
  hydrateIcons(document.getElementById("serviceSections"));
  bindCardDrag(hostid);
  document.querySelectorAll("#serviceSections [data-act]").forEach((btn) => btn.addEventListener("click", (event) => {
    event.stopPropagation();
    const card = btn.closest(".svc-card");
    const proto = card.dataset.proto;
    const port = card.dataset.port;
    const act = btn.dataset.act;
    if (act === "history") P().openHistory(hostid, proto, port, card.dataset.service);
    if (act === "retest") P().retestPort(hostid, proto, port);
    if (act === "agent") {
      const svc = (STATE.detail.services || []).find((s) => s.proto === proto && String(s.port) === String(port));
      if (svc) P().openAgentInfo(svc);
    }
    if (act === "remove") {
      removeServiceCard(hostid, proto, port, card.dataset.service);
    }
    if (act === "zabbix") {
      window.open(detail.zabbix_url, "_blank");
    }
  }));
  const showSystem = document.getElementById("btnShowSystem");
  if (showSystem) showSystem.addEventListener("click", () => {
    document.getElementById("toggleHideSystem").checked = false;
    detailFiltersFor(hostid).hideSystem = false;
    renderServiceSections(hostid);
  });
}

function section(kind, title, note, cards) {
  return `
    <div class="section" data-kind="${kind}">
      <div class="section-head">
        <span class="section-dot ${kind}"></span>
        <h4>${title}</h4>
        <span class="section-count">${note}</span>
        <div class="line"></div>
      </div>
      <div class="svc-grid" data-grid="${kind}">
        ${cards.map(serviceCard).join("") || `<div class="empty-state" style="grid-column:1/-1">该分区暂无服务</div>`}
      </div>
    </div>`;
}

function formatVersionLine(svc) {
  const ver = (svc.version || "").trim();
  if (!ver) {
    if (svc.is_companion) {
      const desc = (svc.companion_desc || "主服务附属端口").trim();
      const pv = (svc.companion_parent_version || "").trim();
      if (pv) {
        const shortPv = pv.length > 20 ? pv.split(/[\s-]/)[0] : pv;
        return `${desc} · 主服务 ${shortPv}`;
      }
      return desc;
    }
    return "未获取到版本";
  }
  // 监听说明、HTTP 状态行、TLS 套件与系统内核描述原样展示，不硬拼服务名前缀
  if (/^(本机监听|仅本机监听|HTTP\/|TLS_|Linux\s)/i.test(ver)) return ver;
  const name = (svc.service || "").trim();
  if (!name || name === "未知服务" || /^(HTTP|HTTPS|TCP|UDP)$/i.test(name)) return ver;
  if (ver.toLowerCase().startsWith(name.toLowerCase())) return ver;
  return `${name} ${ver}`;
}

function serviceCard(svc) {
  const badge = `<span class="badge ${statusClass(svc.status)}">${STATUS_TEXT[svc.status] || svc.status}</span>`;
  const online = svc.state === "open";
  const latency = online && svc.rt_ms != null ? `${Number(svc.rt_ms).toFixed(1)} <small>ms</small>` : "—";
  // 失联卡不再展示上一次成功探测的服务指纹，避免把 4 小时前的 SimpleHTTP 当成当前状态
  const fingerprint = [
    svc.service,
    svc.version,
    svc.protocol,
    svc.is_companion ? svc.companion_desc : "",
    svc.is_companion && svc.companion_parent_version ? `主服务版本 ${svc.companion_parent_version}` : "",
  ].filter(Boolean).join(" · ");
  const versionText = online
    ? esc(formatVersionLine(svc))
    : `已失联 · 最后响应 ${svc.last_seen ? timeAgo(svc.last_seen) : "—"}`;
  const sysTag = svc.is_system ? ' <span class="tag">系统</span>' : "";
  const compLabel = svc.is_companion
    ? (svc.companion_parent_present && svc.companion_parent_port
      ? `归属 ${svc.companion_parent} :${svc.companion_parent_port}`
      : (svc.companion_parent ? `${svc.companion_parent} 附属` : "附属"))
    : "";
  const compTip = svc.is_companion
    ? [svc.companion_desc, svc.companion_parent_version ? `同机主服务版本：${svc.companion_parent_version}` : ""].filter(Boolean).join(" · ")
    : "";
  const compTag = compLabel ? ` <span class="tag companion" title="${esc(compTip)}">${esc(compLabel)}</span>` : "";
  // 无指纹时后端会把 protocol 兜底成 TCP/UDP，此时它只是传输层协议，不能再渲染成应用层芯片
  const appProto = (svc.protocol || "").trim();
  const transport = (svc.proto || "").trim();
  const unknownService = !svc.service || svc.service === "未知服务";
  const protoTag = online && !unknownService && appProto && appProto.toUpperCase() !== transport.toUpperCase()
    ? `<span class="proto-chip" title="应用层协议">${esc(appProto)}</span>` : "";
  return `
    <article class="svc-card" draggable="true" tabindex="0" aria-keyshortcuts="Alt+ArrowUp Alt+ArrowDown" data-status="${svc.status}" data-proto="${svc.proto}" data-port="${svc.port}" data-service="${esc(svc.service || "")}" title="${esc(fingerprint)}">
      <span class="drag-handle" title="拖拽排序；聚焦卡片后按 Alt+↑/↓ 移动" aria-hidden="true">⋮⋮</span>
      <div class="svc-top">
        <div class="svc-port"><b>${svc.port}</b><span class="proto-tag ${svc.proto}">${svc.proto.toUpperCase()}</span></div>
        ${badge}
      </div>
      <div class="svc-service">${esc(svc.service || "未知服务")}${sysTag}${compTag}</div>
      ${protoTag ? `<div class="svc-proto">${protoTag}</div>` : ""}
      <div class="svc-version ${online ? "" : "offline"}">${versionText}</div>
      <div class="svc-meta">
        <span class="svc-latency">延迟 <b>${latency}</b></span>
        <span>${svc.last_checked ? timeAgo(svc.last_checked) : "—"}</span>
      </div>
      <div class="svc-actions">
        <button data-act="history">趋势</button>
        <button data-act="retest">重测</button>
        ${svc.status === "abnormal" ? '<button data-act="remove" style="color:var(--danger)">移除</button>' : ""}
        ${svc.agent_info ? '<button data-act="agent">详情</button>' : ""}
        <button data-act="zabbix">Zabbix</button>
      </div>
    </article>`;
}

async function removeServiceCard(hostid, proto, port, serviceName) {
  const ok = await askConfirm(
    `移除失联端口 · ${port}/${String(proto).toUpperCase()}`,
    `<p>确认从看板移除端口 <b>${esc(port)}/${esc(String(proto).toUpperCase())}</b>${serviceName ? `（${esc(serviceName)}）` : ""} 及其历史记录？</p>
     <p class="panel-note" style="margin-top:8px">如果该端口后续恢复监听，下一次扫描会自动重新发现。</p>`,
    "确认移除",
  );
  if (!ok) return;
  try {
    await api(`/api/hosts/${hostid}/services/${proto}/${port}`, { method: "DELETE" });
    toast(`已移除 ${port}/${String(proto).toUpperCase()}`);
    P().refreshSideKpis();
    const y = window.scrollY;
    await renderServices(hostid);
    requestAnimationFrame(() => window.scrollTo(0, y));
  } catch (err) {
    toast(err.message, "bad");
  }
}

/* ------------------------------------------------------------------ 卡片拖拽 */
function bindCardDrag(hostid) {
  let dragged = null;
  document.querySelectorAll(".svc-card").forEach((card) => {
    card.addEventListener("dragstart", (event) => {
      dragged = card;
      card.classList.add("dragging");
      event.dataTransfer.effectAllowed = "move";
      try { event.dataTransfer.setData("text/plain", card.dataset.port); } catch (e) { /* ignore */ }
    });
    card.addEventListener("dragend", () => {
      card.classList.remove("dragging");
      document.querySelectorAll(".drop-target").forEach((el) => el.classList.remove("drop-target"));
      dragged = null;
      persistCardOrder(hostid, false);
    });
    card.addEventListener("dragover", (event) => {
      if (!dragged || dragged === card) return;
      event.preventDefault();
      card.classList.add("drop-target");
    });
    card.addEventListener("dragleave", () => card.classList.remove("drop-target"));
    card.addEventListener("drop", (event) => {
      event.preventDefault();
      card.classList.remove("drop-target");
      if (!dragged || dragged === card) return;
      const grid = card.parentElement;
      if (dragged.parentElement !== grid) return; // 仅允许同一分区内排序
      const cards = [...grid.querySelectorAll(".svc-card")];
      const from = cards.indexOf(dragged);
      const to = cards.indexOf(card);
      if (from < 0 || to < 0) return;
      if (from < to) grid.insertBefore(dragged, card.nextSibling);
      else grid.insertBefore(dragged, card);
    });
    // 键盘替代：聚焦卡片后 Alt+↑/↓ 在同一分区内移动，拖拽仍保留给鼠标
    card.addEventListener("keydown", (event) => {
      if (!event.altKey || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
      const grid = card.parentElement;
      const cards = [...grid.querySelectorAll(".svc-card")];
      const index = cards.indexOf(card);
      if (index < 0) return;
      const next = event.key === "ArrowUp" ? cards[index - 1] : cards[index + 1];
      if (!next) return;
      event.preventDefault();
      event.stopPropagation();
      if (event.key === "ArrowUp") grid.insertBefore(card, next);
      else grid.insertBefore(next, card);
      card.focus({ preventScroll: true });
      persistCardOrder(hostid, true);
    });
  });
}

let orderTimer = null;
async function persistCardOrder(hostid, manual) {
  const detail = STATE.detail;
  if (!detail) return;
  const items = [...document.querySelectorAll("#serviceSections .svc-card")].map((card) => ({
    proto: card.dataset.proto, port: Number(card.dataset.port),
  }));
  if (!items.length) return;
  const run = async () => {
    try {
      await api("/api/order", { method: "POST", body: JSON.stringify({ hostid, items }) });
      if (manual) toast("卡片排序已保存");
    } catch (err) { if (manual) toast(err.message, "bad"); }
  };
  if (manual) { clearTimeout(orderTimer); await run(); }
  else { clearTimeout(orderTimer); orderTimer = setTimeout(run, 700); }
}


/* ------------------------------------------------------------------ 扫描动作 */

export { renderServices, bindServiceToolbar, filterServices, cardSort, renderServiceSections, section, serviceCard, bindCardDrag, persistCardOrder };

