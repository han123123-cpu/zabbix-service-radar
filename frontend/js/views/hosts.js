/* 主机列表与批量操作条。 */
import { STATE, selectionFor, clearSelection, hostFiltersFor } from "../state.js";
import { api } from "../api.js";
import { esc, toast, timeAgo, setContent, icon, emptyState, withDemo, breadcrumb, debounce, hydrateIcons } from "../ui.js";
import { askConfirm, openModal, closeModal } from "../components/modal.js";

const P = () => window.Portal;

async function renderHosts(groupid) {
  setContent('<div class="loading-block"><span class="spinner"></span> 正在加载主机列表…</div>');
  const filters = hostFiltersFor(groupid);
  try {
    const data = await api(withDemo(`/api/groups/${groupid}/hosts?q=${encodeURIComponent(filters.q)}&status=${filters.status}`));
    STATE.groupInfo = data.group;
    STATE.hosts = data.hosts;
    const selection = selectionFor(groupid);
    breadcrumb([{ label: "主机组总览", hash: "#/groups" }, { label: data.group.name }]);
    // 计数用后端全量口径，不随筛选结果缩水；旧接口无 counts 时退回当前列表。
    const counts = data.counts || {
      all: data.hosts.length,
      abnormal: data.hosts.filter((h) => h.abnormal_ports || h.unreachable_ports || h.alert_count).length,
      normal: data.hosts.filter((h) => !h.abnormal_ports && !h.unreachable_ports && !h.alert_count).length,
      offline: data.hosts.filter((h) => h.agent.code === "offline" || h.reachable === false).length,
    };
    const rows = data.hosts.map((host) => hostRow(host, selection)).join("");
    const managedCount = data.hosts.filter((h) => h.managed).length;
    const content = `
      <div class="page-head">
        <div>
          <h2>${esc(data.group.name)}</h2>
          <p>${data.hosts.length} 台主机 · 已纳管 ${managedCount} 台 · 查看组内主机运行状态与端口汇总</p>
        </div>
        <div class="host-actions">
          <button class="btn" id="btnScope">${icon("checklist")} 纳管范围</button>
          <button class="btn" id="btnGroupConfig">${icon("settings")} 分组扫描配置</button>
          <button class="btn primary" id="btnGroupScan">${icon("radar")} 扫描整组</button>
        </div>
      </div>
      <section class="panel" id="workspace" data-scope="group-${groupid}">
        <div class="panel-head">
          <h3>主机列表</h3>
          <div class="head-actions">
            <button type="button" class="btn small" id="btnSelectAll">全选当前结果</button>
          </div>
        </div>
        <div class="panel-toolbar">
          <div class="chips" id="hostStatusChips">
            ${["all:全部", "abnormal:有异常", "normal:正常", "offline:离线"].map((pair) => {
              const [value, label] = pair.split(":");
              return `<button type="button" class="chip ${filters.status === value ? "on" : ""}" data-status="${value}">${label}<span class="count">${counts[value] ?? 0}</span></button>`;
            }).join("")}
          </div>
          <div class="toolbar-divider"></div>
          <div class="input-affix toolbar-search">${icon("search")}<input class="input" id="hostSearch" placeholder="搜索主机名 / IP…" value="${esc(filters.q)}" /></div>
        </div>
        <div class="panel-body">
          <div id="batchBar"></div>
          <div class="table-wrap">
            <table class="host-table">
              <thead><tr>
                <th style="width:34px"><input type="checkbox" class="checkbox" id="checkAll" /></th>
                <th>主机</th><th>IP</th><th>Agent 状态</th><th>开放端口</th><th title="仅 Zabbix problem 数；端口失联与主机不可达看右侧两列">Zabbix 告警</th><th>异常端口</th><th>最近扫描</th><th style="text-align:right">操作</th>
              </tr></thead>
              <tbody id="hostTbody">${rows || `<tr><td colspan="9">${emptyState("没有匹配的主机", "调整筛选条件或先在 Zabbix 中纳管主机")}</td></tr>`}</tbody>
            </table>
          </div>
        </div>
      </section>`;
    setContent(content);
    document.getElementById("hostSearch").addEventListener("input", debounce((e) => {
      filters.q = e.target.value.trim();
      renderHosts(groupid);
      setTimeout(() => { const input = document.getElementById("hostSearch"); if (input) { input.focus(); input.setSelectionRange(input.value.length, input.value.length); } }, 0);
    }, 380));
    document.querySelectorAll("#hostStatusChips .chip").forEach((chip) => chip.addEventListener("click", () => {
      filters.status = chip.dataset.status;
      renderHosts(groupid);
    }));
    document.getElementById("btnScope").addEventListener("click", () => { location.hash = "#/scope"; });
    document.getElementById("btnGroupConfig").addEventListener("click", () => P().openGroupConfig(groupid));
    document.getElementById("btnGroupScan").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true; btn.textContent = "扫描中…";
      try {
        // 拉取该组无筛选的全量主机清单，确保「扫描整组」不受当前关键字/状态筛选影响
        const full = await api(withDemo(`/api/groups/${groupid}/hosts?q=&status=all`));
        const ids = (full.hosts || []).filter((h) => h.managed).map((h) => h.hostid);
        if (!ids.length) {
          toast("当前分组暂无已纳管主机，请先在「资产管理 → 纳管范围」中勾选", "warn");
          return;
        }
        await P().scanHosts(ids);
      } catch (err) {
        toast(err.message, "bad");
      } finally {
        btn.disabled = false;
        renderHosts(groupid);
      }
    });
    document.getElementById("btnSelectAll").addEventListener("click", () => {
      data.hosts.forEach((h) => selection.add(h.hostid));
      document.querySelectorAll("#hostTbody tr[data-hostid]").forEach((tr) => { tr.classList.add("selected"); const cb = tr.querySelector(".row-check"); if (cb) cb.checked = true; });
      renderBatchBar(groupid);
    });
    document.getElementById("checkAll").addEventListener("change", (e) => {
      document.querySelectorAll("#hostTbody tr[data-hostid]").forEach((tr) => {
        const cb = tr.querySelector(".row-check");
        cb.checked = e.target.checked;
        tr.classList.toggle("selected", e.target.checked);
        if (e.target.checked) selection.add(tr.dataset.hostid); else selection.delete(tr.dataset.hostid);
      });
      renderBatchBar(groupid);
    });
    document.querySelectorAll("#hostTbody tr[data-hostid]").forEach((tr) => {
      tr.addEventListener("click", (event) => {
        if (event.target.closest("input,button,a")) return;
        location.hash = `#/host/${tr.dataset.hostid}`;
      });
      const cb = tr.querySelector(".row-check");
      if (cb) cb.addEventListener("change", () => {
        tr.classList.toggle("selected", cb.checked);
        if (cb.checked) selection.add(tr.dataset.hostid); else selection.delete(tr.dataset.hostid);
        renderBatchBar(groupid);
      });
    });
    document.querySelectorAll("[data-action='scan-host']").forEach((btn) => btn.addEventListener("click", async (event) => {
      event.stopPropagation();
      const hostid = btn.dataset.hostid;
      btn.disabled = true; btn.textContent = "扫描中…";
      try { await P().scanHosts([hostid]); renderHosts(groupid); } catch (err) { toast(err.message, "bad"); btn.disabled = false; btn.textContent = "扫描"; }
    }));
    document.querySelectorAll("[data-action='enroll-host']").forEach((btn) => btn.addEventListener("click", async (event) => {
      event.stopPropagation();
      btn.disabled = true; btn.textContent = "纳管中…";
      try {
        const res = await api(`/api/hosts/${btn.dataset.hostid}/enroll`, { method: "POST" });
        toast(res.needs_ip ? "已纳管，但该主机没有 IP，请补录后才能扫描" : "已纳管并完成首次探测", res.needs_ip ? "warn" : "ok");
        renderHosts(groupid);
        if (res.needs_ip) {
          await P().openHostConfig(btn.dataset.hostid);
          const ipInput = document.getElementById("cfgIp");
          if (ipInput) ipInput.focus();
        }
      } catch (err) { toast(err.message, "bad"); btn.disabled = false; btn.textContent = "纳管"; }
    }));
    document.querySelectorAll("[data-action='fix-ip']").forEach((btn) => btn.addEventListener("click", async (event) => {
      event.stopPropagation();
      await P().openHostConfig(btn.dataset.hostid);
      const ipInput = document.getElementById("cfgIp");
      if (ipInput) { ipInput.focus(); ipInput.scrollIntoView({ block: "center" }); }
    }));
    renderBatchBar(groupid);
  } catch (err) {
    if (err.code === "UNAUTHORIZED") { P().unauthorizedState(); return; }
    setContent(`<div class="empty-state"><span class="big">⚠</span>加载失败：${esc(err.message)}</div>`);
  }
}

function hostRow(host, selection) {
  const alertClass = host.abnormal_ports ? "bad" : host.alert_count ? "warn" : "";
  const agentBadge = host.agent.code === "online" ? '<span class="badge ok">在线</span>'
    : host.agent.code === "offline" ? '<span class="badge bad">离线</span>'
    : host.agent.code === "disabled" ? '<span class="badge off">已停用</span>'
    : '<span class="badge off">未登记</span>';
  const enrolled = host.managed;
  const checked = selection && selection.has(host.hostid);
  const portParts = [`开放 ${host.open_ports || 0}`];
  if (host.abnormal_ports) portParts.push(`失联 ${host.abnormal_ports}`);
  if (host.unreachable_ports) portParts.push(`不可达 ${host.unreachable_ports}`);
  const proxyTag = host.proxy_name ? ` <span class="badge warn" title="经由 Zabbix Proxy 监控">Proxy: ${esc(host.proxy_name)}</span>` : "";
  const modeTag = host.agent_mode === "active" ? ' <span class="badge ok" title="Zabbix Active 主动式模板">主动式</span>' : "";
  return `
    <tr data-hostid="${host.hostid}" class="${checked ? "selected" : ""}">
      <td><input type="checkbox" class="checkbox row-check" ${checked ? "checked" : ""} /></td>
      <td>
        <div class="host-name">${esc(host.name)} ${host.env === "demo" ? '<span class="badge off">演示</span>' : ""}${proxyTag}${modeTag}</div>
        ${(host.host && host.host !== host.ip) || !host.enabled
          ? `<div class="host-tech">${host.host && host.host !== host.ip ? esc(host.host) : ""}${!host.enabled ? (host.host && host.host !== host.ip ? " · 监控停用" : "监控停用") : ""}</div>`
          : ""}
      </td>
      <td class="mono">${host.ip ? esc(host.ip) : `<button class="link-btn" data-action="fix-ip" data-hostid="${host.hostid}" title="该主机没有 IP，无法扫描；点击补录">补录 IP</button>`}</td>
      <td>${agentBadge}</td>
      <td class="num">${portParts.join(" · ")}</td>
      <td class="num ${host.alert_count ? "bad" : ""}" title="Zabbix problem ${host.alert_count} 条">${host.alert_count}</td>
      <td class="num ${host.abnormal_ports || host.unreachable_ports ? "bad" : host.warning_ports ? "warn" : ""}">${host.abnormal_ports + (host.unreachable_ports || 0)}</td>
      <td>${host.last_scan ? timeAgo(host.last_scan) : '<span style="color:var(--muted)">未扫描</span>'}</td>
      <td>
        <div class="row-actions">
          ${enrolled ? `<button class="link-btn" data-action="scan-host" data-hostid="${host.hostid}">扫描</button>` : `<button class="link-btn" data-action="enroll-host" data-hostid="${host.hostid}">纳管</button>`}
          <button class="link-btn" data-open-host="${host.hostid}">详情 →</button>
        </div>
      </td>
    </tr>`;
}

/* 批量操作结果如实展示：成功/失败分列，失败原因可展开，0 台生效一律报错。 */
function reportBatchOutcome(res, action) {
  const succeeded = res.succeeded ?? res.updated ?? 0;
  const failed = res.failed ?? 0;
  const failures = (res.results || []).filter((r) => !r.ok);
  if (!succeeded) {
    toast(`${action}未生效：0 台成功${failed ? `，${failed} 台失败` : ""}`, "bad");
  } else if (failed) {
    toast(`${action}完成：成功 ${succeeded} 台，失败 ${failed} 台`, "warn");
  } else {
    toast(`已${action} ${succeeded} 台主机监控`);
  }
  if (failures.length) {
    openModal(`${action}失败明细 · ${failures.length} 台`, `
      <table class="table"><thead><tr><th>主机 ID</th><th>原因</th></tr></thead><tbody>
      ${failures.map((r) => `<tr><td>${esc(r.hostid)}</td><td>${esc(r.reason || "未知原因")}</td></tr>`).join("")}
      </tbody></table>`,
      '<button class="btn primary" id="modalCancel">知道了</button>');
    document.getElementById("modalCancel").addEventListener("click", closeModal);
  }
  return { succeeded, failed };
}

function renderBatchBar(groupid) {
  const bar = document.getElementById("batchBar");
  if (!bar) return;
  const selection = selectionFor(groupid);
  const count = selection.size;
  if (!count) { bar.innerHTML = ""; return; }
  bar.innerHTML = `
    <div class="batch-bar">
      <strong>已选 ${count} 台主机</strong>
      <button class="btn small" id="batchScan">${icon("radar")} 立即扫描</button>
      <button class="btn small" id="batchEnable">启用监控</button>
      <button class="btn small danger" id="batchDisable">停用监控</button>
      <button class="btn small" id="batchAlert">${icon("alert")} 批量告警规则</button>
      <button class="btn small ghost" id="batchClear">清空选择</button>
    </div>`;
  hydrateIcons(bar);
  const ids = [...selection];
  document.getElementById("batchScan").addEventListener("click", async (e) => {
    e.currentTarget.disabled = true; e.currentTarget.textContent = "扫描中…";
    try { await P().scanHosts(ids); renderHosts(groupid); } catch (err) { toast(err.message, "bad"); }
  });
  document.getElementById("batchEnable").addEventListener("click", async () => {
    try {
      const res = await api("/api/hosts/batch/state", { method: "POST", body: JSON.stringify({ hostids: ids, enabled: true, confirm: true }) });
      reportBatchOutcome(res, "启用");
      clearSelection(groupid); renderHosts(groupid);
    } catch (err) { toast(err.message, "bad"); }
  });
  document.getElementById("batchDisable").addEventListener("click", async () => {
    const ok = await askConfirm("停用监控", `<p>即将停用 <b>${ids.length}</b> 台主机的端口探测与告警。</p><ul class="confirm-list"><li>停用后不再生成新的探测数据</li><li>Zabbix 中已有历史数据保留</li><li>可随时重新启用</li></ul>`, "停用监控", { danger: true });
    if (!ok) return;
    try {
      const res = await api("/api/hosts/batch/state", { method: "POST", body: JSON.stringify({ hostids: ids, enabled: false, confirm: true }) });
      reportBatchOutcome(res, "停用");
      clearSelection(groupid); renderHosts(groupid);
    } catch (err) { toast(err.message, "bad"); }
  });
  document.getElementById("batchAlert").addEventListener("click", () => P().openBatchAlert(ids, groupid));
  document.getElementById("batchClear").addEventListener("click", () => { clearSelection(groupid); renderHosts(groupid); });
}

/* 行内“详情”按钮 */
document.addEventListener("click", (event) => {
  const btn = event.target.closest("[data-open-host]");
  if (btn) { event.stopPropagation(); location.hash = `#/host/${btn.dataset.openHost}`; }
});

export { renderHosts, hostRow, renderBatchBar };

