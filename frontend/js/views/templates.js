/* Zabbix 采集模板管理、自动挂主机、上报健康自检与客户机采集脚本下载。 */
import { api, authToken } from "../api.js";
import { esc, toast, icon, hydrateIcons, emptyState, setContent, breadcrumb } from "../ui.js";
import { openModal, closeModal } from "../components/modal.js";
import { assetsTabsHtml, bindAssetsTabs } from "./assets.js";

const P = () => window.Portal;
const MODE_LABEL = { active: "主动式", passive: "被动式", unknown: "未知" };
let lastStatus = null;

async function downloadAuthedFile(url, fallbackName) {
  const headers = {};
  const tk = authToken();
  if (tk) headers.Authorization = `Bearer ${tk}`;
  const resp = await fetch(url, { headers });
  if (!resp.ok) {
    let msg = `下载失败 (${resp.status})`;
    try {
      const data = await resp.json();
      if (data && data.detail) msg = data.detail;
    } catch (_) { /* ignore */ }
    throw new Error(msg);
  }
  const text = await resp.text();
  const cd = resp.headers.get("content-disposition") || "";
  const m = cd.match(/filename="([^"]+)"/i);
  const filename = (m && m[1]) || fallbackName;
  const blob = new Blob([text], { type: "text/plain;charset=utf-8;" });
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(href);
  return filename;
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`已复制${label}`);
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
    toast(`已复制${label}`);
  }
}

async function renderTemplates() {
  breadcrumb([{ label: "资产管理", hash: "#/assets/scope" }, { label: "Zabbix 模板" }]);
  setContent(`
    <div class="page-head">
      <div>
        <h2>资产管理</h2>
        <p>导入并维护 Zabbix 采集模板，按主机通信模式与脚本状态自动关联模板</p>
      </div>
    </div>
    ${assetsTabsHtml("templates")}
    <div id="assetsTemplatesPane"></div>`);
  bindAssetsTabs();
  await mountTemplatesPane(document.getElementById("assetsTemplatesPane"));
}

async function mountTemplatesPane(container) {
  if (!container) return;
  container.innerHTML = '<div class="loading-block"><span class="spinner"></span> 正在检查 Zabbix 模板与主机分布…</div>';
  try {
    const data = await api("/api/zabbix/templates");
    lastStatus = data;
    renderPane(container, data);
  } catch (err) {
    if (err.code === "UNAUTHORIZED" && P()) { P().unauthorizedState(); return; }
    container.innerHTML = `<div class="empty-state"><span class="big">⚠</span>加载 Zabbix 模板状态失败：${esc(err.message)}</div>`;
  }
}

function renderPane(container, data) {
  const tpls = data.templates || [];
  const hosts = data.hosts || [];
  const proxies = data.proxies || [];
  const importedCount = tpls.filter((t) => t.imported).length;
  const proxyHostsCount = hosts.filter((h) => h.proxy_name).length;
  const activeHostsCount = hosts.filter((h) => h.agent_mode === "active").length;

  const tplRows = tpls.map((t) => `
    <tr>
      <td>
        <div class="host-name">${esc(t.label)}</div>
        <div class="ss-sub mono">${esc(t.name)}</div>
        <div class="ss-sub">${esc(t.summary)}</div>
      </td>
      <td>
        <span class="badge ${t.mode === "active" ? "ok" : "off"}">${t.mode === "active" ? "主动式" : "被动式"}</span>
        <div class="ss-sub" style="margin-top:4px">${t.needs_agent_script ? "需采集脚本" : "原生监控项"} · ${t.items_count} 项</div>
      </td>
      <td>${t.imported ? '<span class="badge ok">已导入</span>' : '<span class="badge warn">未导入</span>'}</td>
      <td class="num"><b>${t.linked_count}</b> 台</td>
      <td>
        <div class="row-actions">
          <button type="button" class="btn small" data-tpl-import="${esc(t.key)}">${t.imported ? "更新" : "导入"}</button>
          <button type="button" class="btn small" data-tpl-download="${esc(t.key)}" title="下载 YAML 模板文件">${icon("download")} YAML</button>
        </div>
      </td>
    </tr>`).join("");

  container.innerHTML = `
    <div class="settings-subpanes">
      <div class="cfg-card">
        <div class="cfg-card-head">
          <div>
            <h4>Zabbix 采集模板管理</h4>
            <p>Zabbix ${esc(data.zabbix_version || "—")} · 已导入 <b>${importedCount}/${tpls.length}</b> 份 · 共 ${hosts.length} 台主机（Proxy 监控 ${proxyHostsCount} 台 · 主动式 ${activeHostsCount} 台 · Proxy 节点 ${proxies.length} 个）</p>
          </div>
          <div class="host-actions">
            <select class="select" id="ztHistorySelect" style="width:128px" title="导入或更新模板时写入的历史数据保留时长">
              <option value="1d" selected>历史保留 1 天</option>
              <option value="7d">历史保留 7 天</option>
              <option value="30d">历史保留 30 天</option>
              <option value="90d">历史保留 90 天</option>
            </select>
            <button type="button" class="btn primary small" id="btnZtImportAll">${icon("check")} 一键导入 / 更新全部</button>
            <button type="button" class="btn small" id="btnZtAutoLink">${icon("checklist")} 自动挂主机</button>
            <button type="button" class="btn small" id="btnZtHealth">${icon("radar")} 上报健康自检</button>
            <button type="button" class="btn small" id="btnZtRefresh">刷新</button>
          </div>
        </div>
        <div class="cfg-card-body">
          <div class="table-wrap">
            <table class="host-table">
              <thead><tr>
                <th>模板说明</th><th>采集方式</th><th>导入状态</th><th style="width:92px">已关联</th><th style="text-align:right;width:168px">操作</th>
              </tr></thead>
              <tbody>${tplRows}</tbody>
            </table>
          </div>
          <div class="help" style="margin-top:10px">
            只读 Zabbix 账号可下载 YAML 手动导入；自动挂主机按被动/主动模式自动匹配，优先挂接增强模板，目标主机无采集脚本时自动切到原生模板。
          </div>
        </div>
      </div>

      <div class="cfg-card" id="ztHealthCard" hidden>
        <div class="cfg-card-head">
          <div>
            <h4>模板上报健康自检</h4>
            <p id="ztHealthSummary">检查已关联模板主机的最新上报与异常原因</p>
          </div>
        </div>
        <div class="cfg-card-body" id="ztHealthBody"></div>
      </div>

      <div class="cfg-card">
        <div class="cfg-card-head">
          <div>
            <h4>客户机采集脚本</h4>
            <p>用于采集宿主机系统信息、监听端口及源码/二进制服务版本。</p>
          </div>
          <div class="host-actions">
            <select class="select" id="ztScriptInterval" style="width:136px" title="客户机本地定时刷新周期">
              <option value="15" selected>每 15 分钟刷新</option>
              <option value="30">每 30 分钟刷新</option>
              <option value="60">每 60 分钟刷新</option>
            </select>
            <button type="button" class="btn primary small" id="btnDownloadInstaller">${icon("download")} 下载 install-linux.sh</button>
          </div>
        </div>
        <div class="cfg-card-body">
          <div class="form-grid" style="grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px">
            <div class="cfg-switch-box" style="flex-direction:column;align-items:stretch;gap:6px">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <strong style="font-size:12.5px">单机离线安装</strong>
                <button type="button" class="link-btn" data-copy-cmd="install">复制命令</button>
              </div>
              <code class="mono" id="cmdInstallSingle" style="font-size:11.5px;word-break:break-all">sudo bash install-linux.sh --interval=15</code>
            </div>
            <div class="cfg-switch-box" style="flex-direction:column;align-items:stretch;gap:6px">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <strong style="font-size:12.5px">Ansible 批量下发示例</strong>
                <button type="button" class="link-btn" data-copy-cmd="ansible">复制命令</button>
              </div>
              <code class="mono" id="cmdInstallAnsible" style="font-size:11.5px;word-break:break-all">ansible all -b -m script -a "install-linux.sh --interval=15"</code>
            </div>
            <div class="cfg-switch-box" style="flex-direction:column;align-items:stretch;gap:6px">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <strong style="font-size:12.5px">一键无痕卸载还原</strong>
                <button type="button" class="link-btn" data-copy-cmd="uninstall">复制命令</button>
              </div>
              <code class="mono" style="font-size:11.5px;word-break:break-all">sudo bash install-linux.sh --uninstall</code>
            </div>
          </div>
        </div>
      </div>
    </div>`;

  hydrateIcons(container);

  const histSelect = container.querySelector("#ztHistorySelect");
  const getHist = () => (histSelect ? histSelect.value : "1d");

  const doImport = async (keys, btn) => {
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> 导入中…';
    try {
      const res = await api("/api/zabbix/templates/import", {
        method: "POST",
        body: JSON.stringify({ keys, history: getHist() }),
      });
      if (res.failed > 0) {
        const errs = (res.results || []).filter((r) => !r.ok).map((r) => `${r.name}: ${r.error}`).join("；");
        toast(`部分导入失败（成功 ${res.succeeded}，失败 ${res.failed}）：${errs}`, "bad");
      } else {
        toast(`已成功导入 / 更新 ${res.succeeded} 份 Zabbix 模板（历史保留 ${res.history}）`);
      }
      await mountTemplatesPane(container);
    } catch (err) {
      toast(err.message, "bad");
      btn.disabled = false;
      btn.innerHTML = orig;
      hydrateIcons(btn);
    }
  };

  container.querySelector("#btnZtImportAll")?.addEventListener("click", (e) => doImport(null, e.currentTarget));
  container.querySelectorAll("[data-tpl-import]").forEach((btn) => {
    btn.addEventListener("click", () => doImport([btn.dataset.tplImport], btn));
  });
  container.querySelectorAll("[data-tpl-download]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const name = await downloadAuthedFile(
          `/api/zabbix/templates/${encodeURIComponent(btn.dataset.tplDownload)}/download?history=${encodeURIComponent(getHist())}`,
          `${btn.dataset.tplDownload}.yaml`,
        );
        toast(`已下载模板 ${name}`);
      } catch (err) {
        toast(err.message, "bad");
      }
    });
  });
  container.querySelector("#btnZtAutoLink")?.addEventListener("click", () => openLinkModal(container, data));
  container.querySelector("#btnZtRefresh")?.addEventListener("click", () => mountTemplatesPane(container));
  container.querySelector("#btnZtHealth")?.addEventListener("click", (e) => runHealthCheck(container, e.currentTarget));

  const ivSel = container.querySelector("#ztScriptInterval");
  const syncCmds = () => {
    const iv = ivSel ? ivSel.value : "15";
    const c1 = container.querySelector("#cmdInstallSingle");
    const c2 = container.querySelector("#cmdInstallAnsible");
    if (c1) c1.textContent = `sudo bash install-linux.sh --interval=${iv}`;
    if (c2) c2.textContent = `ansible all -b -m script -a "install-linux.sh --interval=${iv}"`;
  };
  ivSel?.addEventListener("change", syncCmds);

  container.querySelector("#btnDownloadInstaller")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      const iv = ivSel ? ivSel.value : "15";
      await downloadAuthedFile(`/api/agent/installer/linux?interval=${encodeURIComponent(iv)}`, "install-linux.sh");
      toast(`已下载单文件 install-linux.sh（默认每 ${iv} 分钟刷新）`);
    } catch (err) {
      toast(err.message, "bad");
    } finally {
      btn.disabled = false;
    }
  });
  container.querySelectorAll("[data-copy-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const iv = ivSel ? ivSel.value : "15";
      if (btn.dataset.copyCmd === "install") copyText(`sudo bash install-linux.sh --interval=${iv}`, "单机安装命令");
      else if (btn.dataset.copyCmd === "ansible") copyText(`ansible all -b -m script -a "install-linux.sh --interval=${iv}"`, "Ansible 批量命令");
      else copyText("sudo bash install-linux.sh --uninstall", "一键卸载命令");
    });
  });
}

async function runHealthCheck(container, btn) {
  const card = container.querySelector("#ztHealthCard");
  const summaryEl = container.querySelector("#ztHealthSummary");
  const bodyEl = container.querySelector("#ztHealthBody");
  if (!card || !bodyEl) return;
  card.hidden = false;
  bodyEl.innerHTML = '<div class="loading-block"><span class="spinner"></span> 正在巡检已关联主机的模板上报状态…</div>';
  btn.disabled = true;
  try {
    const res = await api("/api/zabbix/templates/health");
    const s = res.summary || { hosts_total: 0, ok: 0, pending: 0, error: 0 };
    const switched = res.auto_switched || [];
    const switchNote = switched.length ? ` · <span style="color:var(--accent)">已自动将 ${switched.length} 台无脚本主机切回原生模板</span>` : "";
    summaryEl.innerHTML = `共检查 <b>${s.hosts_total}</b> 台已关联主机 · <span style="color:var(--ok)">正常已上报 ${s.ok}</span> · <span style="color:var(--warn)">等待首次上报 ${s.pending}</span> · <span style="color:var(--danger)">异常 / 不支持 ${s.error}</span>${switchNote}`;
    if (switched.length) toast(`已自动将 ${switched.length} 台无脚本主机切换为原生模板`);
    if (!res.hosts || !res.hosts.length) {
      bodyEl.innerHTML = emptyState("暂无已关联内置模板的主机", "先点击上方「自动挂主机」为目标主机关联模板");
    } else {
      const rows = res.hosts.map((h) => {
        const stBadge = h.health === "ok" ? '<span class="badge ok">已上报</span>'
          : h.health === "pending" ? '<span class="badge warn">等待首次上报</span>'
          : '<span class="badge bad">异常 / 不支持</span>';
        const errs = (h.items || []).filter((i) => i.state === "unsupported").map((i) => `${i.key}: ${i.error || "Not supported"}`);
        const okItems = (h.items || []).filter((i) => i.state === "ok").length;
        const totalItems = (h.items || []).length;
        const detail = errs.length
          ? `<div style="color:var(--danger);font-size:12px">${errs.map(esc).join("<br/>")}</div>`
          : `<span class="ss-sub">正常 ${okItems}/${totalItems} 项${h.last_ts ? ` · 最近上报 ${esc(h.last_ts.replace("T", " ").slice(0, 19))}` : ""}</span>`;
        return `
          <tr>
            <td>
              <div class="host-name">${esc(h.name)}</div>
              <div class="ss-sub mono">${esc(h.ip || "无 IP")}${h.proxy_name ? ` · Proxy: ${esc(h.proxy_name)}` : " · 直连"} · ${MODE_LABEL[h.agent_mode] || "未知"}</div>
            </td>
            <td>${stBadge}</td>
            <td>${detail}</td>
            <td style="text-align:right;white-space:nowrap">
              <button type="button" class="btn small" data-health-detail="${esc(h.hostid)}">上报明细</button>
              <a class="link-btn" style="margin-left:8px" href="#/host/${esc(h.hostid)}">服务看板 →</a>
            </td>
          </tr>`;
      }).join("");
      bodyEl.innerHTML = `
        <div class="table-wrap">
          <table class="host-table">
            <thead><tr><th>主机 / 链路</th><th>上报状态</th><th>明细与排障提示</th><th style="text-align:right">操作</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
      const hostMap = new Map(res.hosts.map((h) => [h.hostid, h]));
      bodyEl.querySelectorAll("[data-health-detail]").forEach((el) => {
        el.addEventListener("click", () => {
          const item = hostMap.get(el.dataset.healthDetail);
          if (item) openHealthDetailModal(item);
        });
      });
    }
  } catch (err) {
    bodyEl.innerHTML = `<div class="empty-state">自检失败：${esc(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

function openHealthDetailModal(h) {
  const items = h.items || [];
  const rows = items.map((it) => {
    const badge = it.state === "ok" ? '<span class="badge ok">已上报</span>'
      : it.state === "pending" ? '<span class="badge warn">等待中</span>'
      : '<span class="badge bad">不支持</span>';
    const ts = it.last_ts ? esc(it.last_ts.replace("T", " ").slice(0, 19)) : "—";
    const info = it.error
      ? `<div style="color:var(--danger);font-size:12px;word-break:break-all">${esc(it.error)}</div>`
      : it.preview
        ? `<code class="mono" style="display:block;font-size:11.5px;max-height:96px;overflow:auto;white-space:pre-wrap;word-break:break-all;background:var(--bg-2,rgba(127,127,127,.08));padding:6px 8px;border-radius:6px">${esc(it.preview)}</code>`
        : '<span class="ss-sub">暂无上报数据</span>';
    return `
      <tr>
        <td style="min-width:200px">
          <div class="host-name">${esc(it.name || it.key)}</div>
          <div class="ss-sub mono" style="word-break:break-all">${esc(it.key || "")}</div>
        </td>
        <td style="white-space:nowrap">${badge}<div class="ss-sub mono" style="margin-top:4px">${ts}</div></td>
        <td>${info}</td>
      </tr>`;
  }).join("") || `<tr><td colspan="3" style="text-align:center;padding:18px;color:var(--muted)">该主机暂无匹配的内建采集监控项</td></tr>`;

  const bodyHtml = `
    <div style="display:flex;flex-direction:column;gap:10px">
      <div class="ss-sub mono">IP: ${esc(h.ip || "无 IP")} · ${h.proxy_name ? `Proxy: ${esc(h.proxy_name)}` : "直连"} · ${MODE_LABEL[h.agent_mode] || "未知"}</div>
      <div class="table-wrap" style="max-height:420px;overflow:auto;border:1px solid var(--border);border-radius:8px">
        <table class="host-table">
          <thead><tr><th>监控项</th><th>状态 / 最近上报</th><th>最新数据预览 / 报错</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>`;

  openModal(
    `模板上报明细 · ${h.name}`,
    bodyHtml,
    `<a class="btn" href="#/host/${esc(h.hostid)}" id="hdGoHost">打开服务看板</a><button type="button" class="btn primary" id="hdClose">关闭</button>`,
  );
  document.getElementById("hdClose")?.addEventListener("click", closeModal);
  document.getElementById("hdGoHost")?.addEventListener("click", closeModal);
}

function openLinkModal(container, data) {
  const tpls = data.templates || [];
  const hosts = data.hosts || [];
  const proxies = data.proxies || [];

  const groupsMap = new Map();
  hosts.forEach((h) => (h.groups || []).forEach((g) => groupsMap.set(g.groupid, g.name)));
  const groupOpts = [...groupsMap.entries()].sort((a, b) => a[1].localeCompare(b[1]))
    .map(([gid, gname]) => `<option value="${esc(gid)}">${esc(gname)}</option>`).join("");
  const proxyOpts = proxies.map((p) => `<option value="${esc(p.name)}">Proxy: ${esc(p.name)}</option>`).join("");

  const bodyHtml = `
    <div style="display:flex;flex-direction:column;gap:12px">
      <div class="form-grid" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px">
        <div class="field">
          <label>操作类型</label>
          <select class="select" id="mlAction">
            <option value="link" selected>自动挂接（优先增强，无脚本自动切原生）</option>
            <option value="unlink">解除关联</option>
          </select>
        </div>
        <div class="field">
          <label>按主机组筛选</label>
          <select class="select" id="mlGroup"><option value="">全部主机组</option>${groupOpts}</select>
        </div>
        <div class="field">
          <label>按链路 / Proxy 筛选</label>
          <select class="select" id="mlProxy">
            <option value="">全部链路</option>
            <option value="__proxy__">仅经由 Proxy</option>
            <option value="__direct__">仅直连</option>
            ${proxyOpts}
          </select>
        </div>
      </div>
      <div class="help">按主机被动/主动模式自动匹配；检测目标主机已装采集脚本则挂接增强模板，无脚本则自动切到原生模板。</div>
      <div id="mlClearWrap" hidden>
        <label class="hint-inline" style="cursor:pointer"><input type="checkbox" class="checkbox" id="mlClear" /> 解绑时同时清理模板继承的监控项与历史</label>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <input class="input" id="mlSearch" placeholder="过滤主机名 / IP…" style="max-width:240px" />
        <div style="display:flex;gap:8px;align-items:center">
          <span class="ss-sub" id="mlSelectedCount">已选 0 台</span>
          <button type="button" class="btn small" id="mlSelectVisible">全选当前</button>
          <button type="button" class="btn small" id="mlClearSel">清空</button>
        </div>
      </div>
      <div class="table-wrap" style="max-height:300px;overflow:auto;border:1px solid var(--border);border-radius:8px">
        <table class="host-table">
          <thead><tr><th style="width:32px"></th><th>主机</th><th>链路 / Proxy</th><th>通信模式</th><th>已挂接模板</th></tr></thead>
          <tbody id="mlHostTbody"></tbody>
        </table>
      </div>
    </div>`;

  openModal(
    "自动挂主机",
    bodyHtml,
    `<button type="button" class="btn" id="mlCancel">取消</button><button type="button" class="btn primary" id="mlSubmit">确认执行</button>`,
  );

  const selected = new Set();
  const actSel = document.getElementById("mlAction");
  const grpSel = document.getElementById("mlGroup");
  const prxSel = document.getElementById("mlProxy");
  const qInput = document.getElementById("mlSearch");
  const tbody = document.getElementById("mlHostTbody");
  const countEl = document.getElementById("mlSelectedCount");
  const clearWrap = document.getElementById("mlClearWrap");

  const getFiltered = () => {
    const gid = grpSel.value;
    const prx = prxSel.value;
    const q = (qInput.value || "").trim().toLowerCase();
    return hosts.filter((h) => {
      if (gid && !(h.groups || []).some((g) => g.groupid === gid)) return false;
      if (prx === "__proxy__" && !h.proxy_name) return false;
      if (prx === "__direct__" && h.proxy_name) return false;
      if (prx && prx !== "__proxy__" && prx !== "__direct__" && h.proxy_name !== prx) return false;
      if (q && !`${h.name} ${h.ip}`.toLowerCase().includes(q)) return false;
      return true;
    });
  };

  const paintRows = () => {
    const rows = getFiltered();
    tbody.innerHTML = rows.map((h) => {
      const chk = selected.has(h.hostid);
      const tNames = (h.sr_templates || []).map((k) => {
        const sp = tpls.find((x) => x.key === k);
        return `<span class="badge ok">${esc(sp ? sp.label : k)}</span>`;
      }).join(" ") || '<span class="ss-sub">未挂接</span>';
      const isActive = h.agent_mode === "active";
      return `
        <tr data-hid="${esc(h.hostid)}">
          <td><input type="checkbox" class="checkbox ml-cb" value="${esc(h.hostid)}" ${chk ? "checked" : ""} /></td>
          <td><div class="host-name">${esc(h.name)}</div><div class="ss-sub mono">${esc(h.ip || "无 IP")}</div></td>
          <td>${h.proxy_name ? `<span class="badge warn">Proxy: ${esc(h.proxy_name)}</span>` : '<span class="ss-sub">直连</span>'}</td>
          <td><span class="badge ${isActive ? "ok" : "off"}">${MODE_LABEL[h.agent_mode] || "被动式"}</span></td>
          <td>${tNames}</td>
        </tr>`;
    }).join("") || `<tr><td colspan="5" style="text-align:center;padding:18px;color:var(--muted)">没有匹配的主机</td></tr>`;
    countEl.textContent = `已选 ${selected.size} 台`;
    tbody.querySelectorAll(".ml-cb").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) selected.add(cb.value); else selected.delete(cb.value);
        countEl.textContent = `已选 ${selected.size} 台`;
      });
    });
  };

  const syncModeUi = () => {
    clearWrap.hidden = actSel.value !== "unlink";
  };
  actSel.addEventListener("change", syncModeUi);
  grpSel.addEventListener("change", paintRows);
  prxSel.addEventListener("change", paintRows);
  qInput.addEventListener("input", paintRows);
  document.getElementById("mlSelectVisible")?.addEventListener("click", () => {
    getFiltered().forEach((h) => selected.add(h.hostid));
    paintRows();
  });
  document.getElementById("mlClearSel")?.addEventListener("click", () => {
    selected.clear();
    paintRows();
  });
  document.getElementById("mlCancel")?.addEventListener("click", closeModal);
  document.getElementById("mlSubmit")?.addEventListener("click", async (e) => {
    if (!selected.size) { toast("请先勾选至少一台主机", "bad"); return; }
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = "执行中…";
    try {
      const body = {
        hostids: [...selected],
        action: actSel.value,
        auto_match: true,
        tier: "auto",
        clear: Boolean(document.getElementById("mlClear")?.checked),
      };

      const res = await api("/api/zabbix/templates/link", { method: "POST", body: JSON.stringify(body) });
      const summary = (res.applied || []).map((a) => `${a.label || a.name} (${a.count} 台)`).join("；");
      toast(`${actSel.value === "link" ? "已自动挂接" : "已解绑"}：${summary || `${res.updated} 台`}`);
      closeModal();
      await mountTemplatesPane(container);
    } catch (err) {
      toast(err.message, "bad");
      btn.disabled = false;
      btn.textContent = "确认执行";
    }
  });

  syncModeUi();
  paintRows();
}

export { renderTemplates, mountTemplatesPane };
