/* 端口范围编辑器与端口条目校验。 */
import { esc, toast } from "../ui.js";
import { openModal, closeModal } from "./modal.js";

/* ---------------- 端口范围编辑器 ---------------- */
const PORT_PRESET_COMMON = "1-1024";
const PORT_PRESET_BIZ = "21,22,25,53,80,110,123,143,161,389,443,445,465,587,636,993,995,1433,1521,2049,2181,3000,3306,3389,5000,5432,5672,6379,6443,7001,8000,8009,8080,8081,8086,8443,8888,9000,9090,9092,9200,10050,10051,11211,15672,27017";

function splitPortEntries(spec) {
  return String(spec || "").split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean);
}

function portEntrySize(entry) {
  const parts = String(entry).split("-");
  if (parts.length === 2) return Math.max(0, parseInt(parts[1], 10) - parseInt(parts[0], 10) + 1);
  return 1;
}

/** 校验单个条目，返回 {ok, value, msg}；kind 为 port / range。 */
function normalizePortEntry(kind, raw) {
  const value = String(raw || "").trim();
  if (!value) return { ok: false, msg: "请填写端口或端口范围" };
  if (kind === "port") {
    if (value.includes("-")) return { ok: false, msg: "这是范围格式，请把左侧类型切换为「范围」" };
    if (!/^\d+$/.test(value)) return { ok: false, msg: "单端口只能填数字，如 8080" };
    const port = parseInt(value, 10);
    if (port < 1 || port > 65535) return { ok: false, msg: "端口号需在 1-65535 之间" };
    return { ok: true, value: String(port), kind: "port" };
  }
  const matched = value.match(/^(\d+)\s*-\s*(\d+)$/);
  if (!matched) return { ok: false, msg: "范围需写成「起始-结束」，如 8000-8090" };
  const start = parseInt(matched[1], 10);
  const end = parseInt(matched[2], 10);
  if (start < 1 || end > 65535) return { ok: false, msg: "端口号需在 1-65535 之间" };
  if (start >= end) return { ok: false, msg: "起始端口必须小于结束端口" };
  return { ok: true, value: `${start}-${end}`, kind: "range" };
}

function renderPortView(viewEl, spec, dirty) {
  if (!viewEl) return;
  const entries = splitPortEntries(spec);
  let total = 0;
  let bad = 0;
  const chips = entries.map((entry) => {
    const kind = entry.includes("-") ? "range" : "port";
    const result = normalizePortEntry(kind, entry);
    if (result.ok) total += portEntrySize(result.value); else bad += 1;
    return `<span class="port-chip ${kind === "range" ? "range" : ""}" title="${kind === "range" ? "端口范围" : "单端口"}">${esc(entry)}</span>`;
  });
  viewEl.innerHTML = `
    <div class="port-chips">${entries.length ? chips.join("") : '<span class="port-chip empty">未配置端口，将不会扫描</span>'}</div>
    <div class="port-view-foot">
      <span>共 ${total} 个端口 · ${entries.length} 个条目${bad ? ` · <b style="color:var(--danger)">${bad} 条格式异常</b>` : ""}${total > 8000 ? ' · <b style="color:var(--warn)">超出 8000 上限会被截断</b>' : ""}</span>
      ${dirty ? '<span class="dirty">已修改，保存后生效</span>' : ""}
    </div>`;
}

function openPortEditor({ title = "编辑端口范围", value = "", allowPresets = false, onSave }) {
  let rows = splitPortEntries(value).map((entry) => ({
    kind: entry.includes("-") ? "range" : "port",
    value: entry,
    touched: false,
  }));
  if (!rows.length) rows = [{ kind: "port", value: "", touched: false }];

  const tip = `
    <div class="port-editor-tip">
      <div><b>单端口</b>：只填数字，例如 <code>8080</code>；不要带逗号、空格或 TCP/UDP 前缀。</div>
      <div><b>端口范围</b>：写成 <code>起始-结束</code>，例如 <code>8000-8090</code>；起始必须小于结束，两端都包含。</div>
      <div>一行一个条目，保存时自动用英文逗号拼成 <code>1-1024,8080</code>，不用手写分隔符。</div>
    </div>`;
  const body = `${tip}
    <div class="port-rows" id="portRows"></div>
    <div class="port-editor-actions">
      <button class="btn small" id="addPortRow">+ 添加单端口</button>
      <button class="btn small" id="addRangeRow">+ 添加端口范围</button>
      ${allowPresets ? `<button class="btn small" id="presetBiz">载入精选常用端口</button><button class="btn small" id="presetCommon">载入 1-1024（慎用）</button>` : ""}
    </div>
    <div class="port-status" id="portStatus"></div>`;
  openModal(title, body, '<button class="btn" id="modalCancel">取消</button><button class="btn primary" id="portSave">保存端口配置</button>');
  document.getElementById("modal").classList.add("port-editor");
  document.getElementById("modalMask").classList.add("port-editor");

  const wrap = document.getElementById("portRows");

  function rowHtml(row) {
    const isRange = row.kind === "range";
    return `<div class="port-row" data-kind="${row.kind}">
      <div class="port-kind">
        <button type="button" data-kind="port" class="${isRange ? "" : "on"}">单端口</button>
        <button type="button" data-kind="range" class="${isRange ? "on" : ""}">范围</button>
      </div>
      <input class="input port-input" value="${esc(row.value)}" placeholder="${isRange ? "如 8000-8090" : "如 8080"}" inputmode="${isRange ? "text" : "numeric"}" />
      <button type="button" class="port-del" title="删除该条">✕</button>
      <div class="port-row-msg"></div>
    </div>`;
  }

  function validate() {
    const els = [...wrap.querySelectorAll(".port-row")];
    let total = 0;
    let bad = 0;
    let blanks = 0;
    let firstMsg = "";
    rows.forEach((row, index) => {
      const el = els[index];
      if (!el) return;
      const input = el.querySelector(".port-input");
      row.value = input.value;
      const msgEl = el.querySelector(".port-row-msg");
      if (!row.value.trim()) {
        el.classList.remove("invalid");
        msgEl.textContent = "";
        blanks += 1;
        return;
      }
      const result = normalizePortEntry(row.kind, row.value);
      el.classList.toggle("invalid", !result.ok);
      msgEl.textContent = result.ok ? "" : result.msg;
      if (result.ok) total += portEntrySize(result.value);
      else { bad += 1; firstMsg = result.msg; }
    });
    const status = document.getElementById("portStatus");
    if (bad) {
      status.classList.add("bad");
      status.textContent = `${bad} 个条目格式不正确：${firstMsg}`;
    } else {
      status.classList.remove("bad");
      status.textContent = `合计 ${total} 个端口、${rows.length - blanks} 个条目`
        + (blanks ? "（空行会被忽略）" : "")
        + (total > 8000 ? "；超过 8000 个，实际探测会被截断" : "");
    }
    return { bad, total };
  }

  function bind() {
    wrap.querySelectorAll(".port-row").forEach((el, index) => {
      const input = el.querySelector(".port-input");
      el.querySelectorAll(".port-kind button").forEach((btn) => btn.addEventListener("click", () => {
        rows[index].kind = btn.dataset.kind;
        rows[index].touched = true;
        el.dataset.kind = rows[index].kind;
        el.querySelectorAll(".port-kind button").forEach((b) => b.classList.toggle("on", b.dataset.kind === rows[index].kind));
        input.placeholder = rows[index].kind === "range" ? "如 8000-8090" : "如 8080";
        input.inputMode = rows[index].kind === "range" ? "text" : "numeric";
        validate();
      }));
      input.addEventListener("input", () => {
        rows[index].value = input.value;
        rows[index].touched = true;
        validate();
      });
      el.querySelector(".port-del").addEventListener("click", () => {
        rows.splice(index, 1);
        if (!rows.length) rows.push({ kind: "port", value: "", touched: false });
        paint();
      });
    });
  }

  function paint(focusLast = false) {
    wrap.innerHTML = rows.map(rowHtml).join("");
    bind();
    validate();
    if (focusLast) wrap.querySelector(".port-row:last-child .port-input").focus();
  }

  document.getElementById("addPortRow").addEventListener("click", () => {
    rows.push({ kind: "port", value: "", touched: false });
    paint(true);
  });
  document.getElementById("addRangeRow").addEventListener("click", () => {
    rows.push({ kind: "range", value: "", touched: false });
    paint(true);
  });
  const presetCommon = document.getElementById("presetCommon");
  if (presetCommon) presetCommon.addEventListener("click", () => {
    rows = splitPortEntries(PORT_PRESET_COMMON).map((entry) => ({ kind: entry.includes("-") ? "range" : "port", value: entry, touched: true }));
    paint();
  });
  const presetBiz = document.getElementById("presetBiz");
  if (presetBiz) presetBiz.addEventListener("click", () => {
    rows = splitPortEntries(PORT_PRESET_BIZ).map((entry) => ({ kind: entry.includes("-") ? "range" : "port", value: entry, touched: true }));
    paint();
  });

  document.getElementById("portSave").addEventListener("click", () => {
    const filled = rows.filter((row) => row.value.trim());
    if (!filled.length) { toast("至少保留一个端口或端口范围", "bad"); return; }
    const output = [];
    let invalid = 0;
    filled.forEach((row) => {
      const result = normalizePortEntry(row.kind, row.value);
      if (!result.ok) invalid += 1; else output.push(result.value);
    });
    if (invalid) { validate(); toast("存在格式不正确的条目，请先修正", "bad"); return; }
    onSave([...new Set(output)].join(","));
    closeModal();
  });

  paint();
}

/** 全局配置页签：切换 pane，并记住上次所在页。 */

/** 把 summary + 隐藏输入 + 编辑按钮绑定成可点开的端口编辑器。 */
function bindPortField({ inputId, viewId, buttonId, title, allowPresets = false }) {
  const input = document.getElementById(inputId);
  const view = document.getElementById(viewId);
  const button = document.getElementById(buttonId);
  if (!input || !view || !button) return;
  renderPortView(view, input.value, input.dataset.dirty === "1");
  button.addEventListener("click", () => {
    openPortEditor({
      title,
      value: input.value,
      allowPresets,
      onSave: (spec) => {
        input.value = spec;
        input.dataset.dirty = "1";
        renderPortView(view, spec, true);
        toast("端口配置已更新，保存后生效");
      },
    });
  });
}

export { splitPortEntries, portEntrySize, normalizePortEntry, renderPortView, openPortEditor, bindPortField, PORT_PRESET_COMMON, PORT_PRESET_BIZ };
