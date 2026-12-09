/* 通用 UI 工具：转义、时间、toast、图标与水印。 */
import { STATE } from "./state.js";

/* 业务服务可视化运维看板 · 前端主逻辑
 * 数据来源：/api/*（Zabbix 原生主机组、主机、告警 + 服务端端口探测结果）
 */
"use strict";

const ICONS = {
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  audit: '<path d="M5 3h9l5 5v13a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z"/><path d="M14 3v6h5"/><path d="M8 13h8M8 17h5"/>',
  sliders: '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
  radar: '<circle cx="12" cy="12" r="3"/><circle cx="12" cy="12" r="8" opacity=".55"/><path d="M12 12 19 6"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="m20 20-4.2-4.2"/>',
  chevron: '<path d="m9 6 6 6-6 6"/>',
  chart: '<path d="M4 19V5"/><path d="M4 19h16"/><path d="M7 15l4-5 3 3 5-7"/>',
  play: '<path d="M8 5l11 7-11 7Z"/>',
  link: '<path d="M10 13a5 5 0 0 0 7 0l2-2a5 5 0 0 0-7-7l-1 1"/><path d="M14 11a5 5 0 0 0-7 0l-2 2a5 5 0 0 0 7 7l1-1"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 13 9 5 9-5"/>',
  alert: '<path d="M12 3 2 21h20L12 3Z"/><path d="M12 9v6M12 18h.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  zap: '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z"/>',
  check: '<path d="m5 13 4 4L19 7"/>',
  checklist: '<path d="M4 6h3M4 12h3M4 18h3"/><path d="m9 6 2 2 4-4"/><path d="M17 6h4M17 12h4M17 18h4"/><path d="m9 12 2 2 4-4"/><path d="m9 18 2 2 4-4"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  filter: '<path d="M3 5h18l-7 8v6l-4 2v-8L3 5Z"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19 12a7 7 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 0 0-2-1.2L14 3h-4l-.5 2.6a7 7 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6a7 7 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 2 1.2L10 21h4l.5-2.6a7 7 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.07-.4.1-.8.1-1.2Z"/>',
  drag: '<circle cx="9" cy="6" r="1"/><circle cx="15" cy="6" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="18" r="1"/><circle cx="15" cy="18" r="1"/>',
  download: '<path d="M12 3v12m0 0-4-4m4 4 4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>',
};

function icon(name, cls = "ico") {
  const body = ICONS[name] || ICONS.grid;
  return `<span class="${cls}" data-icon="${name}"><svg viewBox="0 0 24 24" aria-hidden="true">${body}</svg></span>`;
}

function hydrateIcons(root = document) {
  root.querySelectorAll("[data-icon]").forEach((el) => {
    if (el.dataset.ready) return;
    const body = ICONS[el.dataset.icon];
    if (!body) return;
    el.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${body}</svg>`;
    el.dataset.ready = "1";
  });
}


function toast(message, type = "ok") {
  const wrap = document.getElementById("toastWrap");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  wrap.appendChild(el);
  setTimeout(() => { el.style.opacity = "0"; el.style.transition = "opacity .3s"; setTimeout(() => el.remove(), 320); }, 3600);
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function parseTs(ts) {
  if (!ts) return NaN;
  return new Date(ts.replace ? ts.replace(" ", "T") : ts).getTime();
}

function formatLocal(ts) {
  if (!ts) return "—";
  const t = parseTs(ts);
  if (Number.isNaN(t)) return ts;
  return new Date(t).toLocaleString("zh-CN", { hour12: false });
}

function timeAgo(ts) {
  if (!ts) return "—";
  const t = parseTs(ts);
  if (Number.isNaN(t)) return ts;
  const diff = Math.floor((Date.now() - t) / 1000);
  if (diff < 60) return `${Math.max(diff, 0)} 秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return new Date(t).toLocaleString("zh-CN", {
    month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
  });
}

function withDemo(url) {
  if (!STATE.showDemo) return url;
  return `${url}${url.includes("?") ? "&" : "?"}include_demo=1`;
}

function statusClass(status) {
  return ({ normal: "ok", abnormal: "bad", warning: "warn", offline: "off" })[status] || "off";
}

function setContent(html) {
  document.getElementById("content").innerHTML = html;
  hydrateIcons(document.getElementById("content"));
}

function breadcrumb(items) {
  const el = document.getElementById("breadcrumb");
  el.innerHTML = items.map((item, idx) => {
    const last = idx === items.length - 1;
    const label = `<span class="${last ? "current" : ""}">${esc(item.label)}</span>`;
    const clickable = item.hash && !last ? `<button data-navhash="${item.hash}">${esc(item.label)}</button>` : label;
    return `${clickable}${last ? "" : '<span class="sep">/</span>'}`;
  }).join("");
}


function debounce(fn, wait) {
  let timer = null;
  return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), wait); };
}

function emptyState(title, note) {
  return `<div class="empty-state"><span class="big">◌</span><div style="font-weight:600;color:var(--ink-2)">${esc(title)}</div><div style="margin-top:4px">${esc(note)}</div></div>`;
}

export { ICONS, icon, hydrateIcons, toast, esc, parseTs, formatLocal, timeAgo, withDemo, statusClass, setContent, breadcrumb, emptyState, debounce };
