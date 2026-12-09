/* 趋势图与状态条：纯 SVG 渲染。 */
import { STATUS_TEXT } from "../state.js";

function renderChart(points) {
  const data = points.filter((p) => p.value != null);
  if (!data.length) return '<div class="empty-state">暂无延迟样本</div>';
  const w = 660, h = 150, pad = 24;
  const values = data.map((p) => p.value);
  const max = Math.max(...values, 1);
  const min = 0;
  const step = data.length > 1 ? (w - pad * 2) / (data.length - 1) : 0;
  const y = (v) => h - pad - ((v - min) / (max - min)) * (h - pad * 2);
  const line = data.map((p, i) => `${i === 0 ? "M" : "L"}${(pad + i * step).toFixed(1)},${y(p.value).toFixed(1)}`).join(" ");
  const area = `${line} L${(pad + (data.length - 1) * step).toFixed(1)},${h - pad} L${pad},${h - pad} Z`;
  const last = data[data.length - 1].value;
  return `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:150px">
      <defs><linearGradient id="g1" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="var(--brand)" stop-opacity=".22"/><stop offset="100%" stop-color="var(--brand)" stop-opacity="0"/>
      </linearGradient></defs>
      <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}" stroke="var(--line)"/>
      <line x1="${pad}" y1="${pad}" x2="${pad}" y2="${h - pad}" stroke="var(--line)"/>
      <path d="${area}" fill="url(#g1)"/>
      <path d="${line}" fill="none" stroke="var(--brand)" stroke-width="2" stroke-linejoin="round"/>
      ${data.map((p, i) => `<circle cx="${(pad + i * step).toFixed(1)}" cy="${y(p.value).toFixed(1)}" r="2.2" fill="var(--brand)"/>`).join("")}
      <text x="${pad}" y="14" font-size="11" fill="var(--muted)">${max.toFixed(1)} ms</text>
      <text x="${w - pad}" y="${h - 6}" font-size="11" fill="var(--muted)" text-anchor="end">最新 ${last.toFixed(1)} ms</text>
    </svg>`;
}

function renderStatusStrip(statuses) {
  if (!statuses.length) return '<div class="empty-state">暂无状态样本</div>';
  return `<div style="display:flex;gap:2px;height:26px;align-items:stretch">
    ${statuses.slice(-60).map((s) => {
      const color = s.status === "abnormal" ? "var(--danger)" : s.status === "warning" ? "var(--warn)" : s.status === "offline" ? "var(--off)" : "var(--ok)";
      return `<span title="${new Date(s.ts).toLocaleString()} · ${STATUS_TEXT[s.status] || s.status}" style="flex:1;background:${color};border-radius:2px"></span>`;
    }).join("")}
  </div>`;
}

export { renderChart, renderStatusStrip };
