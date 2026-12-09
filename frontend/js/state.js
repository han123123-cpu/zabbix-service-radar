/* 全局状态与常量：只放数据，不碰 DOM。 */

const STATE = {
  view: "board",
  group: null,
  host: null,
  groups: [],
  hosts: [],
  detail: null,
  selection: new Map(),        // groupid -> Set<hostid>，勾选按主机组隔离
  detailFilters: new Map(),    // hostid -> 服务页筛选，按主机隔离
  overviewFilters: { q: "", status: "all" },   // 总览页专用，与主机列表互不串扰
  hostFilters: new Map(),      // groupid -> {q,status}，主机列表按组隔离
  settings: {},
  severityLabels: {},
  autoRefresh: true,
  showDemo: false,
  authExpired: false,
  refreshSeconds: 30,
  countdown: 30,
  timer: null,
  scanning: false,
  y: 0,
};

function selectionFor(groupid) {
  if (!STATE.selection.has(groupid)) STATE.selection.set(groupid, new Set());
  return STATE.selection.get(groupid);
}

function clearSelection(groupid) {
  if (groupid) STATE.selection.delete(groupid);
  else STATE.selection.clear();
}

function detailFiltersFor(hostid) {
  if (!STATE.detailFilters.has(hostid)) {
    STATE.detailFilters.set(hostid, {
      proto: "all", status: new Set(), service: "", port: "", hideSystem: null, sshd: null,
    });
  }
  return STATE.detailFilters.get(hostid);
}

function hostFiltersFor(groupid) {
  if (!STATE.hostFilters.has(groupid)) STATE.hostFilters.set(groupid, { q: "", status: "all" });
  return STATE.hostFilters.get(groupid);
}

const STATUS_TEXT = { normal: "正常", abnormal: "异常", warning: "警告", offline: "离线" };
const SEVERITY_FALLBACK = { 0: "未分类", 1: "信息", 2: "警告", 3: "一般严重", 4: "严重", 5: "灾难" };

// 系统管理的 4 个平级页签（零嵌套）：扫描与调度 / 端口管理 / 告警与扩展 / 操作审计。
const SETTINGS_TABS = [
  { id: "probe", label: "扫描与调度" },
  { id: "ports", label: "端口管理" },
  { id: "display", label: "告警与扩展" },
  { id: "audit", label: "操作审计" },
];

/* ------------------------------------------------------------------ 基础 */

export { STATE, selectionFor, clearSelection, detailFiltersFor, hostFiltersFor, STATUS_TEXT, SEVERITY_FALLBACK, SETTINGS_TABS };
