/* 鉴权令牌与 JSON API：401 只上报，不直接改 UI。 */

class ApiError extends Error {
  constructor(message, code = "") {
    super(message);
    this.name = "ApiError";
    this.code = code;
  }
}

function authToken() {
  return sessionStorage.getItem("portal.token") || "";
}

let unauthorizedHandler = null;

function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const token = authToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (e) { data = { raw: text }; }
  if (res.status === 401) {
    if (unauthorizedHandler) unauthorizedHandler();
    throw new ApiError("未授权：请在顶部输入访问令牌后重试", "UNAUTHORIZED");
  }
  if (!res.ok) {
    const detail = (data && (data.detail || data.message)) || res.statusText;
    let message;
    if (typeof detail === "string") {
      message = detail;
    } else if (Array.isArray(detail)) {
      // FastAPI 422 校验错误：转成人类可读文案，不向用户裸抛 JSON。
      message = detail.map((d) => {
        const field = Array.isArray(d.loc) ? d.loc[d.loc.length - 1] : "";
        return `参数 ${field} 不合法（${d.msg || "校验失败"}）`;
      }).join("；") || "请求参数不合法";
    } else {
      message = JSON.stringify(detail);
    }
    if (res.status === 422) message = `请求参数不合法：${message}。请调整筛选条件后重试`;
    throw new ApiError(message, `HTTP_${res.status}`);
  }
  return data;
}

export { ApiError, authToken, api, setUnauthorizedHandler };
