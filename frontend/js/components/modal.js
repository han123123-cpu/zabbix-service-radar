/* 通用弹窗与 Promise 确认框。 */

/* ------------------------------------------------------------------ 弹窗 / 确认 */
let modalOnClose = null;
let modalReturnFocus = null;

function openModal(title, bodyHtml, footHtml, onClose = null) {
  const mask = document.getElementById("modalMask");
  const modal = document.getElementById("modal");
  if (!mask.classList.contains("show")) modalReturnFocus = document.activeElement;
  mask.inert = false;
  mask.setAttribute("aria-hidden", "false");
  document.getElementById("modalTitle").textContent = title;
  document.getElementById("modalBody").innerHTML = bodyHtml;
  document.getElementById("modalFoot").innerHTML = footHtml || '<button class="btn" id="modalCancel">关闭</button>';
  modalOnClose = typeof onClose === "function" ? onClose : null;
  modal.classList.add("show");
  mask.classList.add("show");
  const cancel = document.getElementById("modalCancel");
  if (cancel) cancel.addEventListener("click", closeModal);
  requestAnimationFrame(() => {
    const body = document.getElementById("modalBody");
    const first = body && body.querySelector("input:not([type=hidden]), select, textarea, button");
    (first || modal).focus({ preventScroll: true });
  });
}
function closeModal() {
  const mask = document.getElementById("modalMask");
  mask.classList.remove("show", "port-editor");
  mask.inert = true;
  mask.setAttribute("aria-hidden", "true");
  document.getElementById("modal").classList.remove("show", "port-editor");
  const last = modalReturnFocus;
  modalReturnFocus = null;
  if (last && last.isConnected) last.focus({ preventScroll: true });
  // 所有关闭路径（按钮 / Esc / × / 遮罩）都在这里收口，保证 Promise 类调用方一定被释放
  const hook = modalOnClose;
  modalOnClose = null;
  if (hook) hook();
}


function askConfirm(title, html, confirmText = "确认执行", options = {}) {
  const buttonClass = options.danger ? "btn danger" : "btn primary";
  return new Promise((resolve) => {
    openModal(
      title,
      html,
      `<button class="btn" id="modalCancel">取消</button><button class="${buttonClass}" id="modalOk">${confirmText}</button>`,
      () => resolve(false),   // Esc / × / 点遮罩 / 取消按钮统一收口
    );
    const done = (value) => { resolve(value); closeModal(); };
    document.getElementById("modalCancel").addEventListener("click", () => done(false));
    document.getElementById("modalOk").addEventListener("click", () => done(true));
  });
}

export { openModal, closeModal, askConfirm };
