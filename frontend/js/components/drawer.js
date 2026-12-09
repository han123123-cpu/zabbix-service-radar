/* 配置抽屉：打开/关闭与焦点归还。 */

let drawerReturnFocus = null;
function openDrawer() {
  const drawer = document.getElementById("drawer");
  if (!drawer.classList.contains("show")) drawerReturnFocus = document.activeElement;
  drawer.inert = false;
  drawer.setAttribute("aria-hidden", "false");
  drawer.classList.add("show");
  document.getElementById("drawerMask").classList.add("show");
  requestAnimationFrame(() => {
    const body = document.getElementById("drawerBody");
    const first = body && body.querySelector("input:not([type=hidden]), select, textarea, button");
    (first || drawer).focus({ preventScroll: true });
  });
}
function closeDrawer() {
  const drawer = document.getElementById("drawer");
  drawer.classList.remove("show");
  document.getElementById("drawerMask").classList.remove("show");
  drawer.inert = true;
  drawer.setAttribute("aria-hidden", "true");
  const last = drawerReturnFocus;
  drawerReturnFocus = null;
  if (last && last.isConnected) last.focus({ preventScroll: true });
}

export { openDrawer, closeDrawer };
