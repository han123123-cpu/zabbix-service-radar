/* 资产管理公共页签条：聚合「纳管范围」与「主机与分组」。 */

const ASSETS_TABS = [
  { id: "scope", label: "纳管范围", hash: "#/assets/scope" },
  { id: "manage", label: "主机与分组", hash: "#/assets/manage" },
];

function rememberAssetsTab(tabId) {
  if (tabId !== "scope" && tabId !== "manage") return;
  try { localStorage.setItem("portal.assets.tab", tabId); } catch (err) { /* ignore */ }
}

function preferredAssetsTab() {
  try {
    const saved = localStorage.getItem("portal.assets.tab");
    if (saved === "manage" || saved === "scope") return saved;
  } catch (err) { /* ignore */ }
  return "scope";
}

function assetsTabsHtml(activeId) {
  rememberAssetsTab(activeId);
  return `
    <div class="settings-tabs assets-tabs" id="assetsTabs" role="tablist" aria-label="资产管理分区">
      ${ASSETS_TABS.map((tab) => `
        <button type="button" role="tab" class="settings-tab ${tab.id === activeId ? "on" : ""}" data-asset-tab="${tab.id}" data-asset-hash="${tab.hash}" aria-selected="${tab.id === activeId ? "true" : "false"}">${tab.label}</button>`).join("")}
    </div>`;
}

function bindAssetsTabs() {
  const bar = document.getElementById("assetsTabs");
  if (!bar) return;
  bar.querySelectorAll("[data-asset-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      rememberAssetsTab(btn.dataset.assetTab);
      if (location.hash !== btn.dataset.assetHash) {
        location.hash = btn.dataset.assetHash;
      }
    });
  });
}

export { ASSETS_TABS, preferredAssetsTab, rememberAssetsTab, assetsTabsHtml, bindAssetsTabs };
