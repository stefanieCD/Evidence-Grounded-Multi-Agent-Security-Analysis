"use strict";

// Presentation-only helpers: no requests, credentials, or task mutations.
(() => {
  const endpoint = document.getElementById("base-url");
  const model = document.getElementById("model-name");
  const previewEndpoint = document.getElementById("connection-endpoint-preview");
  const previewModel = document.getElementById("connection-model-preview");
  function updatePreview() {
    const address = endpoint.value.trim();
    let label = "等待填写服务地址";
    if (address) {
      try {
        const parsed = new URL(address);
        label = ["http:", "https:"].includes(parsed.protocol) ? parsed.host + parsed.pathname.replace(/\/$/, "") : "请填写 HTTP 或 HTTPS 地址";
      } catch { label = "请填写完整的服务地址"; }
    }
    previewEndpoint.textContent = label;
    previewModel.textContent = model.value.trim() || "等待填写模型名称";
  }
  endpoint.addEventListener("input", updatePreview);
  model.addEventListener("input", updatePreview);
  new MutationObserver(updatePreview).observe(document.getElementById("settings-status"), {childList: true, attributes: true});
  updatePreview();

  document.getElementById("configure-run").addEventListener("click", () => {
    document.getElementById("run-configuration").scrollIntoView({behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth", block: "start"});
    document.getElementById("scenario").focus({preventScroll: true});
  });

  document.getElementById("open-scenario-intake")?.addEventListener("click", () => {
    document.getElementById("joint-case-cockpit").scrollIntoView({behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth", block: "start"});
  });

  const navItems = [...document.querySelectorAll(".nav-item")];
  function updateNavigation() {
    for (const item of navItems) {
      if (item.classList.contains("active")) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    }
    const title = document.querySelector(".page.active h1");
    if (title) document.title = title.textContent.replace(/\.$/, "") + " · 协证卫士";
  }
  const navigationObserver = new MutationObserver(updateNavigation);
  navItems.forEach(item => navigationObserver.observe(item, {attributes: true, attributeFilter: ["class"]}));
  updateNavigation();

  document.querySelector(".skip-link").addEventListener("click", event => {
    event.preventDefault();
    const heading = document.querySelector(".page.active h1");
    if (heading) { heading.tabIndex = -1; heading.focus(); }
  });

  const connection = document.getElementById("connection-label");
  function reflectConnection() {
    const badge = document.querySelector(".local-badge");
    const dot = badge.querySelector(".status-dot");
    const connected = connection.textContent === "本地服务已连接";
    dot.classList.toggle("off", !connected);
    const label = connected ? " 本地服务已连接" : connection.textContent.includes("未连接") ? " 本地服务未连接" : " 正在连接本地服务";
    if (badge.lastChild.nodeType === Node.TEXT_NODE) badge.lastChild.textContent = label;
  }
  new MutationObserver(reflectConnection).observe(connection, {childList: true});
  reflectConnection();
})();
