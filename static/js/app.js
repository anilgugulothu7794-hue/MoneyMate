document.addEventListener("DOMContentLoaded", () => {
  const html = document.documentElement;
  const themeToggle = document.getElementById("themeToggle");
  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
      html.setAttribute("data-theme", next);
      localStorage.setItem("moneymate-theme", next);
      window.dispatchEvent(new CustomEvent("themechange", { detail: { theme: next } }));
    });
  }

  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  const openBtn = document.getElementById("openSidebar");
  const closeBtn = document.getElementById("closeSidebar");
  const collapseBtn = document.getElementById("collapseSidebar");

  if (sidebar && localStorage.getItem("moneymate-sidebar-collapsed") === "1") {
    sidebar.classList.add("collapsed");
  }

  if (collapseBtn && sidebar) {
    collapseBtn.addEventListener("click", () => {
      sidebar.classList.toggle("collapsed");
      localStorage.setItem(
        "moneymate-sidebar-collapsed",
        sidebar.classList.contains("collapsed") ? "1" : "0"
      );
    });
  }

  function setSidebar(open) {
    if (!sidebar || !backdrop) return;
    sidebar.classList.toggle("open", open);
    backdrop.classList.toggle("open", open);
  }

  if (openBtn) openBtn.addEventListener("click", () => setSidebar(true));
  if (closeBtn) closeBtn.addEventListener("click", () => setSidebar(false));
  if (backdrop) backdrop.addEventListener("click", () => setSidebar(false));

  // Dropdowns (Notifications & Profile)
  const dropdowns = [
    { btn: document.getElementById("notifBtn"), panel: document.getElementById("notifPanel") },
    { btn: document.getElementById("profileBtn"), panel: document.getElementById("profileMenu") },
  ];

  dropdowns.forEach(({ btn, panel }) => {
    if (!btn || !panel) return;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const wasOpen = panel.classList.contains("open");
      dropdowns.forEach((d) => d.panel && d.panel.classList.remove("open"));
      if (!wasOpen) panel.classList.add("open");
    });
  });

  document.addEventListener("click", () => {
    dropdowns.forEach((d) => d.panel && d.panel.classList.remove("open"));
  });
});
