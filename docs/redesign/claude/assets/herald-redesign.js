// Redesign: proposed additions to static/js/herald.js. No inline scripts: the security policy blocks them.
document.addEventListener("DOMContentLoaded", () => {
  // Kept from today: <span data-width="40"> gets width 40% (inline style= attributes are blocked).
  for (const el of document.querySelectorAll("[data-width]")) el.style.width = `${el.dataset.width}%`;

  // Kept from today: <button data-copy-target="#id"> copies that element's text.
  document.body.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-target]");
    if (!button) return;
    const source = document.querySelector(button.dataset.copyTarget);
    if (!source) return;
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      button.title = "Copied";
    } catch {
      button.title = "Select and copy it by hand";
    }
  });

  // New: light, dark or automatic theme, chosen in the user menu and remembered in this browser.
  const root = document.documentElement;
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const apply = (choice) => {
    root.dataset.bsTheme = choice === "auto" ? (media.matches ? "dark" : "light") : choice;
    for (const el of document.querySelectorAll("[data-theme-choice]")) {
      el.classList.toggle("active", el.dataset.themeChoice === choice);
    }
  };
  let choice = "auto";
  try { choice = localStorage.getItem("herald-theme") || "auto"; } catch { /* storage blocked */ }
  apply(choice);
  media.addEventListener("change", () => apply(choice));
  document.body.addEventListener("click", (event) => {
    const el = event.target.closest("[data-theme-choice]");
    if (!el) return;
    event.preventDefault();
    choice = el.dataset.themeChoice;
    try { localStorage.setItem("herald-theme", choice); } catch { /* storage blocked */ }
    apply(choice);
  });

  // New: ticking rows on a findings list shows the bulk action bar with the count.
  const syncBulk = () => {
    const picked = document.querySelectorAll("input[name=ids]:checked");
    for (const row of document.querySelectorAll("input[name=ids]")) row.closest("tr")?.classList.toggle("is-selected", row.checked);
    for (const bar of document.querySelectorAll("[data-bulk-bar]")) {
      bar.hidden = picked.length === 0;
      const count = bar.querySelector("[data-bulk-count]");
      if (count) count.textContent = picked.length;
    }
  };
  document.body.addEventListener("change", (event) => {
    const name = event.target.dataset.checkAll;
    if (name) for (const box of document.querySelectorAll(`input[type=checkbox][name="${CSS.escape(name)}"]`)) box.checked = event.target.checked;
    if (name || event.target.name === "ids") syncBulk();
  });
  syncBulk();
});
