// Small behaviours used across pages. Herald serves no inline scripts (the security policy blocks them).
document.addEventListener("DOMContentLoaded", () => {
  // <form data-confirm="Are you sure?"> asks before submitting, unless a required field is still empty (the server
  // then says what is missing, and nothing happens). <form data-submit-once> sends once: a second click while the
  // first is on its way does nothing, and its buttons are disabled.
  document.body.addEventListener("submit", (event) => {
    const form = event.target;
    const message = form.dataset.confirm;
    if (message && form.checkValidity() && !window.confirm(message)) {
      event.preventDefault();
      return;
    }
    if (!("submitOnce" in form.dataset)) return;
    if (form.dataset.submitted) {
      event.preventDefault();
      return;
    }
    form.dataset.submitted = "1";
    // Disabled after this event, so the clicked button's own name and value are still sent.
    setTimeout(() => {
      form.querySelectorAll("button[type=submit], input[type=submit]").forEach((b) => {
        b.disabled = true;
      });
    });
  });
  // Coming back with the browser's Back button shows the page as it was left: let its forms be sent again.
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    document.querySelectorAll("form[data-submit-once]").forEach((form) => {
      delete form.dataset.submitted;
      form.querySelectorAll("button[type=submit], input[type=submit]").forEach((b) => {
        b.disabled = false;
      });
    });
  });

  // <button data-copy-target="#id"> copies that element's text.
  document.body.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-target]");
    if (!button) return;
    const source = document.querySelector(button.dataset.copyTarget);
    if (!source) return;
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      button.textContent = "Copied";
    } catch {
      button.textContent = "Select and copy it by hand";
    }
  });

  // Elements with data-tip show it in a small tooltip on hover and keyboard focus (dashboard charts).
  const tip = document.createElement("div");
  tip.className = "viz-tip";
  tip.hidden = true;
  document.body.appendChild(tip);
  const place = (x, y) => {
    const { width, height } = tip.getBoundingClientRect();
    tip.style.left = `${Math.min(x + 12, window.innerWidth - width - 8)}px`;
    tip.style.top = `${Math.max(8, y - height - 10)}px`;
  };
  const show = (el) => {
    tip.textContent = el.dataset.tip;
    tip.hidden = false;
  };
  document.body.addEventListener("pointermove", (event) => {
    const el = event.target.closest("[data-tip]");
    if (!el) {
      tip.hidden = true;
      return;
    }
    show(el);
    place(event.clientX, event.clientY);
  });
  document.body.addEventListener("focusin", (event) => {
    const el = event.target.closest("[data-tip]");
    if (!el) return;
    show(el);
    const box = el.getBoundingClientRect();
    place(box.left + box.width / 2, box.top);
  });
  document.body.addEventListener("focusout", () => {
    tip.hidden = true;
  });

  // <span data-width="40"> gets width 40% (the security policy blocks inline style attributes). Runs again after
  // htmx swaps in new content, such as a send batch's progress.
  const widths = (root) => {
    for (const el of root.querySelectorAll("[data-width]")) el.style.width = `${el.dataset.width}%`;
  };
  widths(document);
  document.body.addEventListener("htmx:afterSettle", () => widths(document));

  // <input type="checkbox" data-check-all="name"> ticks or clears every checkbox called name in its form (or the
  // page). Ticking findings shows the form's bar marked data-bulk-bar, with the count in its data-bulk-count element.
  const syncBulk = () => {
    for (const bar of document.querySelectorAll("[data-bulk-bar]")) {
      const scope = bar.closest("form") || document;
      let ticked = 0;
      for (const box of scope.querySelectorAll("input[type=checkbox][name=ids]")) {
        box.closest("tr")?.classList.toggle("is-selected", box.checked);
        if (box.checked) ticked += 1;
      }
      bar.hidden = ticked === 0;
      const count = bar.querySelector("[data-bulk-count]");
      if (count) count.textContent = ticked;
    }
  };
  document.body.addEventListener("change", (event) => {
    const name = event.target.dataset.checkAll;
    if (name) {
      const scope = event.target.form || document;
      for (const box of scope.querySelectorAll(`input[type=checkbox][name="${CSS.escape(name)}"]`)) {
        box.checked = event.target.checked;
      }
    }
    if (name || event.target.name === "ids") syncBulk();
  });
  syncBulk();
  document.body.addEventListener("htmx:afterSettle", syncBulk);

  // Tabs marked data-source="cloud|server" move together: choosing Cloud findings on an application's page also
  // shows the cloud follow-up and notifications, and the other way round.
  document.addEventListener("shown.bs.tab", (event) => {
    const source = event.target.dataset.source;
    if (!source || !window.bootstrap) return;
    for (const tab of document.querySelectorAll(`[data-bs-toggle="tab"][data-source="${CSS.escape(source)}"]`)) {
      if (tab !== event.target && !tab.classList.contains("active")) window.bootstrap.Tab.getOrCreateInstance(tab).show();
    }
  });

  // Theme choice in the user menu: <a data-theme-choice="light|dark|auto">. theme.js applied it at load.
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  let theme = "auto";
  try {
    theme = localStorage.getItem("herald-theme") || "auto";
  } catch {
    // Storage blocked: follow the device.
  }
  const applyTheme = () => {
    const dark = theme === "dark" || (theme === "auto" && media.matches);
    document.documentElement.dataset.bsTheme = dark ? "dark" : "light";
    for (const el of document.querySelectorAll("[data-theme-choice]")) {
      el.classList.toggle("active", el.dataset.themeChoice === theme);
      el.setAttribute("aria-pressed", el.dataset.themeChoice === theme ? "true" : "false");
    }
  };
  applyTheme();
  media.addEventListener("change", applyTheme);
  document.body.addEventListener("click", (event) => {
    const el = event.target.closest("[data-theme-choice]");
    if (!el) return;
    event.preventDefault();
    theme = el.dataset.themeChoice;
    try {
      localStorage.setItem("herald-theme", theme);
    } catch {
      // Storage blocked: the choice lasts until the page is left.
    }
    applyTheme();
  });
});
