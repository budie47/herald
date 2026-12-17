// Herald 2 Redesign — Interactive behaviours (strict CSP compliant: zero inline scripts or styles).
document.addEventListener("DOMContentLoaded", () => {
  // 1. Hydrate [data-width] percentage bars (CSP-safe replacement for inline style="width:...%")
  const applyWidths = (root) => {
    for (const el of root.querySelectorAll("[data-width]")) {
      el.style.width = `${el.dataset.width}%`;
    }
  };
  applyWidths(document);

  // 2. Copy-to-clipboard for [data-copy-target]
  document.body.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-target]");
    if (!button) return;
    const source = document.querySelector(button.dataset.copyTarget);
    if (!source) return;
    const original = button.innerHTML;
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      button.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
    } catch {
      button.textContent = "Copied";
    }
    setTimeout(() => {
      button.innerHTML = original;
    }, 1600);
  });

  // 3. Light / Dark theme toggle ([data-theme-toggle])
  const savedTheme = localStorage.getItem("herald-theme");
  if (savedTheme === "dark" || savedTheme === "light") {
    document.documentElement.setAttribute("data-bs-theme", savedTheme);
  }
  const syncThemeIcons = () => {
    const dark = document.documentElement.getAttribute("data-bs-theme") === "dark";
    for (const btn of document.querySelectorAll("[data-theme-toggle]")) {
      const icon = btn.querySelector("i");
      if (icon) {
        icon.className = dark ? "bi bi-sun" : "bi bi-moon-stars";
      }
      btn.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
      btn.title = dark ? "Switch to light mode" : "Switch to dark mode";
    }
  };
  syncThemeIcons();
  document.body.addEventListener("click", (event) => {
    const toggle = event.target.closest("[data-theme-toggle]");
    if (!toggle) return;
    const current = document.documentElement.getAttribute("data-bs-theme") === "dark" ? "dark" : "light";
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-bs-theme", next);
    localStorage.setItem("herald-theme", next);
    syncThemeIcons();
  });

  // 4. Select-all checkboxes ([data-check-all])
  document.body.addEventListener("change", (event) => {
    const name = event.target.dataset.checkAll;
    if (!name) return;
    for (const box of document.querySelectorAll(`input[type="checkbox"][name="${CSS.escape(name)}"]`)) {
      box.checked = event.target.checked;
    }
  });

  // 5. Tooltip overlay for [data-tip]
  const tip = document.createElement("div");
  tip.className = "viz-tip";
  tip.hidden = true;
  document.body.appendChild(tip);
  const place = (x, y) => {
    const { width, height } = tip.getBoundingClientRect();
    tip.style.left = `${Math.min(x + 12, window.innerWidth - width - 8)}px`;
    tip.style.top = `${Math.max(8, y - height - 10)}px`;
  };
  document.body.addEventListener("pointermove", (event) => {
    const el = event.target.closest("[data-tip]");
    if (!el) {
      tip.hidden = true;
      return;
    }
    tip.textContent = el.dataset.tip;
    tip.hidden = false;
    place(event.clientX, event.clientY);
  });

  // 6. Dashboard SVG Column Chart (mirrors Herald 2's static/js/charts.js)
  const SVG = "http://www.w3.org/2000/svg";
  const HEIGHT = 220;
  const M = { left: 36, right: 8, top: 12, bottom: 26 };
  const BAR = 13;
  const GAP = 3;
  const RADIUS = 3.5;
  const fmt = new Intl.NumberFormat();

  const svgEl = (name, attrs = {}, text) => {
    const node = document.createElementNS(SVG, name);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (text !== undefined) node.textContent = text;
    return node;
  };

  const niceTicks = (peak, most = 5) => {
    if (peak <= 0) return [0, 1];
    const raw = peak / (most - 1);
    const mag = 10 ** Math.floor(Math.log10(raw));
    const step = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw));
    const ticks = [];
    for (let t = 0; t <= Math.ceil(peak / step) * step; t += step) ticks.push(t);
    return ticks;
  };

  const columnPath = (x, base, h) => {
    const r = Math.min(RADIUS, h, BAR / 2);
    const top = base - h;
    return `M${x},${base} V${top + r} Q${x},${top} ${x + r},${top} H${x + BAR - r} Q${x + BAR},${top} ${x + BAR},${top + r} V${base} Z`;
  };

  const drawColumns = (holder) => {
    const dataNode = document.getElementById(holder.dataset.chart);
    if (!dataNode) return;
    const data = JSON.parse(dataNode.textContent);
    const width = holder.clientWidth;
    if (!width) return;
    const { weeks, series } = data;
    const plotW = width - M.left - M.right;
    const plotH = HEIGHT - M.top - M.bottom;
    const base = M.top + plotH;
    const peak = Math.max(0, ...weeks.flatMap((w) => series.map((s) => w[s.key])));
    const ticks = niceTicks(peak);
    const scale = plotH / ticks[ticks.length - 1];
    const band = plotW / weeks.length;
    const group = series.length * BAR + (series.length - 1) * GAP;
    const every = Math.max(1, Math.ceil(56 / band));

    const svg = svgEl("svg", { width, height: HEIGHT, class: "viz-chart", "aria-hidden": "true" });
    ticks.forEach((t, i) => {
      const y = base - t * scale;
      svg.append(svgEl("line", { x1: M.left, x2: width - M.right, y1: y, y2: y, class: i ? "viz-grid" : "viz-baseline" }));
      svg.append(svgEl("text", { x: M.left - 8, y, class: "viz-tick", "text-anchor": "end", "dominant-baseline": "middle" }, fmt.format(t)));
    });
    weeks.forEach((w, i) => {
      const x0 = M.left + i * band;
      let x = x0 + (band - group) / 2;
      for (const s of series) {
        if (w[s.key]) {
          svg.append(svgEl("path", { d: columnPath(x, base, Math.max(2, w[s.key] * scale)), class: s.css }));
        }
        x += BAR + GAP;
      }
      if ((weeks.length - 1 - i) % every === 0) {
        svg.append(svgEl("text", { x: x0 + band / 2, y: base + 18, class: "viz-tick", "text-anchor": "middle" }, w.label));
      }
    });
    weeks.forEach((w, i) => {
      const tipText = `${w.title}: ${series.map((s) => `${s.label} ${fmt.format(w[s.key])}`).join(", ")}`;
      svg.append(svgEl("rect", { x: M.left + i * band, y: M.top, width: band, height: plotH, class: "viz-hit", tabindex: 0, "data-tip": tipText }));
    });
    holder.replaceChildren(svg);
  };

  for (const holder of document.querySelectorAll("[data-chart]")) {
    drawColumns(holder);
    new ResizeObserver(() => drawColumns(holder)).observe(holder);
  }
});
