// Dashboard charts. Drawn at the container's real width so text keeps its size; redrawn when the card resizes.
// Data comes from a <script type="application/json"> block (Django's json_script); every value is also in the
// table under the chart. Text is always set with textContent.
(() => {
  const SVG = "http://www.w3.org/2000/svg";
  const HEIGHT = 220;
  const M = { left: 36, right: 4, top: 10, bottom: 24 };
  const BAR = 14;
  const GAP = 2;
  const RADIUS = 4;

  const el = (name, attrs = {}, text) => {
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

  // A column square at the baseline and rounded at the data end.
  const column = (x, base, h) => {
    const r = Math.min(RADIUS, h, BAR / 2);
    const top = base - h;
    return `M${x},${base} V${top + r} Q${x},${top} ${x + r},${top} H${x + BAR - r} Q${x + BAR},${top} ${x + BAR},${top + r} V${base} Z`;
  };

  const fmt = new Intl.NumberFormat();

  function drawColumns(holder) {
    const data = JSON.parse(document.getElementById(holder.dataset.chart).textContent);
    const width = holder.clientWidth;
    if (!width) return;
    const { weeks, series } = data;
    const plotW = width - M.left - M.right;
    const plotH = HEIGHT - M.top - M.bottom;
    const base = M.top + plotH;
    const ticks = niceTicks(Math.max(0, ...weeks.flatMap((w) => series.map((s) => w[s.key]))));
    const scale = plotH / ticks[ticks.length - 1];
    const band = plotW / weeks.length;
    const group = series.length * BAR + (series.length - 1) * GAP;
    const every = Math.max(1, Math.ceil(52 / band)); // keep x labels at least ~52px apart

    const svg = el("svg", { width, height: HEIGHT, class: "viz-chart", "aria-hidden": "true" });
    ticks.forEach((t, i) => {
      const y = base - t * scale;
      svg.append(el("line", { x1: M.left, x2: width - M.right, y1: y, y2: y, class: i ? "viz-grid" : "viz-baseline" }));
      svg.append(el("text", { x: M.left - 6, y, class: "viz-tick", "text-anchor": "end", "dominant-baseline": "middle" }, fmt.format(t)));
    });
    weeks.forEach((w, i) => {
      const x0 = M.left + i * band;
      let x = x0 + (band - group) / 2;
      for (const s of series) {
        if (w[s.key]) svg.append(el("path", { d: column(x, base, Math.max(1, w[s.key] * scale)), class: s.css }));
        x += BAR + GAP;
      }
      if ((weeks.length - 1 - i) % every === 0) {
        svg.append(el("text", { x: x0 + band / 2, y: base + 17, class: "viz-tick", "text-anchor": "middle" }, w.label));
      }
    });
    // One hit area per week, over the columns: hover or focus shows every series for that week.
    weeks.forEach((w, i) => {
      const tip = `${w.title}: ${series.map((s) => `${s.label} ${fmt.format(w[s.key])}`).join(", ")}`;
      svg.append(el("rect", { x: M.left + i * band, y: M.top, width: band, height: plotH, class: "viz-hit", tabindex: 0, "data-tip": tip }));
    });
    holder.replaceChildren(svg);
  }

  document.addEventListener("DOMContentLoaded", () => {
    for (const bar of document.querySelectorAll(".sev-bar[data-width]")) {
      bar.style.width = `${bar.dataset.width}%`;
    }
    for (const holder of document.querySelectorAll("[data-chart]")) {
      drawColumns(holder);
      new ResizeObserver(() => drawColumns(holder)).observe(holder);
    }
  });
})();
