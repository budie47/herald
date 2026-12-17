// Light, dark or automatic theme. Loaded in <head> without defer so the page never flashes the wrong theme.
// The choice is made in the user menu (herald.js) and remembered in this browser only.
(() => {
  let choice = "auto";
  try {
    choice = localStorage.getItem("herald-theme") || "auto";
  } catch {
    // Storage blocked: follow the device.
  }
  const dark = choice === "dark" || (choice === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.bsTheme = dark ? "dark" : "light";
})();
