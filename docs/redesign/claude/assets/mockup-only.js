// Only for the mockups: a button that hides the purple design notes.
document.addEventListener("DOMContentLoaded", () => {
  // #shot hides the floating toolbar, for screenshots.
  if (location.hash === "#shot") document.querySelector(".mock-toolbar")?.remove();
  const button = document.querySelector("[data-toggle-notes]");
  if (!button) return;
  button.addEventListener("click", () => {
    document.body.classList.toggle("mock-hide-notes");
    button.textContent = document.body.classList.contains("mock-hide-notes") ? "Show design notes" : "Hide design notes";
  });
});
