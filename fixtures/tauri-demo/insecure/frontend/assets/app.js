// Synthetic built frontend asset for the NREA Tauri fixture.
// Not a real application bundle.
export function renderDemo(root) {
  if (!root) return;
  root.textContent = "NREA Tauri demo fixture (insecure, synthetic)";
}

renderDemo(typeof document !== "undefined" ? document.getElementById("app") : null);
