// Synthetic built frontend asset for the hardened NREA Tauri fixture.
// Not a real application bundle; ships no source maps, sources, or keys.
export function renderDemo(root) {
  if (!root) return;
  root.textContent = "NREA Tauri demo fixture (hardened, synthetic)";
}

renderDemo(typeof document !== "undefined" ? document.getElementById("app") : null);
