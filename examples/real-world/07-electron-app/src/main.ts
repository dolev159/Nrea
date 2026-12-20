import { addNote, summarize } from "./notes";

export function createSession() {
  let notes = addNote([], "Dock", "Check the tide table.");
  notes = addNote(notes, "Lantern", "Refill the harbor lamp.");
  return {
    notes,
    summary: summarize(notes),
  };
}

export function smoke(): string {
  const session = createSession();
  if (session.notes.length !== 2 || !session.summary.includes("Dock")) {
    throw new Error("HARBOR_NOTES_FAIL");
  }
  return `HARBOR_NOTES_PASS ${session.summary}`;
}

if (require.main === module) {
  const electron = (() => {
    try {
      return require("electron");
    } catch {
      return null;
    }
  })();
  if (!electron || !electron.app) {
    console.log(smoke());
  } else {
    electron.app.whenReady().then(() => {
      const win = new electron.BrowserWindow({ width: 640, height: 400, show: false });
      win.loadFile("index.html");
      console.log(smoke());
      electron.app.quit();
    });
  }
}
