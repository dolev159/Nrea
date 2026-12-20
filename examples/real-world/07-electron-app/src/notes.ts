export type Note = { title: string; body: string };

export function summarize(notes: Note[]): string {
  const titles = notes.map((note) => note.title.trim()).filter(Boolean);
  return `${titles.length} notes: ${titles.join(", ")}`;
}

export function addNote(notes: Note[], title: string, body: string): Note[] {
  return [...notes, { title, body }];
}
