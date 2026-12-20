export type Card = { id: string; title: string; lane: "todo" | "doing" | "done" };

export function moveCard(cards: Card[], id: string, lane: Card["lane"]): Card[] {
  return cards.map((card) => (card.id === id ? { ...card, lane } : card));
}

export function laneCount(cards: Card[], lane: Card["lane"]): number {
  return cards.filter((card) => card.lane === lane).length;
}

export function boardChecksum(cards: Card[]): number {
  return cards.reduce((sum, card) => sum + card.title.length + card.lane.length, 0);
}
