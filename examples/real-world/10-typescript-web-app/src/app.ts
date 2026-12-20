import { boardChecksum, laneCount, moveCard, type Card } from "./board";

export function seedBoard(): Card[] {
  return [
    { id: "c1", title: "Chart", lane: "todo" },
    { id: "c2", title: "Sounding", lane: "doing" },
    { id: "c3", title: "Beacon", lane: "todo" },
  ];
}

export function smoke(): string {
  let cards = seedBoard();
  cards = moveCard(cards, "c1", "done");
  const done = laneCount(cards, "done");
  const checksum = boardChecksum(cards);
  if (done !== 1 || checksum !== 32) {
    throw new Error(`ATLAS_BOARD_FAIL done=${done} checksum=${checksum}`);
  }
  return `ATLAS_BOARD_PASS checksum=${checksum}`;
}

declare const require: { main?: unknown };
declare const module: unknown;

if (typeof require !== "undefined" && require.main === module) {
  console.log(smoke());
}
