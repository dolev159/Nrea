import { canUnlockGate, growPlot, harvestScore } from "./rules.js";

declare const Phaser: {
  Game: new (config: unknown) => unknown;
  AUTO: number;
  Scene: new (key: string) => unknown;
};

class GardenScene {
  plots = [0, 0, 0];
  add!: { text: (x: number, y: number, value: string, style: unknown) => { setText: (value: string) => void } };
  input!: { on: (event: string, handler: () => void) => void };
  label: { setText: (value: string) => void } | null = null;

  create(): void {
    this.label = this.add.text(16, 16, "Orbit Garden", { color: "#d9f99d", fontSize: "20px" });
    this.input.on("pointerdown", () => this.tend());
    this.tend();
  }

  tend(): void {
    this.plots = this.plots.map((value, index) => growPlot(4 + index, 3 + value % 3));
    const score = harvestScore(this.plots);
    const gate = canUnlockGate(score) ? "open" : "locked";
    this.label?.setText(`Orbit Garden score=${score} gate=${gate}`);
  }
}

export function boot(): unknown {
  return new Phaser.Game({
    type: Phaser.AUTO,
    width: 640,
    height: 360,
    backgroundColor: "#102016",
    scene: GardenScene,
  });
}

boot();
