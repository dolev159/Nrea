export function growPlot(sun: number, water: number): number {
  const clampedSun = Math.max(0, Math.min(10, sun));
  const clampedWater = Math.max(0, Math.min(10, water));
  return clampedSun * 3 + clampedWater * 2;
}

export function harvestScore(plots: number[]): number {
  return plots.reduce((sum, value) => sum + value, 0);
}

export function canUnlockGate(score: number): boolean {
  return score >= 40;
}
