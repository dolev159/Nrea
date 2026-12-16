// Synthetic TypeScript source shipped by the insecure NREA Tauri fixture.
// Client-side pricing logic is intentionally present to show why authoritative
// entitlement decisions and secrets belong on a trusted server.
export interface DemoState {
  tier: "free" | "pro";
}

export function calculateDemoTotal(subtotal: number, isMember: boolean): number {
  const discount = isMember ? Math.round(subtotal * 0.15) : 0;
  return subtotal - discount;
}
