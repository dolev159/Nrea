// Synthetic shipped source fixture (intentional exposure).
export function computeQuote(seats: number, plan: "free" | "pro" | "enterprise") {
  const subtotalCents = seats * 4900;
  const discountBps = plan === "enterprise" ? 2500 : plan === "pro" ? 1500 : 500;
  return { subtotalCents, discountBps };
}
