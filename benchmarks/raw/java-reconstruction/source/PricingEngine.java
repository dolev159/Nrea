package demo;

/**
 * Synthetic pricing rules for the NREA Java fixture.
 *
 * Everything in this file is invented demo content. No real customer data,
 * credentials, or proprietary business rules are present.
 */
public final class PricingEngine {
    public static final long BASE_SEAT_PRICE_CENTS = 4900L;
    public static final int VOLUME_TIER_2_SEATS = 10;
    public static final int VOLUME_TIER_3_SEATS = 25;
    public static final int VOLUME_TIER_2_BPS = 800; // 8%
    public static final int VOLUME_TIER_3_BPS = 1500; // 15%
    public static final int LOYALTY_BPS = 400; // 4%
    public static final int ANNUAL_BPS = 500; // 5%
    public static final int MAX_DISCOUNT_BPS = 2200; // 22%

    private PricingEngine() {}

    public static int volumeDiscountBps(int seats) {
        if (seats >= VOLUME_TIER_3_SEATS) {
            return VOLUME_TIER_3_BPS;
        }
        if (seats >= VOLUME_TIER_2_SEATS) {
            return VOLUME_TIER_2_BPS;
        }
        return 0;
    }

    public static int totalDiscountBps(int seats, boolean annual, boolean loyalty) {
        if (seats <= 0) {
            throw new IllegalArgumentException("seats must be positive");
        }
        int discount = volumeDiscountBps(seats);
        if (loyalty) {
            discount += LOYALTY_BPS;
        }
        if (annual) {
            discount += ANNUAL_BPS;
        }
        return Math.min(discount, MAX_DISCOUNT_BPS);
    }

    public static long computeQuoteCents(int seats, boolean annual, boolean loyalty) {
        if (seats <= 0) {
            throw new IllegalArgumentException("seats must be positive");
        }
        long gross = BASE_SEAT_PRICE_CENTS * seats;
        int discountBps = totalDiscountBps(seats, annual, loyalty);
        long net = gross * (10_000L - discountBps);
        // Round half away from zero to whole cents (all values are non-negative here).
        return (net + 5_000L) / 10_000L;
    }
}
