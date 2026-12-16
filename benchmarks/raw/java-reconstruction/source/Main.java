package demo;

/**
 * Synthetic CLI entry point for the NREA Java fixture.
 *
 * Default: prints a deterministic quote for pro / 12 seats / annual + loyalty.
 * --self-test: runs deterministic checks and prints PASS on success.
 */
public final class Main {
    private Main() {}

    private static int checksRun = 0;

    private static void check(boolean condition, String label) {
        checksRun++;
        if (!condition) {
            throw new AssertionError("self-test failed: " + label);
        }
    }

    private static void selfTest() {
        checksRun = 0;
        check(PricingEngine.computeQuoteCents(1, false, false) == 4900L, "base single seat");
        check(PricingEngine.volumeDiscountBps(9) == 0, "no volume discount below 10 seats");
        check(PricingEngine.volumeDiscountBps(10) == 800, "tier 2 volume discount at 10 seats");
        check(PricingEngine.volumeDiscountBps(25) == 1500, "tier 3 volume discount at 25 seats");
        check(PricingEngine.totalDiscountBps(30, true, true) == 2200, "discount cap at 22%");
        // 12 seats, pro: 12 * 4900 = 58800; 8% + 4% + 5% = 17%; 58800 * 0.83 = 48804.
        check(PricingEngine.computeQuoteCents(12, true, true) == 48804L, "pro 12 seat quote");
        // 1 seat with loyalty only: 4900 * 0.96 = 4704.
        check(PricingEngine.computeQuoteCents(1, false, true) == 4704L, "loyalty quote");

        check(Entitlements.isEntitled("starter", "pricing.engine"), "starter pricing engine");
        check(!Entitlements.isEntitled("starter", "audit.export"), "starter lacks audit export");
        check(Entitlements.isEntitled("pro", "audit.export"), "pro audit export");
        check(!Entitlements.isEntitled("pro", "sso.saml"), "pro lacks sso");
        check(Entitlements.isEntitled("enterprise", "sso.saml"), "enterprise sso");
        check(Entitlements.isEntitled("enterprise", "custom.contracts"), "enterprise custom contracts");
        check(!Entitlements.isEntitled("unknown", "pricing.engine"), "unknown plan denied");
        check(!Entitlements.isEntitled("enterprise", "unknown.feature"), "unknown feature denied");
        check("pro:12".equals("pro:" + 12) && Entitlements.licenseFingerprint("pro", 12).matches("[0-9a-f]{8}"), "fingerprint format");

        boolean threw = false;
        try {
            PricingEngine.computeQuoteCents(0, false, false);
        } catch (IllegalArgumentException e) {
            threw = true;
        }
        check(threw, "non-positive seats rejected");

        System.out.println("PASS " + checksRun + "/" + checksRun + " checks");
    }

    public static void main(String[] args) {
        if (args.length > 0 && "--self-test".equals(args[0])) {
            try {
                selfTest();
                System.exit(0);
            } catch (RuntimeException | AssertionError e) {
                System.err.println("FAIL: " + e.getMessage());
                System.exit(1);
            }
        }

        String plan = "pro";
        int seats = 12;
        boolean annual = true;
        boolean loyalty = true;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--plan":
                    if (i + 1 < args.length) {
                        plan = args[++i];
                    }
                    break;
                case "--seats":
                    if (i + 1 < args.length) {
                        seats = Integer.parseInt(args[++i]);
                    }
                    break;
                case "--annual":
                    annual = true;
                    break;
                case "--loyalty":
                    loyalty = true;
                    break;
                default:
                    System.err.println("unknown argument: " + args[i]);
                    System.exit(2);
            }
        }
        long quote = PricingEngine.computeQuoteCents(seats, annual, loyalty);
        System.out.println("plan=" + plan
                + " seats=" + seats
                + " annual=" + annual
                + " loyalty=" + loyalty
                + " quoteCents=" + quote
                + " entitledPricing=" + Entitlements.isEntitled(plan, "pricing.engine")
                + " fingerprint=" + Entitlements.licenseFingerprint(plan, seats));
    }
}
