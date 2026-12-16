package demo;

import java.nio.charset.StandardCharsets;

/**
 * Synthetic entitlement model for the NREA Java fixture.
 */
public final class Entitlements {
    public static final int PLAN_STARTER = 0;
    public static final int PLAN_PRO = 1;
    public static final int PLAN_ENTERPRISE = 2;

    public static final int FEATURE_PRICING_ENGINE = 0;
    public static final int FEATURE_AUDIT_EXPORT = 1;
    public static final int FEATURE_SSO_SAML = 2;
    public static final int FEATURE_CUSTOM_CONTRACTS = 2;

    private Entitlements() {}

    public static int planRank(String plan) {
        if (plan == null) {
            return -1;
        }
        switch (plan.toLowerCase()) {
            case "starter":
                return PLAN_STARTER;
            case "pro":
                return PLAN_PRO;
            case "enterprise":
                return PLAN_ENTERPRISE;
            default:
                return -1;
        }
    }

    public static int featureRank(String feature) {
        if (feature == null) {
            return -1;
        }
        switch (feature.toLowerCase()) {
            case "pricing.engine":
                return FEATURE_PRICING_ENGINE;
            case "audit.export":
                return FEATURE_AUDIT_EXPORT;
            case "sso.saml":
                return FEATURE_SSO_SAML;
            case "custom.contracts":
                return FEATURE_CUSTOM_CONTRACTS;
            default:
                return -1;
        }
    }

    public static boolean isEntitled(String plan, String feature) {
        int p = planRank(plan);
        int f = featureRank(feature);
        return p >= 0 && f >= 0 && p >= f;
    }

    public static boolean isEntitled(int planRank, int featureRank) {
        return planRank >= 0 && featureRank >= 0 && planRank >= featureRank;
    }

    /** FNV-1a 32-bit over UTF-8 "plan:seats", printed as 8 lowercase hex digits. */
    public static String licenseFingerprint(String plan, int seats) {
        String input = plan.toLowerCase() + ":" + seats;
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        int hash = 0x811c9dc5;
        for (byte b : bytes) {
            hash ^= (b & 0xff);
            hash *= 0x01000193;
        }
        return String.format("%08x", hash);
    }
}
