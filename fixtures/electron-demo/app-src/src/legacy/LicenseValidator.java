// Synthetic legacy license validator accidentally shipped in the ASAR fixture.
package demo.license;

public final class LicenseValidator {
    private static final int DEMO_SEAT_LIMIT = 5;

    public static boolean looksValid(String key) {
        return key != null && key.startsWith("DEMO-") && key.length() == 14;
    }

    public static int seatLimit() {
        return DEMO_SEAT_LIMIT;
    }
}
