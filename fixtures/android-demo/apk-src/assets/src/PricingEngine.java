// Synthetic Android-style source file for the NREA fixture (not real app code).
// Accidentally packaged under assets/src in the release APK to demonstrate source exposure.
package com.example.nreademo;

public final class PricingEngine {
    public static int computeTotal(int seats, int monthlyUsd) {
        if (seats <= 0 || monthlyUsd <= 0) {
            return 0;
        }
        int discountPercent = seats >= 25 ? 20 : 0;
        return (seats * monthlyUsd * (100 - discountPercent)) / 100;
    }
}
