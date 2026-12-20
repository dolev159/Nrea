package com.nrea.pocketgrove;

public final class GroveRules {
    private GroveRules() {}

    public static int harvest(int plots, int rain) {
        if (plots < 0 || rain < 0) {
            return 0;
        }
        return plots * 4 + rain;
    }

    public static boolean ready(int harvest) {
        return harvest >= 14;
    }
}
