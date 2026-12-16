/* First-party synthetic native program for NREA native binary auditing.
 * No customer data, credentials, network code, or personal paths. */
#include <stdio.h>
#include <string.h>

static const long TIER_BASE_CENTS[4] = {4900, 7900, 11900, 19900};

static long quote_total_cents(int seats, int tier, int annual, int loyalty) {
    if (seats <= 0 || tier < 0 || tier > 3 || loyalty < 0 || loyalty > 5) {
        return -1;
    }
    long subtotal = TIER_BASE_CENTS[tier] * (long)seats;
    long discount = 0;
    if (seats >= 10) {
        discount += subtotal * 8 / 100;
    }
    if (seats >= 25) {
        discount += subtotal * 7 / 100;
    }
    if (annual) {
        discount += subtotal * 5 / 100;
    }
    discount += subtotal * (long)loyalty / 100;
    return subtotal - discount;
}

static int check(int ok, const char *name) {
    if (!ok) {
        printf("FAIL %s\n", name);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--self-test") == 0) {
        int fails = 0;
        fails += check(quote_total_cents(1, 0, 0, 0) == 4900, "single starter seat");
        fails += check(quote_total_cents(10, 1, 0, 0) == 10 * 7900 - (10 * 7900 * 8 / 100),
                       "volume discount at 10 seats");
        fails += check(quote_total_cents(25, 2, 1, 3) == 229075,
                       "combined volume annual loyalty discounts");
        fails += check(quote_total_cents(0, 0, 0, 0) == -1, "invalid seats rejected");
        fails += check(quote_total_cents(5, 4, 0, 0) == -1, "invalid tier rejected");
        printf("PASS %d/5 checks\n", 5 - fails);
        return fails ? 1 : 0;
    }
    printf("native-audit-demo total=%ld\n", quote_total_cents(10, 1, 0, 0));
    return 0;
}
