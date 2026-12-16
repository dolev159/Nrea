/*
 * NREA synthetic native fixture: proprietary seat-pricing and entitlement quote.
 *
 * This program is entirely synthetic and first-party. It contains no real
 * licensing secret, customer data, or network access. It exists so that NREA
 * can measure real native build-level hardening on a deterministic executable.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TIER_COUNT 4

static const char *const TIER_NAMES[TIER_COUNT] = {
    "starter",
    "team",
    "business",
    "enterprise",
};

static const long long TIER_BASE_CENTS[TIER_COUNT] = {
    2900LL,
    5400LL,
    8900LL,
    14900LL,
};

static const int ENTITLEMENT_SEAT_CEILING[TIER_COUNT] = {
    25,
    100,
    400,
    100000,
};

static const char LICENSE_SALT[] = "NREA-SYNTHETIC-LICENSE-SALT-V1";

typedef struct Quote {
    int seats;
    int tier;
    int annual;
    int loyalty;
    int entitled;
    int term_months;
    long long subtotal_cents;
    long long volume_discount_cents;
    long long annual_discount_cents;
    long long loyalty_discount_cents;
    long long total_cents;
    long long per_seat_cents;
    uint32_t fingerprint;
} Quote;

long long tier_base_price_cents(int tier) {
    if (tier < 0 || tier >= TIER_COUNT) {
        return -1;
    }
    return TIER_BASE_CENTS[tier];
}

int entitlement_seat_ceiling(int tier) {
    if (tier < 0 || tier >= TIER_COUNT) {
        return -1;
    }
    return ENTITLEMENT_SEAT_CEILING[tier];
}

uint32_t fnv1a_fingerprint(const char *data, size_t len) {
    uint32_t hash = 2166136261u;
    size_t i;
    for (i = 0; i < len; i++) {
        hash ^= (uint32_t)(unsigned char)data[i];
        hash *= 16777619u;
    }
    return hash;
}

long long apply_loyalty_discount(long long amount, int loyalty) {
    long long bps;
    if (loyalty < 0) {
        loyalty = 0;
    }
    if (loyalty > 5) {
        loyalty = 5;
    }
    bps = (long long)loyalty * 200LL;
    return (amount * bps + 5000LL) / 10000LL;
}

int verify_entitlement_token(int seats, int tier, int annual, int loyalty) {
    if (tier < 0 || tier >= TIER_COUNT) {
        return 0;
    }
    if (seats < 1 || seats > entitlement_seat_ceiling(tier)) {
        return 0;
    }
    if (annual != 0 && annual != 1) {
        return 0;
    }
    if (loyalty < 0 || loyalty > 5) {
        return 0;
    }
    return 1;
}

int compute_quote_breakdown(int seats, int tier, int annual, int loyalty, Quote *out) {
    long long subtotal;
    long long volume_bps;
    long long volume_discount;
    long long after_volume;
    long long annual_discount;
    long long after_annual;
    long long loyalty_discount;
    long long total;
    char payload[256];

    memset(out, 0, sizeof(*out));
    out->seats = seats;
    out->tier = tier;
    out->annual = annual;
    out->loyalty = loyalty;
    out->entitled = verify_entitlement_token(seats, tier, annual, loyalty);
    if (!out->entitled) {
        return 0;
    }

    out->term_months = annual ? 12 : 1;
    subtotal = (long long)seats * tier_base_price_cents(tier) * (long long)out->term_months;

    if (seats >= 200) {
        volume_bps = 1500LL;
    } else if (seats >= 50) {
        volume_bps = 1000LL;
    } else if (seats >= 10) {
        volume_bps = 500LL;
    } else {
        volume_bps = 0LL;
    }

    volume_discount = (subtotal * volume_bps + 5000LL) / 10000LL;
    after_volume = subtotal - volume_discount;

    annual_discount = annual ? (after_volume * 1500LL + 5000LL) / 10000LL : 0LL;
    after_annual = after_volume - annual_discount;

    loyalty_discount = apply_loyalty_discount(after_annual, loyalty);
    total = after_annual - loyalty_discount;

    out->subtotal_cents = subtotal;
    out->volume_discount_cents = volume_discount;
    out->annual_discount_cents = annual_discount;
    out->loyalty_discount_cents = loyalty_discount;
    out->total_cents = total;
    out->per_seat_cents = (total + (long long)seats - 1LL) / (long long)seats;

    snprintf(payload, sizeof(payload),
             "%s|seats=%d;tier=%s;annual=%d;loyalty=%d;total=%lld",
             LICENSE_SALT, seats, TIER_NAMES[tier], annual, loyalty, total);
    out->fingerprint = fnv1a_fingerprint(payload, strlen(payload));
    return 1;
}

int format_quote_json(const Quote *q, char *buf, size_t cap) {
    char local[512];
    int n;
    if (!q->entitled) {
        n = snprintf(local, sizeof(local),
                     "{\"seats\":%d,\"tier_index\":%d,\"annual\":%d,\"loyalty\":%d,"
                     "\"entitlement\":\"denied\",\"total_cents\":0,\"fingerprint\":null}",
                     q->seats, q->tier, q->annual, q->loyalty);
    } else {
        n = snprintf(local, sizeof(local),
                     "{\"seats\":%d,\"tier\":\"%s\",\"annual\":%d,\"loyalty\":%d,"
                     "\"term_months\":%d,\"subtotal_cents\":%lld,"
                     "\"volume_discount_cents\":%lld,\"annual_discount_cents\":%lld,"
                     "\"loyalty_discount_cents\":%lld,\"total_cents\":%lld,"
                     "\"per_seat_cents\":%lld,\"entitlement\":\"valid\","
                     "\"fingerprint\":\"%08x\"}",
                     q->seats, TIER_NAMES[q->tier], q->annual, q->loyalty,
                     q->term_months, q->subtotal_cents, q->volume_discount_cents,
                     q->annual_discount_cents, q->loyalty_discount_cents,
                     q->total_cents, q->per_seat_cents, (unsigned)q->fingerprint);
    }
    if (n < 0 || (size_t)n >= sizeof(local) || (size_t)n >= cap) {
        return -1;
    }
    memcpy(buf, local, (size_t)n + 1u);
    return n;
}

static int parse_int(const char *text, int *out) {
    char *end = NULL;
    long value;
    if (text == NULL || *text == '\0') {
        return 0;
    }
    value = strtol(text, &end, 10);
    if (end == text || *end != '\0' || value < -2147483647L || value > 2147483647L) {
        return 0;
    }
    *out = (int)value;
    return 1;
}

static int run_self_test(void) {
    struct {
        int seats;
        int tier;
        int annual;
        int loyalty;
        long long total;
        long long per_seat;
        const char *fingerprint;
    } vectors[] = {
        {5, 0, 0, 0, 14500LL, 2900LL, "987272f6"},
        {12, 1, 1, 2, 602796LL, 50233LL, "341db487"},
        {75, 2, 1, 3, 5759991LL, 76800LL, "223c7c2f"},
        {250, 3, 1, 5, 29066175LL, 116265LL, "b7a14a88"},
        {25, 0, 1, 5, 632272LL, 25291LL, "d463f868"},
    };
    int failures = 0;
    size_t i;
    for (i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        Quote q;
        char fp[16];
        int ok = compute_quote_breakdown(vectors[i].seats, vectors[i].tier,
                                         vectors[i].annual, vectors[i].loyalty, &q);
        snprintf(fp, sizeof(fp), "%08x", (unsigned)q.fingerprint);
        if (!ok || !q.entitled || q.total_cents != vectors[i].total ||
            q.per_seat_cents != vectors[i].per_seat || strcmp(fp, vectors[i].fingerprint) != 0) {
            fprintf(stderr, "self-test vector %zu failed\n", i);
            failures++;
        }
    }
    {
        Quote denied;
        Quote invalid_tier;
        Quote invalid_loyalty;
        char json_a[512];
        char json_b[512];
        Quote a;
        Quote b;
        if (compute_quote_breakdown(26, 0, 1, 0, &denied) != 0 || denied.entitled != 0) {
            fprintf(stderr, "self-test denied entitlement failed\n");
            failures++;
        }
        if (compute_quote_breakdown(5, 4, 0, 0, &invalid_tier) != 0 || invalid_tier.entitled != 0) {
            fprintf(stderr, "self-test invalid tier failed\n");
            failures++;
        }
        if (compute_quote_breakdown(5, 0, 0, 6, &invalid_loyalty) != 0 || invalid_loyalty.entitled != 0) {
            fprintf(stderr, "self-test invalid loyalty failed\n");
            failures++;
        }
        compute_quote_breakdown(12, 1, 1, 2, &a);
        compute_quote_breakdown(12, 1, 1, 2, &b);
        if (format_quote_json(&a, json_a, sizeof(json_a)) < 0 ||
            format_quote_json(&b, json_b, sizeof(json_b)) < 0 ||
            strcmp(json_a, json_b) != 0) {
            fprintf(stderr, "self-test determinism failed\n");
            failures++;
        }
        if (strcmp(json_a,
                   "{\"seats\":12,\"tier\":\"team\",\"annual\":1,\"loyalty\":2,"
                   "\"term_months\":12,\"subtotal_cents\":777600,"
                   "\"volume_discount_cents\":38880,\"annual_discount_cents\":110808,"
                   "\"loyalty_discount_cents\":25116,\"total_cents\":602796,"
                   "\"per_seat_cents\":50233,\"entitlement\":\"valid\","
                   "\"fingerprint\":\"341db487\"}") != 0) {
            fprintf(stderr, "self-test json format failed\n");
            failures++;
        }
    }
    if (failures != 0) {
        fprintf(stderr, "self-test FAILED (%d)\n", failures);
        return 1;
    }
    printf("self-test OK (5 vectors, 3 denial checks, determinism, json format)\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        return run_self_test();
    }
    if (argc == 6 && strcmp(argv[1], "--quote") == 0) {
        int seats, tier, annual, loyalty;
        Quote q;
        char out[512];
        if (!parse_int(argv[2], &seats) || !parse_int(argv[3], &tier) ||
            !parse_int(argv[4], &annual) || !parse_int(argv[5], &loyalty)) {
            fprintf(stderr, "usage: quote --quote <seats> <tier 0-3> <annual 0|1> <loyalty 0-5>\n");
            return 2;
        }
        compute_quote_breakdown(seats, tier, annual, loyalty, &q);
        if (format_quote_json(&q, out, sizeof(out)) < 0) {
            fprintf(stderr, "quote formatting failed\n");
            return 2;
        }
        printf("%s\n", out);
        return 0;
    }
    fprintf(stderr, "usage: quote --self-test | quote --quote <seats> <tier> <annual> <loyalty>\n");
    return 2;
}
