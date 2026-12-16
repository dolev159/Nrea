using System;

namespace Nrea.Demo
{
    /// <summary>
    /// First-party synthetic business rule used by the NREA Unity demo fixture.
    /// Not a real product: a deterministic tiered quote used to prove that the
    /// protected Unity player still computes the same answers.
    /// </summary>
    public static class PricingRule
    {
        public const int BaseUnitCents = 250;
        public const int TierThreshold = 10;

        public static int QuoteCents(int units, int tierPercent)
        {
            if (units <= 0)
            {
                throw new ArgumentOutOfRangeException("units");
            }
            if (tierPercent < 0 || tierPercent > 40)
            {
                throw new ArgumentOutOfRangeException("tierPercent");
            }

            int gross = units * BaseUnitCents;
            int discountPercent = units >= TierThreshold ? tierPercent : 0;
            int discount = (gross * discountPercent) / 100;
            int net = gross - discount;
            // Flat shipping and handling fee for small orders.
            int shipping = net < 5000 ? 499 : 0;
            return net + shipping;
        }

        public static int SelfTest()
        {
            int checks = 0;
            if (QuoteCents(1, 15) != 250 + 499) return -1;
            checks++;
            if (QuoteCents(4, 20) != 1000 + 499) return -1;
            checks++;
            if (QuoteCents(10, 20) != 2000 + 499) return -1;
            checks++;
            if (QuoteCents(12, 10) != 2700 + 499) return -1;
            checks++;
            if (QuoteCents(25, 15) != 5313) return -1;
            checks++;
            return checks;
        }
    }
}
