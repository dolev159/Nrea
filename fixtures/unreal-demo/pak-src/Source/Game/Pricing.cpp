// Synthetic Unreal-style source file for the NREA fixture (not real game code).
// Accidentally packed into the release .pak to demonstrate source exposure.
#include "Pricing.h"

int32 UDemoPricing::ComputeTotal(int32 Seats, int32 MonthlyUsd)
{
    if (Seats <= 0 || MonthlyUsd <= 0)
    {
        return 0;
    }
    const int32 DiscountPercent = Seats >= 25 ? 20 : 0;
    return (Seats * MonthlyUsd * (100 - DiscountPercent)) / 100;
}
