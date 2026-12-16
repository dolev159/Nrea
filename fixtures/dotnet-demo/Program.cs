using System.Text;

namespace Nrea.Demo;

/// <summary>
/// Synthetic demo application for the NREA pipeline.
/// Everything in this project is fake test data: the pricing rule, the
/// entitlement map and the "exposed" notes/config files are invented for
/// this fixture and are not real intellectual property or real secrets.
/// </summary>
public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--self-test")
        {
            return SelfTest.Run();
        }

        if (args.Length > 0 && args[0] is "--help" or "-h")
        {
            Console.WriteLine("Usage: Nrea.Demo [--self-test] [--plan <starter|pro|enterprise>] [--seats <n>] [--annual] [--loyalty]");
            return 0;
        }

        string plan = GetOption(args, "--plan") ?? "pro";
        int seats = int.TryParse(GetOption(args, "--seats"), out int s) ? s : 12;
        bool annual = HasFlag(args, "--annual");
        bool loyalty = HasFlag(args, "--loyalty");

        Quote quote = PricingEngine.ComputeQuote(seats, plan, annual, loyalty);
        string fingerprint = Entitlements.Fingerprint(plan, seats);

        Console.WriteLine("Nrea.Demo synthetic quote");
        Console.WriteLine($"plan={plan} seats={seats} annual={annual} loyalty={loyalty}");
        Console.WriteLine($"subtotal_cents={quote.SubtotalCents}");
        Console.WriteLine($"discount_rate_bps={quote.DiscountRateBps}");
        Console.WriteLine($"discount_cents={quote.DiscountCents}");
        Console.WriteLine($"total_cents={quote.TotalCents}");
        Console.WriteLine($"entitlement.sso.saml={Entitlements.Has(plan, "sso.saml")}");
        Console.WriteLine($"entitlement.audit.export={Entitlements.Has(plan, "audit.export")}");
        Console.WriteLine($"fingerprint={fingerprint}");
        return 0;
    }

    private static string? GetOption(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == name)
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static bool HasFlag(string[] args, string name) => Array.IndexOf(args, name) >= 0;
}

public readonly record struct Quote(int SubtotalCents, int DiscountRateBps, int DiscountCents, int TotalCents);

/// <summary>
/// Synthetic proprietary pricing rule (invented for this demo):
///   subtotal = seats * 4900 cents
///   volume discount: 15% at 25+ seats, 8% at 10+ seats, else 0
///   loyalty bonus: 4%, annual bonus: 5%
///   total discount is capped at 22% and rounded half-away-from-zero.
/// </summary>
public static class PricingEngine
{
    public const int BaseSeatPriceCents = 4900;
    public const int VolumeTierTwoThreshold = 10;
    public const int VolumeTierThreeThreshold = 25;
    public const int VolumeTierTwoBps = 800;
    public const int VolumeTierThreeBps = 1500;
    public const int LoyaltyBonusBps = 400;
    public const int AnnualBonusBps = 500;
    public const int MaxDiscountBps = 2200;

    public static Quote ComputeQuote(int seats, string plan, bool annual, bool loyalty)
    {
        if (seats < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(seats), "seats must be at least 1");
        }

        int subtotal = seats * BaseSeatPriceCents;
        int rateBps = VolumeRateBps(seats);
        if (loyalty)
        {
            rateBps += LoyaltyBonusBps;
        }

        if (annual)
        {
            rateBps += AnnualBonusBps;
        }

        rateBps = Math.Min(rateBps, MaxDiscountBps);

        // Integer cents, rounded half away from zero.
        int discount = (int)Math.Round(subtotal * (rateBps / 10000m), 0, MidpointRounding.AwayFromZero);
        int total = subtotal - discount;
        return new Quote(subtotal, rateBps, discount, total);
    }

    public static int VolumeRateBps(int seats)
    {
        if (seats >= VolumeTierThreeThreshold)
        {
            return VolumeTierThreeBps;
        }

        if (seats >= VolumeTierTwoThreshold)
        {
            return VolumeTierTwoBps;
        }

        return 0;
    }
}

/// <summary>
/// Synthetic entitlement check: plans map to a rank, features require a minimum rank.
/// </summary>
public static class Entitlements
{
    private static readonly Dictionary<string, int> PlanRanks = new(StringComparer.Ordinal)
    {
        ["starter"] = 0,
        ["pro"] = 1,
        ["enterprise"] = 2,
    };

    private static readonly Dictionary<string, int> FeatureRanks = new(StringComparer.Ordinal)
    {
        ["pricing.engine"] = 0,
        ["audit.export"] = 1,
        ["sso.saml"] = 2,
        ["custom.contracts"] = 2,
    };

    public static bool Has(string plan, string feature)
    {
        return PlanRanks.TryGetValue(plan, out int planRank)
            && FeatureRanks.TryGetValue(feature, out int featureRank)
            && planRank >= featureRank;
    }

    /// <summary>Deterministic FNV-1a 32-bit license fingerprint over "plan:seats".</summary>
    public static string Fingerprint(string plan, int seats)
    {
        byte[] data = Encoding.UTF8.GetBytes($"{plan}:{seats}");
        uint hash = 2166136261;
        foreach (byte b in data)
        {
            hash ^= b;
            hash *= 16777619;
        }

        return hash.ToString("x8");
    }
}

public static class SelfTest
{
    private static int _failures;

    public static int Run()
    {
        _failures = 0;

        // Default demo quote: 12 seats, pro, annual + loyalty.
        CheckQuote("default pro annual loyalty", PricingEngine.ComputeQuote(12, "pro", true, true), 58800, 1700, 9996, 48804);

        // Volume tier 2 only (10 seats, no bonuses).
        CheckQuote("tier2 no bonuses", PricingEngine.ComputeQuote(10, "starter", false, false), 49000, 800, 3920, 45080);

        // Volume tier 3 capped at 22% (30 seats, annual + loyalty => 24% raw).
        CheckQuote("tier3 capped", PricingEngine.ComputeQuote(30, "enterprise", true, true), 147000, 2200, 32340, 114660);

        // Below tier 2, no bonuses.
        CheckQuote("small seat count", PricingEngine.ComputeQuote(3, "pro", false, false), 14700, 0, 0, 14700);

        // Entitlements.
        Check("starter pricing.engine", Entitlements.Has("starter", "pricing.engine"), true);
        Check("starter audit.export", Entitlements.Has("starter", "audit.export"), false);
        Check("pro audit.export", Entitlements.Has("pro", "audit.export"), true);
        Check("pro sso.saml", Entitlements.Has("pro", "sso.saml"), false);
        Check("enterprise sso.saml", Entitlements.Has("enterprise", "sso.saml"), true);
        Check("unknown feature", Entitlements.Has("enterprise", "does.not.exist"), false);
        Check("unknown plan", Entitlements.Has("platinum", "pricing.engine"), false);

        // Deterministic license fingerprint.
        Check("fingerprint pro:12", Entitlements.Fingerprint("pro", 12), "3bb3b825");

        if (_failures == 0)
        {
            Console.WriteLine("self-test: PASS (24 checks)");
            return 0;
        }

        Console.WriteLine($"self-test: FAIL ({_failures} failing checks)");
        return 1;
    }

    private static void CheckQuote(string name, Quote actual, int subtotal, int rateBps, int discount, int total)
    {
        Check($"{name} subtotal", actual.SubtotalCents, subtotal);
        Check($"{name} rate", actual.DiscountRateBps, rateBps);
        Check($"{name} discount", actual.DiscountCents, discount);
        Check($"{name} total", actual.TotalCents, total);
    }

    private static void Check<T>(string name, T actual, T expected)
    {
        if (!EqualityComparer<T>.Default.Equals(actual, expected))
        {
            _failures++;
            Console.WriteLine($"FAIL {name}: expected {expected}, got {actual}");
        }
    }
}
