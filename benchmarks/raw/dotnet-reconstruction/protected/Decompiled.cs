using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Text;

[assembly: CompilationRelaxations(8)]
[assembly: RuntimeCompatibility(WrapNonExceptionThrows = true)]
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
[assembly: TargetFramework(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
[assembly: AssemblyCompany("Nrea.Demo")]
[assembly: AssemblyConfiguration("Release")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: AssemblyInformationalVersion("1.0.0+be39afe0e21b7a3e3e197ae5286387e65c250a8b")]
[assembly: AssemblyProduct("Nrea.Demo")]
[assembly: AssemblyTitle("Nrea.Demo")]
[assembly: AssemblyVersion("1.0.0.0")]
[module: RefSafetyRules(11)]
namespace Nrea.Demo;

public static class Program
{
	public static int Main(string[] args)
	{
		if (args.Length != 0 && args[0] == "--self-test")
		{
			return SelfTest.Run();
		}
		bool flag = args.Length != 0;
		bool flag2 = flag;
		if (flag2)
		{
			string text = args[0];
			bool flag3 = ((text == "--help" || text == "-h") ? true : false);
			flag2 = flag3;
		}
		if (flag2)
		{
			Console.WriteLine("Usage: Nrea.Demo [--self-test] [--plan <starter|pro|enterprise>] [--seats <n>] [--annual] [--loyalty]");
			return 0;
		}
		string text2 = GetOption(args, "--plan") ?? "pro";
		int num = (int.TryParse(GetOption(args, "--seats"), out var result) ? result : 12);
		bool flag4 = HasFlag(args, "--annual");
		bool flag5 = HasFlag(args, "--loyalty");
		Quote quote = PricingEngine.ComputeQuote(num, text2, flag4, flag5);
		string text3 = Entitlements.Fingerprint(text2, num);
		Console.WriteLine("Nrea.Demo synthetic quote");
		Console.WriteLine($"plan={text2} seats={num} annual={flag4} loyalty={flag5}");
		Console.WriteLine($"subtotal_cents={quote.SubtotalCents}");
		Console.WriteLine($"discount_rate_bps={quote.DiscountRateBps}");
		Console.WriteLine($"discount_cents={quote.DiscountCents}");
		Console.WriteLine($"total_cents={quote.TotalCents}");
		Console.WriteLine($"entitlement.sso.saml={Entitlements.Has(text2, "sso.saml")}");
		Console.WriteLine($"entitlement.audit.export={Entitlements.Has(text2, "audit.export")}");
		Console.WriteLine("fingerprint=" + text3);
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

	private static bool HasFlag(string[] args, string name)
	{
		return Array.IndexOf(args, name) >= 0;
	}
}
public readonly record struct Quote(int SubtotalCents, int DiscountRateBps, int DiscountCents, int TotalCents);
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
			throw new ArgumentOutOfRangeException("seats", "seats must be at least 1");
		}
		int num = seats * 4900;
		int num2 = VolumeRateBps(seats);
		if (loyalty)
		{
			num2 += 400;
		}
		if (annual)
		{
			num2 += 500;
		}
		num2 = Math.Min(num2, 2200);
		int num3 = (int)Math.Round((decimal)num * ((decimal)num2 / 10000m), 0, MidpointRounding.AwayFromZero);
		int totalCents = num - num3;
		return new Quote(num, num2, num3, totalCents);
	}

	public static int VolumeRateBps(int seats)
	{
		if (seats >= 25)
		{
			return 1500;
		}
		if (seats >= 10)
		{
			return 800;
		}
		return 0;
	}
}
public static class Entitlements
{
	private static readonly Dictionary<string, int> PlanRanks = new Dictionary<string, int>(StringComparer.Ordinal)
	{
		["starter"] = 0,
		["pro"] = 1,
		["enterprise"] = 2
	};

	private static readonly Dictionary<string, int> FeatureRanks = new Dictionary<string, int>(StringComparer.Ordinal)
	{
		["pricing.engine"] = 0,
		["audit.export"] = 1,
		["sso.saml"] = 2,
		["custom.contracts"] = 2
	};

	public static bool Has(string plan, string feature)
	{
		if (PlanRanks.TryGetValue(plan, out var value) && FeatureRanks.TryGetValue(feature, out var value2))
		{
			return value >= value2;
		}
		return false;
	}

	public static string Fingerprint(string plan, int seats)
	{
		byte[] bytes = Encoding.UTF8.GetBytes($"{plan}:{seats}");
		uint num = 2166136261u;
		byte[] array = bytes;
		foreach (byte b in array)
		{
			num ^= b;
			num *= 16777619;
		}
		return num.ToString("x8");
	}
}
public static class SelfTest
{
	private static int _failures;

	public static int Run()
	{
		_failures = 0;
		CheckQuote("default pro annual loyalty", PricingEngine.ComputeQuote(12, "pro", annual: true, loyalty: true), 58800, 1700, 9996, 48804);
		CheckQuote("tier2 no bonuses", PricingEngine.ComputeQuote(10, "starter", annual: false, loyalty: false), 49000, 800, 3920, 45080);
		CheckQuote("tier3 capped", PricingEngine.ComputeQuote(30, "enterprise", annual: true, loyalty: true), 147000, 2200, 32340, 114660);
		CheckQuote("small seat count", PricingEngine.ComputeQuote(3, "pro", annual: false, loyalty: false), 14700, 0, 0, 14700);
		Check("starter pricing.engine", Entitlements.Has("starter", "pricing.engine"), expected: true);
		Check("starter audit.export", Entitlements.Has("starter", "audit.export"), expected: false);
		Check("pro audit.export", Entitlements.Has("pro", "audit.export"), expected: true);
		Check("pro sso.saml", Entitlements.Has("pro", "sso.saml"), expected: false);
		Check("enterprise sso.saml", Entitlements.Has("enterprise", "sso.saml"), expected: true);
		Check("unknown feature", Entitlements.Has("enterprise", "does.not.exist"), expected: false);
		Check("unknown plan", Entitlements.Has("platinum", "pricing.engine"), expected: false);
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
		Check(name + " subtotal", actual.SubtotalCents, subtotal);
		Check(name + " rate", actual.DiscountRateBps, rateBps);
		Check(name + " discount", actual.DiscountCents, discount);
		Check(name + " total", actual.TotalCents, total);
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
