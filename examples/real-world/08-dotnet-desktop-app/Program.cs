namespace QuoteDesk;

public static class QuoteEngine
{
    public static int Quote(int seats, bool member)
    {
        var unit = member ? 180 : 220;
        var discount = seats >= 10 ? 15 : 0;
        return seats * unit * (100 - discount) / 100;
    }
}

public static class Program
{
    public static int Main(string[] args)
    {
        var total = QuoteEngine.Quote(12, true);
        if (args.Contains("--self-test"))
        {
            if (total != 1836)
            {
                Console.Error.WriteLine($"QUOTE_DESK_FAIL total={total}");
                return 1;
            }
            Console.WriteLine($"QUOTE_DESK_PASS total={total}");
            return 0;
        }
        Console.WriteLine($"quote-desk total={total}");
        return 0;
    }
}
