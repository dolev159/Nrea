package ledger;

public final class LedgerBee {
    private LedgerBee() {}

    public static int balance(int credits, int debits) {
        return credits - debits;
    }

    public static boolean solvent(int credits, int debits) {
        return balance(credits, debits) >= 0;
    }

    public static void main(String[] args) {
        int value = balance(120, 45);
        boolean selfTest = false;
        for (String arg : args) {
            if ("--self-test".equals(arg)) {
                selfTest = true;
            }
        }
        if (selfTest) {
            if (value != 75 || !solvent(120, 45) || solvent(10, 11)) {
                System.err.println("LEDGER_BEE_FAIL balance=" + value);
                System.exit(1);
            }
            System.out.println("LEDGER_BEE_PASS balance=" + value);
            return;
        }
        System.out.println("ledger-bee balance=" + value);
    }
}
