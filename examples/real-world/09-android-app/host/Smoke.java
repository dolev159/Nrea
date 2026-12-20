public final class Smoke {
    public static void main(String[] args) {
        int harvest = com.nrea.pocketgrove.GroveRules.harvest(3, 2);
        if (harvest != 14 || !com.nrea.pocketgrove.GroveRules.ready(harvest)) {
            System.err.println("POCKET_GROVE_FAIL harvest=" + harvest);
            System.exit(1);
        }
        System.out.println("POCKET_GROVE_PASS harvest=" + harvest);
    }
}
