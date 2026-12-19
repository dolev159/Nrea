fn quote(lanterns: i32) -> i32 { lanterns * 250 }
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--self-test") {
        assert_eq!(quote(4), 1000);
        println!("PASS");
        return;
    }
    println!("lantern-cli quote={}", quote(4));
}
