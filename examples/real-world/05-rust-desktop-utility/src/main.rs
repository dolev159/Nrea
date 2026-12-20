//! Folio Index: a small desktop CLI that counts tokens in a note.

use std::collections::BTreeMap;

fn tokenize(text: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for raw in text.split(|ch: char| !ch.is_ascii_alphanumeric()) {
        if raw.is_empty() {
            continue;
        }
        *counts.entry(raw.to_ascii_lowercase()).or_insert(0) += 1;
    }
    counts
}

fn checksum(counts: &BTreeMap<String, usize>) -> usize {
    counts.iter().map(|(word, count)| word.len() * count).sum()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sample = "Reed notes: harbor harbor lantern, folio folio folio.";
    let counts = tokenize(sample);
    if args.iter().any(|arg| arg == "--self-test") {
        if counts.get("folio") != Some(&3) || counts.get("harbor") != Some(&2) {
            eprintln!("FOLIO_INDEX_FAIL");
            std::process::exit(1);
        }
        println!("FOLIO_INDEX_PASS checksum={}", checksum(&counts));
        return;
    }
    for (word, count) in counts {
        println!("{word}\t{count}");
    }
}
