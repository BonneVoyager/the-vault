//! Timing probe of the search (security review 2026-12-23 M-14, Appendix A.2). Ignored:
//! it prints timings and asserts nothing about them. Run it optimised:
//!
//! `cargo test -p vault-core --release --test search_probe -- --ignored --nocapture`

use std::time::Instant;

use vault_core::search::{Query, SearchIndex, search};
use vault_core::{Field, FieldKind, Item, KdfParams, SecretString, UnlockedVault, Uuid};

fn vault(n: usize, title: &dyn Fn(usize) -> String, note: &str) -> UnlockedVault {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&SecretString::new("pw".into()), KdfParams::for_tests(), dev);
    for i in 0..n {
        let mut it = Item::new(title(i), dev, 1);
        it.fields.push(Field::new(
            "notes",
            FieldKind::Notes,
            SecretString::new(note.to_owned()),
            1,
        ));
        v.try_insert(it, 1).unwrap();
    }
    v
}

fn q(text: &str) -> Query<'_> {
    Query {
        text,
        tag: None,
        favorites_only: false,
    }
}

fn bench(label: &str, n: usize, title: &dyn Fn(usize) -> String, note: &str) {
    let v = vault(n, title, note);
    let size = note.len();
    for text in ["", "x", "xy"] {
        let t = Instant::now();
        let hits = search(&v, &q(text)).len();
        println!(
            "one-shot search  {label}: items={n} note={size}B query={text:?} hits={hits} took {:?}",
            t.elapsed()
        );
    }
    let t = Instant::now();
    let mut index = SearchIndex::build(&v);
    println!("index build      {label}: took {:?}", t.elapsed());
    for (round, text) in ["", "x", "xy", "x", "xy"].into_iter().enumerate() {
        let t = Instant::now();
        let hits = index.search(&v, &q(text)).len();
        println!(
            "index search     {label}: query={text:?} hits={hits} took {:?}{}",
            t.elapsed(),
            if round == 1 {
                " (first past the titles: folds the rest once)"
            } else {
                ""
            }
        );
    }
    let t = Instant::now();
    let folded = index.update(&v);
    println!(
        "index update     {label}: unchanged vault, {folded} folded, took {:?}",
        t.elapsed()
    );
}

#[test]
#[ignore = "timing probe; run in release with --ignored --nocapture"]
fn search_timings() {
    let plain = |i: usize| format!("item {i}");
    bench(
        "ordinary",
        5000,
        &plain,
        &"lorem ipsum dolor sit amet ".repeat(160),
    );
    bench("hostile ascii notes", 1000, &plain, &"a".repeat(60 * 1024));
    bench(
        "hostile sigma notes",
        1000,
        &plain,
        &"\u{3a3}".repeat(30 * 1024),
    );
    let long = |i: usize| format!("{}{i}", "\u{3a3}".repeat(30 * 1024));
    bench("hostile sigma titles", 1000, &long, "n");
}
