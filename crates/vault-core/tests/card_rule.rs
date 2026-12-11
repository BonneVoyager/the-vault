//! The card rule (05 §2.3, security scan 2026-12-05 finding 29): `Item::is_card`,
//! `Item::is_card_number` and the tag comparison they use. The single truth table; the app and
//! the CLI keep one small agreement test each.

use vault_core::item::tag_matches;
use vault_core::{Field, FieldKind, Item, SecretString, Uuid};

/// Every kind (`Other` is an unknown kind from a newer build).
const KINDS: [(FieldKind, Option<&str>); 11] = [
    (FieldKind::Text, None),
    (FieldKind::Password, None),
    (FieldKind::Pin, None),
    (FieldKind::Totp, None),
    (FieldKind::Url, None),
    (FieldKind::Notes, None),
    (FieldKind::Email, None),
    (FieldKind::Date, None),
    (FieldKind::MonthYear, None),
    (FieldKind::Section, None),
    (FieldKind::Other, Some("x-future")),
];

#[test]
fn card_number_rule_truth_table() {
    for card in ["tag", "legacy", "neither"] {
        let mut item = Item::new("V", Uuid::new_v4(), 1);
        match card {
            "tag" => item.tags.push("Card".into()),
            "legacy" => item.extras.push(("kind".into(), "card".into())),
            _ => {}
        }
        assert_eq!(item.is_card(), card != "neither", "{card}");
        for (kind, raw) in KINDS {
            for name in ["number", "Number", "other"] {
                let mut f = Field::new(name, kind, SecretString::new("1234".into()), 1);
                f.kind_raw = raw.map(str::to_owned);
                let expected = card != "neither"
                    && !kind.is_sensitive()
                    && kind != FieldKind::Section
                    && name.eq_ignore_ascii_case("number");
                assert_eq!(item.is_card_number(&f), expected, "{card} {kind:?} {name}");
            }
        }
    }
}

#[test]
fn card_detection_details() {
    let mut item = Item::new("V", Uuid::new_v4(), 1);
    item.tags.push(" CARD ".into());
    assert!(item.is_card(), "trimmed, any case");
    item.tags = vec!["cards".into()];
    assert!(!item.is_card());
    // Only the `kind` key counts, with a text value, any case.
    let mut old = Item::new("V", Uuid::new_v4(), 1);
    old.extras.push(("kind".into(), " Card ".into()));
    assert!(old.is_card());
    let mut other = Item::new("V", Uuid::new_v4(), 1);
    other.extras.push(("type".into(), "card".into()));
    other.extras.push(("kind".into(), 5.into()));
    assert!(!other.is_card());
}

/// The whole-string rule `tag_matches` must agree with.
fn old_tag_matches(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// The final-sigma rule (review of wave A follow-ups): "ΟΔΟΣ" lower-cases to "οδος".
#[test]
fn tags_match_with_a_final_sigma() {
    assert!(tag_matches("ΟΔΟΣ", "οδος"));
    assert!(tag_matches(" οδος ", "ΟΔΟΣ"));
    assert!(!tag_matches("ΟΔΟΣ", "οδοσ"));
    assert!(tag_matches("Card", "card") && !tag_matches("card", "cards"));
}

/// Agrees with the whole-string rule on a pseudo-random mix of ASCII, Greek (final
/// sigma included), Turkish dotted I, Kelvin sign, German sharp s and spaces.
#[test]
fn tag_matching_agrees_with_the_whole_string_rule() {
    let pieces = [
        "a", "A", "Σ", "σ", "ς", "Ο", "ο", "İ", "i", "\u{212a}", "k", "K", "ß", "SS", " ", "x",
    ];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let word = |next: &mut dyn FnMut() -> u64| -> String {
        let n = next() % 5;
        (0..n)
            .map(|_| pieces[(next() % pieces.len() as u64) as usize])
            .collect()
    };
    for _ in 0..20_000 {
        let a = word(&mut next);
        let b = if next() % 3 == 0 {
            a.to_lowercase()
        } else {
            word(&mut next)
        };
        assert_eq!(
            tag_matches(&a, &b),
            old_tag_matches(&a, &b),
            "{a:?} vs {b:?}"
        );
    }
}

/// A multi-MiB tag against a short one is refused by the length gate, whatever it holds.
#[test]
fn a_huge_sigma_tag_does_not_match_card_and_costs_nothing() {
    let huge = "Σ".repeat(4 * 1024 * 1024); // 8 MiB
    assert!(!tag_matches(&huge, "card") && !tag_matches("card", &huge));
    assert!(!tag_matches(&huge, "οδος") && !tag_matches("ΟΔΟΣ", &huge));
    // Equal long sigma tags still match, in either case.
    let n = 64 * 1024;
    // The last capital sigma is word-final: "ΣΣΣ" lowercases to "σσς".
    assert!(tag_matches(
        &"Σ".repeat(n),
        &format!("{}ς", "σ".repeat(n - 1))
    ));
    assert!(!tag_matches(&"Σ".repeat(n), &"σ".repeat(n)));
    assert!(tag_matches(&"Σ".repeat(n), &"Σ".repeat(n)));
    assert!(!tag_matches(&"Σ".repeat(n), &"Σ".repeat(n + 1)));
}
