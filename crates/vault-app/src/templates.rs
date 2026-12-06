//! New-item templates (specs/05-ui.md §2.3): presets of fields plus one tag. Items have
//! no category since 2026-10-30; a template only decides the starting fields and tag.

use gpui_kit_assets::IconName;
use vault_core::{Field, FieldKind, Item, Millis, SecretString, Uuid};

/// A template offered by "New" (⌘N and "+ New"), in menu order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Template {
    Login,
    Note,
    Card,
    Identity,
    Server,
    License,
}

impl Template {
    pub const ALL: [Template; 6] = [
        Template::Login,
        Template::Note,
        Template::Card,
        Template::Identity,
        Template::Server,
        Template::License,
    ];

    /// Menu label.
    pub fn label(self) -> &'static str {
        match self {
            Template::Login => "Login",
            Template::Note => "Note",
            Template::Card => "Card",
            Template::Identity => "Identity",
            Template::Server => "Server",
            Template::License => "License",
        }
    }

    /// The tag the template adds.
    pub fn tag(self) -> &'static str {
        match self {
            Template::Login => "login",
            Template::Note => "note",
            Template::Card => "card",
            Template::Identity => "identity",
            Template::Server => "server",
            Template::License => "license",
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Template::Login => IconName::KeyRound,
            Template::Note => IconName::StickyNote,
            Template::Card => IconName::CreditCard,
            Template::Identity => IconName::IdCard,
            Template::Server => IconName::Server,
            Template::License => IconName::FileBadge,
        }
    }

    /// Preset fields: (name, kind), all starting empty. Names are natural English labels
    /// (orchestrator decision 2026-10-31): "Website" for the URL field, "CVV", "First
    /// name". Nothing looks a field up by these names case-sensitively, and the URL
    /// field is found by its kind.
    pub fn fields(self) -> &'static [(&'static str, FieldKind)] {
        match self {
            Template::Login => &[
                ("Username", FieldKind::Text),
                ("Password", FieldKind::Password),
                ("Website", FieldKind::Url),
                ("Notes", FieldKind::Notes),
            ],
            Template::Note => &[("Notes", FieldKind::Notes)],
            Template::Card => &[
                ("Number", FieldKind::Text),
                ("Expiry", FieldKind::MonthYear),
                ("CVV", FieldKind::Pin),
                ("Name", FieldKind::Text),
            ],
            Template::Identity => &[
                ("First name", FieldKind::Text),
                ("Last name", FieldKind::Text),
                ("Email", FieldKind::Email),
                ("Phone", FieldKind::Text),
                ("Address", FieldKind::Notes),
            ],
            Template::Server => &[
                ("URL", FieldKind::Url),
                ("Username", FieldKind::Text),
                ("Password", FieldKind::Password),
                ("Notes", FieldKind::Notes),
            ],
            Template::License => &[
                ("Version", FieldKind::Text),
                ("License key", FieldKind::Pin),
                ("Website", FieldKind::Url),
            ],
        }
    }

    /// Adds this template's fields and tag to `item`. The tag is not added twice
    /// (case-insensitive).
    pub fn apply(self, item: &mut Item, now: Millis) {
        item.fields.extend(
            self.fields().iter().map(|(name, kind)| {
                Field::new(*name, *kind, SecretString::new(String::new()), now)
            }),
        );
        add_tag(&mut item.tags, self.tag());
    }

    /// A new item from this template.
    pub fn new_item(self, title: impl Into<String>, device_id: Uuid, now: Millis) -> Item {
        let mut item = Item::new(title, device_id, now);
        self.apply(&mut item, now);
        item
    }
}

/// Appends `tag` unless `tags` already holds it (case-insensitive).
pub fn add_tag(tags: &mut Vec<String>, tag: &str) {
    if !has_tag(tags, tag) {
        tags.push(tag.to_owned());
    }
}

/// The one rule for comparing tags: surrounding whitespace ignored, Unicode
/// case-insensitive. Used by `has_tag`, `tag_icon`, card masking and the editor's dedupe.
pub fn tag_matches(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    // `str::to_lowercase` maps character by character except for one context rule: a
    // word-final capital sigma becomes "ς", not "σ" (so "ΟΔΟΣ" matches "οδος"). Without
    // a "Σ" on either side the lazy comparison below gives exactly the same answer.
    if a.contains('\u{3a3}') || b.contains('\u{3a3}') {
        return a.to_lowercase() == b.to_lowercase();
    }
    // Lazily, without allocating: a mismatch stops at its first differing character, so a
    // multi-MiB tag compared against the template tags (sidebar, every frame) costs a few
    // characters.
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// Whether `tags` holds `tag` (see `tag_matches`).
pub fn has_tag(tags: &[String], tag: &str) -> bool {
    tags.iter().any(|t| tag_matches(t, tag))
}

/// Sidebar glyph for a tag: the template icon for the six template tags, else the
/// generic tag glyph.
pub fn tag_icon(tag: &str) -> IconName {
    Template::ALL
        .into_iter()
        .find(|t| tag_matches(t.tag(), tag))
        .map_or(IconName::Tag, Template::icon)
}

/// Whether the item is a card, which masks its `number` field and gives it a last-4 list
/// subtitle. True when it carries the `card` template tag, or when it predates templates
/// and still holds the removed `kind: "card"` key in its extras (vault-core keeps that key
/// verbatim). Masking follows the tag: removing the `card` tag from a templated card
/// unmasks its number field.
pub fn is_card(item: &Item) -> bool {
    has_tag(&item.tags, Template::Card.tag()) || legacy_kind(item, Template::Card.tag())
}

/// Whether the item's extras hold the pre-template `kind` key with value `kind`.
fn legacy_kind(item: &Item, kind: &str) -> bool {
    item.extras.iter().any(|(k, v)| {
        k.as_text() == Some("kind") && v.as_text().is_some_and(|v| tag_matches(v, kind))
    })
}

/// A bare item tagged like `template` (no preset fields), for tests that build items
/// by hand.
#[cfg(test)]
pub fn tagged(template: Template, title: impl Into<String>, device_id: Uuid, now: Millis) -> Item {
    let mut item = Item::new(title, device_id, now);
    item.tags.push(template.tag().to_owned());
    item
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::ExposeSecret as _;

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

    #[test]
    fn templates_add_their_fields_and_one_tag() {
        for t in Template::ALL {
            let item = t.new_item("x", Uuid::new_v4(), 1);
            assert_eq!(item.tags, [t.tag()]);
            let fields: Vec<_> = item
                .fields
                .iter()
                .map(|f| (f.name.as_str(), f.kind))
                .collect();
            assert_eq!(fields, t.fields());
            assert!(
                item.fields
                    .iter()
                    .all(|f| f.value.expose_secret().is_empty())
            );
        }
        let card = Template::Card.new_item("Visa", Uuid::new_v4(), 1);
        assert!(is_card(&card));
        assert_eq!(card.fields[0].name, "Number");
        // The label table: natural English labels, each starting with a capital.
        let names = |t: Template| t.fields().iter().map(|(n, _)| *n).collect::<Vec<_>>();
        assert_eq!(
            names(Template::Login),
            ["Username", "Password", "Website", "Notes"]
        );
        assert_eq!(names(Template::Note), ["Notes"]);
        assert_eq!(names(Template::Card), ["Number", "Expiry", "CVV", "Name"]);
        assert_eq!(
            names(Template::Identity),
            ["First name", "Last name", "Email", "Phone", "Address"]
        );
        // Server and License (05 §2.3, owner decision 2026-11-15), appended after Identity.
        assert_eq!(
            Template::ALL.map(Template::label),
            ["Login", "Note", "Card", "Identity", "Server", "License"]
        );
        assert_eq!(
            Template::Server.fields(),
            [
                ("URL", FieldKind::Url),
                ("Username", FieldKind::Text),
                ("Password", FieldKind::Password),
                ("Notes", FieldKind::Notes),
            ]
        );
        assert_eq!(
            Template::License.fields(),
            [
                ("Version", FieldKind::Text),
                ("License key", FieldKind::Pin),
                ("Website", FieldKind::Url),
            ]
        );
        assert_eq!(Template::Server.tag(), "server");
        assert_eq!(Template::License.tag(), "license");
        // A server or license is not a card: nothing is masked beyond its field kinds.
        assert!(!is_card(&Template::Server.new_item("s", Uuid::new_v4(), 1)));
        assert!(!is_card(&Template::License.new_item(
            "l",
            Uuid::new_v4(),
            1
        )));
        for t in Template::ALL {
            for (name, _) in t.fields() {
                assert_eq!(*name, crate::text::capitalize_first(name), "{name}");
            }
        }
        assert_eq!(card.fields[1].kind, FieldKind::MonthYear);
        // 05 §2.3 (2026-11-15): CVV and License key are PINs, outside the password audit.
        assert_eq!(card.field("CVV").map(|f| f.kind), Some(FieldKind::Pin));
        let id = Template::Identity.new_item("Me", Uuid::new_v4(), 1);
        assert_eq!(id.field("Phone").map(|f| f.kind), Some(FieldKind::Text));
        assert!(
            Template::ALL
                .iter()
                .all(|t| t.fields().iter().all(|f| !f.1.is_other()))
        );
    }

    #[test]
    fn template_tag_is_deduplicated_case_insensitively() {
        let mut item = Item::new("x", Uuid::new_v4(), 1);
        item.tags = vec!["Work".into(), "LOGIN".into()];
        Template::Login.apply(&mut item, 1);
        assert_eq!(item.tags, ["Work", "LOGIN"]);
        Template::Note.apply(&mut item, 1);
        assert_eq!(item.tags, ["Work", "LOGIN", "note"]);
    }

    /// One matching rule everywhere: trimmed and Unicode case-insensitive.
    #[test]
    fn tag_matching_is_trimmed_and_unicode_case_insensitive() {
        assert!(tag_matches(" Ärzte ", "ärzte"));
        assert!(has_tag(&["ÄRZTE".to_owned()], "ärzte"));
        assert!(!tag_matches("cards", "card"));
        assert_eq!(tag_icon(" Card "), IconName::CreditCard);
        let mut item = Item::new("x", Uuid::new_v4(), 1);
        item.tags = vec![" CARD ".into()];
        assert!(is_card(&item), "masking uses the same rule as the icon");
    }

    /// An item from before templates keeps `kind: "card"` in its extras and is still a
    /// card; removing the `card` tag from a templated card makes it an ordinary item.
    #[test]
    fn legacy_card_kind_counts_and_removing_the_tag_unmasks() {
        let mut old = Item::new("Old Visa", Uuid::new_v4(), 1);
        old.extras.push(("kind".into(), "card".into()));
        assert!(is_card(&old));
        let mut login = Item::new("Old login", Uuid::new_v4(), 1);
        login.extras.push(("kind".into(), "login".into()));
        login.extras.push(("note".into(), "card".into()));
        assert!(!is_card(&login), "only the `kind` key counts");

        let mut card = Template::Card.new_item("Visa", Uuid::new_v4(), 1);
        assert!(is_card(&card));
        card.tags.clear();
        assert!(!is_card(&card));
    }

    #[test]
    fn tag_icons() {
        assert_eq!(tag_icon("login"), IconName::KeyRound);
        assert_eq!(tag_icon("Note"), IconName::StickyNote);
        assert_eq!(tag_icon("CARD"), IconName::CreditCard);
        assert_eq!(tag_icon("identity"), IconName::IdCard);
        assert_eq!(tag_icon("server"), IconName::Server);
        assert_eq!(tag_icon(" License "), IconName::FileBadge);
        assert_eq!(tag_icon("servers"), IconName::Tag);
        assert_eq!(tag_icon("logins"), IconName::Tag);
        assert_eq!(tag_icon("work"), IconName::Tag);
    }
}
