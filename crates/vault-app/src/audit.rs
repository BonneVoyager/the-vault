//! Weak and reused password warnings, modelled on Apple's Passwords app.
//!
//! Pure functions over an `UnlockedVault`. `AppState::vault_changed` audits once per
//! content change and stores the result on the listing, where the list badges and the
//! per-field strips (05 §2.3 "Password notices") read it. The editor checks the typed
//! value live with [`strength_bits`] and the audit plan's [`Plan::users`].
//! Compromised-password (data leak) checks are out of scope: the app makes no network
//! requests (00-overview).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::time::{Duration, Instant};

use rand::RngCore as _;
use vault_core::generator::STRENGTH_SCORED_CHARS;
pub use vault_core::generator::strength_bits;
use vault_core::{ExposeSecret, FieldKind, Item, UnlockedVault, Uuid};
use zeroize::Zeroizing;

/// A password scoring under this many bits of estimated entropy is weak. Same cut-off as
/// the "Weak" band of the generator's strength meter (`ui::strength_label`). Eased from 40
/// to 36 on 2026-11-17 (05 §2.1) so a 12-character random password (about 39.8 bits under
/// zxcvbn) is not flagged.
pub const WEAK_BELOW_BITS: f64 = 36.;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Issue {
    /// The password field scores `bits`.
    Weak { bits: f64 },
    /// The field's password is used by `count` live items, this one included.
    Reused { count: usize },
}

impl Issue {
    /// Bold strip title.
    pub fn title(&self) -> &'static str {
        match self {
            Issue::Weak { .. } => "Weak Password",
            Issue::Reused { .. } => "Reused Password",
        }
    }

    /// Short label for the list badge tooltip.
    pub fn short(&self) -> &'static str {
        match self {
            Issue::Weak { .. } => "Weak password",
            Issue::Reused { .. } => "Reused password",
        }
    }

    /// Strip body text.
    pub fn body(&self) -> String {
        match self {
            Issue::Weak { .. } => "This password is easy to guess and should be changed.".into(),
            Issue::Reused { count } => {
                let others = count.saturating_sub(1);
                let noun = if others == 1 { "item" } else { "items" };
                format!(
                    "Used by {others} other {noun}. Reuse lets one leak unlock several accounts."
                )
            }
        }
    }

    /// Same kind, ignoring the numbers (the list badge shows distinct kinds).
    pub fn same_kind(&self, other: &Issue) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

/// One issue of one password field.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FieldIssue {
    pub field: Uuid,
    pub issue: Issue,
}

/// Item id -> its password fields' issues.
pub type Issues = HashMap<Uuid, Vec<FieldIssue>>;

/// The issues of one password `value` held by item `item`: weak first, then reused
/// (against the other live items of `vault`). Empty for an empty value.
#[cfg(test)]
pub fn value_issues(vault: &UnlockedVault, value: &str, item: Uuid) -> Vec<Issue> {
    scored_value_issues(vault, value, strength_bits(value), item)
}

/// [`value_issues`] for a value whose [`strength_bits`] the caller already has (the
/// editor scores each typed value once, for the meter and the notices). Tests only: the
/// editor takes its reuse counts from the audit plan ([`Plan::users`]).
#[cfg(test)]
pub fn scored_value_issues(
    vault: &UnlockedVault,
    value: &str,
    bits: f64,
    item: Uuid,
) -> Vec<Issue> {
    if value.is_empty() {
        return Vec::new();
    }
    issues_with_reuse(value, bits, reuse_count(vault, value, item))
}

/// The issues of a password `value` scoring `bits` and used by `others` live items other
/// than its own (the audit plan's [`Plan::users`] less the item's own saved use): weak first, then reused. Empty for an empty
/// value.
pub fn issues_with_reuse(value: &str, bits: f64, others: usize) -> Vec<Issue> {
    if value.is_empty() {
        return Vec::new();
    }
    let mut issues = Vec::new();
    if bits < WEAK_BELOW_BITS {
        issues.push(Issue::Weak { bits });
    }
    if others > 0 {
        issues.push(Issue::Reused { count: others + 1 });
    }
    issues
}

/// How many live items other than `exclude` have a Password field equal to `value`
/// (each item counted once). Zero for an empty value. Tests only (the editor's oracle).
#[cfg(test)]
pub fn reuse_count(vault: &UnlockedVault, value: &str, exclude: Uuid) -> usize {
    if value.is_empty() {
        return 0;
    }
    vault
        .items()
        .filter(|item| item.id != exclude)
        .filter(|item| {
            item.fields.iter().any(|f| {
                let v: &str = f.value.expose_secret();
                f.kind == FieldKind::Password && v == value
            })
        })
        .count()
}

/// Wall-clock budget of [`audit`] for scoring on the calling thread. Tests only: the
/// open vault and the backup viewer both score on the background executor ([`plan`],
/// [`score`], [`issues`]); this synchronous form is kept as the tests' oracle.
#[cfg(test)]
pub const AUDIT_BUDGET: Duration = Duration::from_secs(2);

/// The item's non-empty Password fields, borrowed: (field id, value).
fn passwords(item: &Item) -> impl Iterator<Item = (Uuid, &str)> {
    item.fields.iter().filter_map(|f| {
        let value: &str = f.value.expose_secret();
        (f.kind == FieldKind::Password && !value.is_empty()).then_some((f.id, value))
    })
}

/// Audits every live item's Password fields. Items without issues are absent from the
/// map. Every weak field and every reused field is listed, fields in item order, weak
/// before reused within a field. Empty passwords are skipped; the same password twice
/// in one item is not reuse.
///
/// Grouping keys are `&str` borrowed from the vault for the duration of this call; no
/// password is copied into an owned string. Each distinct value is scored with
/// [`strength_bits`] (zxcvbn, up to ~13 ms for a long random value) at most once per
/// call, and only while [`AUDIT_BUDGET`] lasts; the scores are dropped with the map when
/// the call returns. Tests only (the oracle): the open vault (`state/audit_run.rs`) and the
/// backup viewer (`screens/backup.rs`) score on a background thread.
#[cfg(test)]
pub fn audit(vault: &UnlockedVault) -> Issues {
    audit_within(vault, Some(AUDIT_BUDGET))
}

/// [`audit`] with a scoring budget (`None`: score every value).
#[cfg(test)]
pub fn audit_within(vault: &UnlockedVault, budget: Option<Duration>) -> Issues {
    // Per distinct password value: the live items that use it (each id once) and its
    // strength, scored on first use below.
    #[derive(Default)]
    struct Seen {
        ids: Vec<Uuid>,
        bits: Option<Option<f64>>,
    }
    let deadline = budget.and_then(|b| Instant::now().checked_add(b));
    let mut by_value: HashMap<&str, Seen> = HashMap::new();
    for item in vault.items() {
        for (_, value) in passwords(item) {
            let ids = &mut by_value.entry(value).or_default().ids;
            if ids.last() != Some(&item.id) {
                ids.push(item.id);
            }
        }
    }

    let mut issues = Issues::new();
    for item in vault.items() {
        let mut found = Vec::new();
        for (field, value) in passwords(item) {
            // Every value was entered by the first pass.
            let seen = by_value.entry(value).or_default();
            let bits = *seen.bits.get_or_insert_with(|| {
                deadline
                    .is_none_or(|d| Instant::now() < d)
                    .then(|| strength_bits(value))
            });
            let count = seen.ids.len();
            if let Some(bits) = bits.filter(|b| *b < WEAK_BELOW_BITS) {
                found.push(FieldIssue {
                    field,
                    issue: Issue::Weak { bits },
                });
            }
            if count >= 2 {
                found.push(FieldIssue {
                    field,
                    issue: Issue::Reused { count },
                });
            }
        }
        if !found.is_empty() {
            issues.insert(item.id, found);
        }
    }
    issues
}

// ---------------------------------------------------------------------------------------------
// The open vault's audit, off the main thread (security scan 2026-12-05 finding 11)

/// A password value as the score cache knows it: the BLAKE3 keyed hash of the value under a
/// per-session random key. Never the value; Debug prints nothing of it.
#[derive(Clone, Copy, Eq)]
pub struct ValueKey([u8; 32]);

impl PartialEq for ValueKey {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(test)]
        KEY_COMPARISONS.with(|n| n.set(n.get() + 1));
        self.0 == other.0
    }
}

impl std::hash::Hash for ValueKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl std::fmt::Debug for ValueKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ValueKey(..)")
    }
}

/// Strength per distinct password value of the open vault, across vault changes. Keyed by
/// [`ValueKey`] under a key drawn at construction (a new one per session: lock, close and
/// switch replace the cache, the old key is wiped). Bounded by the distinct values the
/// vault holds ([`Scores::retain`] after every plan).
pub struct Scores {
    key: Zeroizing<[u8; 32]>,
    bits: HashMap<ValueKey, f64>,
}

impl std::fmt::Debug for Scores {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scores")
            .field("values", &self.bits.len())
            .finish_non_exhaustive()
    }
}

impl Default for Scores {
    fn default() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *key);
        Self {
            key,
            bits: HashMap::new(),
        }
    }
}

impl Scores {
    pub fn key_of(&self, value: &str) -> ValueKey {
        ValueKey(*blake3::keyed_hash(&self.key, value.as_bytes()).as_bytes())
    }

    pub fn get(&self, key: &ValueKey) -> Option<f64> {
        self.bits.get(key).copied()
    }

    pub fn insert(&mut self, key: ValueKey, bits: f64) {
        self.bits.insert(key, bits);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.bits.len()
    }

    /// Keeps only the values `plan` holds.
    pub fn retain(&mut self, plan: &Plan) {
        self.bits.retain(|k, _| plan.users.contains_key(k));
    }

    #[cfg(test)]
    pub fn keys(&self) -> impl Iterator<Item = &ValueKey> {
        self.bits.keys()
    }
}

/// The open vault's password fields as keys, from one pass over its live items: per item
/// (in item order) its Password fields (in field order) and their [`ValueKey`], and per key
/// how many live items use it. Holds no value.
#[derive(Debug, Default)]
pub struct Plan {
    fields: Vec<(Uuid, Vec<(Uuid, ValueKey)>)>,
    users: HashMap<ValueKey, Users>,
}

/// The live items using one value: how many, and the ordinal (in `plan`'s pass) of the last
/// item counted, so a value repeated within one item is counted once with a single map
/// lookup per field (security review 2026-12-11 M-09: a per-item list scan was quadratic in
/// the fields of an item).
#[derive(Debug, Clone, Copy)]
struct Users {
    count: usize,
    last_item: usize,
}

impl Plan {
    /// Whether `key` is a value of the vault this plan was made from.
    pub fn holds(&self, key: &ValueKey) -> bool {
        self.users.contains_key(key)
    }

    /// How many live items hold `key` as a Password value (each item once; 0: none).
    pub fn users(&self, key: &ValueKey) -> usize {
        self.users.get(key).map_or(0, |u| u.count)
    }
}

/// A value to score on the background thread: its key and its first
/// [`STRENGTH_SCORED_CHARS`] characters (all [`strength_bits`] reads), wiped on drop.
pub type Unscored = (ValueKey, Zeroizing<String>);

/// The first [`STRENGTH_SCORED_CHARS`] characters of `value`, for [`score`]. Pre-sized (never
/// reallocated), so no unwiped partial copy is left behind.
pub fn scored_prefix(value: &str) -> Zeroizing<String> {
    let mut prefix = Zeroizing::new(String::with_capacity(
        value.len().min(4 * STRENGTH_SCORED_CHARS),
    ));
    prefix.extend(value.chars().take(STRENGTH_SCORED_CHARS));
    prefix
}

/// One pass over `vault`: the [`Plan`], and the distinct values `scores` lacks and `skip`
/// (already being scored) does not hold. No scoring.
pub fn plan(
    vault: &UnlockedVault,
    scores: &Scores,
    skip: &HashSet<ValueKey>,
) -> (Plan, Vec<Unscored>) {
    let mut plan = Plan::default();
    let mut unscored = Vec::new();
    let mut queued: HashSet<ValueKey> = HashSet::new();
    for (ordinal, item) in vault.items().enumerate() {
        let mut fields = Vec::new();
        for (field, value) in passwords(item) {
            let key = scores.key_of(value);
            fields.push((field, key));
            // Reuse is per item: count the value once for this item, whatever its repeats.
            let users = plan.users.entry(key).or_insert(Users {
                count: 0,
                last_item: usize::MAX,
            });
            if users.last_item != ordinal {
                users.last_item = ordinal;
                users.count += 1;
            }
            if scores.get(&key).is_none() && !skip.contains(&key) && queued.insert(key) {
                unscored.push((key, scored_prefix(value)));
            }
        }
        if !fields.is_empty() {
            plan.fields.push((item.id, fields));
        }
    }
    (plan, unscored)
}

/// The [`Issues`] of `plan` with what `scores` knows: the same result as [`audit_within`]
/// with no budget once every value is scored; a value not scored yet has no weak notice
/// (its reuse notice needs no score and is there at once).
pub fn issues(plan: &Plan, scores: &Scores) -> Issues {
    let mut issues = Issues::new();
    for (item, fields) in &plan.fields {
        let mut found = Vec::new();
        for (field, key) in fields {
            if let Some(bits) = scores.get(key).filter(|b| *b < WEAK_BELOW_BITS) {
                found.push(FieldIssue {
                    field: *field,
                    issue: Issue::Weak { bits },
                });
            }
            let count = plan.users.get(key).map_or(0, |u| u.count);
            if count >= 2 {
                found.push(FieldIssue {
                    field: *field,
                    issue: Issue::Reused { count },
                });
            }
        }
        if !found.is_empty() {
            issues.insert(*item, found);
        }
    }
    issues
}

/// Scores `values` (zxcvbn, on the calling thread: the background executor), checking
/// `cancel` before each value; a cancelled run returns what it scored so far, which the
/// caller drops.
pub fn score(values: Vec<Unscored>, cancel: &AtomicBool) -> Vec<(ValueKey, f64)> {
    let mut out = Vec::with_capacity(values.len());
    for (key, value) in values {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        #[cfg(test)]
        SCORED.with(|n| n.set(n.get() + 1));
        out.push((key, strength_bits(&value)));
        #[cfg(test)]
        AFTER_SCORE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
    }
    out
}

#[cfg(test)]
thread_local! {
    /// [`ValueKey`] equality comparisons on this thread (the M-09 regression test).
    static KEY_COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SCORED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Tests: runs after each value [`score`] scored (a lock landing mid-chunk).
    pub static AFTER_SCORE: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests only: values [`score`] scored on this thread (gpui's test executor runs background
/// tasks on the test thread, but only when the test parks).
/// Tests only: [`ValueKey`] equality comparisons made on this thread.
#[cfg(test)]
pub fn key_comparisons_for_tests() -> usize {
    KEY_COMPARISONS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub fn scored_for_tests() -> usize {
    SCORED.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{Field, KdfParams, SecretString};

    const STRONG: &str = "correct-Horse-battery-staple-42";
    const STRONG_2: &str = "Tr0ub4dor&3-plus-much-more-entropy";

    fn vault() -> UnlockedVault {
        let pw = SecretString::new("pw".into());
        UnlockedVault::create(&pw, KdfParams::for_tests(), Uuid::new_v4())
    }

    fn login(v: &mut UnlockedVault, title: &str, passwords: &[&str]) -> Uuid {
        let mut item = Item::new(title, v.device_id(), 1);
        for (i, pw) in passwords.iter().enumerate() {
            item.fields.push(Field::new(
                format!("password{i}"),
                FieldKind::Password,
                SecretString::new((*pw).into()),
                1,
            ));
        }
        v.insert(item, 1)
    }

    fn field_ids(v: &UnlockedVault, id: Uuid) -> Vec<Uuid> {
        v.get(id).unwrap().fields.iter().map(|f| f.id).collect()
    }

    /// The issues of `id`, without field ids.
    fn kinds(issues: &Issues, id: Uuid) -> Vec<Issue> {
        issues[&id].iter().map(|f| f.issue).collect()
    }

    #[test]
    fn weak_password_is_flagged() {
        let mut v = vault();
        let id = login(&mut v, "Bank", &["123"]);
        let issues = audit(&v);
        assert_eq!(issues[&id][0].field, field_ids(&v, id)[0]);
        match kinds(&issues, id).as_slice() {
            [Issue::Weak { bits }] => assert!(*bits < WEAK_BELOW_BITS),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// 05 §2.1 / §2.3 (2026-11-17): Weak < 36, so a 12-character random generator output is
    /// not flagged while "password123" still is. zxcvbn spots chance patterns in about 0.4 %
    /// of 12-character outputs (measured over 5000: min 31.7 bits, 1st percentile 37.2,
    /// median 39.9), so a literal "none of 50" would fail about 1 run in 6; the test asserts
    /// the typical output clears the bar and at most 3 of 50 do not (false failure ~5e-5).
    #[test]
    fn twelve_char_random_is_not_weak_but_password123_is() {
        assert_eq!(WEAK_BELOW_BITS, 36.);
        let spec = vault_core::generator::PasswordSpec {
            length: 12,
            ..Default::default()
        };
        let mut bits: Vec<f64> = (0..50)
            .map(|_| {
                let pw = vault_core::generator::password(&spec);
                vault_core::strength_bits(pw.expose_secret())
            })
            .collect();
        bits.sort_by(f64::total_cmp);
        let weak = bits.iter().filter(|&&b| b < WEAK_BELOW_BITS).count();
        assert!(bits[25] >= WEAK_BELOW_BITS, "median {:.1} bits", bits[25]);
        assert!(weak <= 3, "{weak} of 50 flagged weak: {bits:?}");

        assert!(vault_core::strength_bits("password123") < WEAK_BELOW_BITS);
        let mut v = vault();
        let id = login(&mut v, "Old", &["password123"]);
        assert!(matches!(
            kinds(&audit(&v), id).as_slice(),
            [Issue::Weak { .. }]
        ));
    }

    #[test]
    fn strong_unique_passwords_have_no_issues() {
        let mut v = vault();
        login(&mut v, "A", &[STRONG]);
        login(&mut v, "B", &[STRONG_2]);
        login(&mut v, "Empty", &[""]);
        assert!(audit(&v).is_empty());
    }

    #[test]
    fn reuse_across_two_and_three_items() {
        let mut v = vault();
        let a = login(&mut v, "A", &[STRONG]);
        let b = login(&mut v, "B", &[STRONG]);
        let c = login(&mut v, "C", &[STRONG_2]);
        let issues = audit(&v);
        assert_eq!(kinds(&issues, a), [Issue::Reused { count: 2 }]);
        assert_eq!(kinds(&issues, b), [Issue::Reused { count: 2 }]);
        assert!(!issues.contains_key(&c));

        let d = login(&mut v, "D", &[STRONG]);
        let issues = audit(&v);
        for id in [a, b, d] {
            assert_eq!(kinds(&issues, id), [Issue::Reused { count: 3 }]);
        }
        assert_eq!(
            Issue::Reused { count: 3 }.body(),
            "Used by 2 other items. Reuse lets one leak unlock several accounts."
        );
        assert_eq!(
            Issue::Reused { count: 2 }.body(),
            "Used by 1 other item. Reuse lets one leak unlock several accounts."
        );
    }

    #[test]
    fn only_password_fields_are_audited() {
        let mut v = vault();
        let mut item = Item::new("Pin", v.device_id(), 1);
        for kind in [
            FieldKind::Text,
            FieldKind::Date,
            FieldKind::Notes,
            FieldKind::Pin,
            FieldKind::Other,
        ] {
            item.fields
                .push(Field::new("pin", kind, SecretString::new("123".into()), 1));
        }
        v.insert(item.clone(), 1);
        // Same weak, shared values in a second item: still not passwords.
        let mut twin = item;
        twin.id = Uuid::new_v4();
        let twin_id = v.insert(twin, 1);
        assert!(audit(&v).is_empty());
        // A short PIN shared by both items is no reuse and no weakness (05 §2.3 `pin`).
        assert_eq!(reuse_count(&v, "123", twin_id), 0);
    }

    #[test]
    fn every_weak_field_is_reported_in_item_order() {
        let mut v = vault();
        let id = login(&mut v, "Multi", &["abcdefgh", STRONG, "123"]);
        let fields = field_ids(&v, id);
        let issues = audit(&v);
        assert_eq!(
            issues[&id],
            [
                FieldIssue {
                    field: fields[0],
                    issue: Issue::Weak {
                        bits: strength_bits("abcdefgh")
                    },
                },
                FieldIssue {
                    field: fields[2],
                    issue: Issue::Weak {
                        bits: strength_bits("123")
                    },
                },
            ]
        );
    }

    #[test]
    fn every_reused_field_is_reported_with_its_own_count() {
        let mut v = vault();
        // A shares STRONG with B and STRONG_2 with C and D.
        let a = login(&mut v, "A", &[STRONG, STRONG_2]);
        let b = login(&mut v, "B", &[STRONG]);
        let c = login(&mut v, "C", &[STRONG_2]);
        let d = login(&mut v, "D", &[STRONG_2]);
        let issues = audit(&v);
        let fa = field_ids(&v, a);
        assert_eq!(
            issues[&a],
            [
                FieldIssue {
                    field: fa[0],
                    issue: Issue::Reused { count: 2 },
                },
                FieldIssue {
                    field: fa[1],
                    issue: Issue::Reused { count: 3 },
                },
            ]
        );
        assert_eq!(kinds(&issues, b), [Issue::Reused { count: 2 }]);
        assert_eq!(kinds(&issues, c), [Issue::Reused { count: 3 }]);
        assert_eq!(kinds(&issues, d), [Issue::Reused { count: 3 }]);
    }

    #[test]
    fn same_password_twice_in_one_item_is_not_reuse() {
        let mut v = vault();
        login(&mut v, "A", &[STRONG, STRONG]);
        assert!(audit(&v).is_empty());
    }

    #[test]
    fn weak_and_reused_both_reported_weak_first() {
        let mut v = vault();
        let a = login(&mut v, "A", &["123"]);
        let b = login(&mut v, "B", &["123"]);
        let issues = audit(&v);
        for id in [a, b] {
            assert!(issues[&id].iter().all(|f| f.field == field_ids(&v, id)[0]));
            assert!(matches!(
                kinds(&issues, id).as_slice(),
                [Issue::Weak { .. }, Issue::Reused { count: 2 }]
            ));
        }
    }

    #[test]
    fn reuse_count_excludes_the_item_and_counts_items_once() {
        let mut v = vault();
        let a = login(&mut v, "A", &[STRONG]);
        let b = login(&mut v, "B", &[STRONG, STRONG]);
        login(&mut v, "C", &[STRONG_2]);
        assert_eq!(reuse_count(&v, STRONG, a), 1);
        assert_eq!(reuse_count(&v, STRONG, b), 1);
        assert_eq!(reuse_count(&v, STRONG, Uuid::new_v4()), 2);
        assert_eq!(reuse_count(&v, "", Uuid::new_v4()), 0);
        assert_eq!(reuse_count(&v, "unused", a), 0);
        v.delete(b, 2).unwrap();
        assert_eq!(reuse_count(&v, STRONG, a), 0, "tombstones do not count");

        assert!(value_issues(&v, "", a).is_empty());
        assert!(matches!(
            value_issues(&v, STRONG_2, a).as_slice(),
            [Issue::Reused { count: 2 }]
        ));
        assert!(matches!(
            value_issues(&v, "123", a).as_slice(),
            [Issue::Weak { .. }]
        ));
    }

    #[test]
    fn shared_value_is_scored_once_with_identical_results() {
        let mut v = vault();
        let a = login(&mut v, "A", &["abcdefgh", STRONG]);
        let b = login(&mut v, "B", &["abcdefgh"]);
        let c = login(&mut v, "C", &[STRONG_2]);
        let issues = audit(&v);
        let bits = strength_bits("abcdefgh");
        let (fa, fb) = (field_ids(&v, a), field_ids(&v, b));
        // Both items carry the same bits, equal to a fresh score, weak before reused.
        assert_eq!(
            issues[&a],
            [
                FieldIssue {
                    field: fa[0],
                    issue: Issue::Weak { bits },
                },
                FieldIssue {
                    field: fa[0],
                    issue: Issue::Reused { count: 2 },
                },
            ]
        );
        assert_eq!(
            issues[&b],
            [
                FieldIssue {
                    field: fb[0],
                    issue: Issue::Weak { bits },
                },
                FieldIssue {
                    field: fb[0],
                    issue: Issue::Reused { count: 2 },
                },
            ]
        );
        assert!(!issues.contains_key(&c));
        // The per-value path agrees with the vault-wide audit, field by field.
        for id in [a, b] {
            let item = v.get(id).unwrap();
            let per_field: Vec<Issue> = item
                .fields
                .iter()
                .flat_map(|f| value_issues(&v, f.value.expose_secret(), id))
                .collect();
            assert_eq!(per_field, kinds(&issues, id));
        }
        // Deterministic: a second run over the same vault is identical.
        assert_eq!(audit(&v), issues);
    }

    /// 500 items of 20 pseudo-random characters, `distinct` distinct values.
    fn bench_vault(distinct: usize) -> UnlockedVault {
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#%&*+-=?@";
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let values: Vec<String> = (0..distinct)
            .map(|_| {
                (0..20)
                    .map(|_| {
                        seed = seed
                            .wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1_442_695_040_888_963_407);
                        ALPHABET[(seed >> 33) as usize % ALPHABET.len()] as char
                    })
                    .collect()
            })
            .collect();
        let mut v = vault();
        for i in 0..500 {
            login(&mut v, &format!("Item {i}"), &[&values[i % distinct]]);
        }
        v
    }

    /// Timing only: `cargo test -p vault-app audit_timing -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn audit_timing_500_items() {
        for distinct in [50, 500] {
            let v = bench_vault(distinct);
            let _ = audit(&v); // warm-up
            let runs = 5;
            let start = std::time::Instant::now();
            for _ in 0..runs {
                std::hint::black_box(audit(&v));
            }
            let per_run = start.elapsed() / runs;
            eprintln!("audit: 500 items, {distinct} distinct values: {per_run:?} per run");
        }
    }

    /// `plan` before the M-09 fix (a per-item list scan), kept as the equality oracle: the
    /// fields per item, the per-value item counts and the queued values.
    #[allow(clippy::type_complexity)]
    fn quadratic_plan(
        vault: &UnlockedVault,
        scores: &Scores,
        skip: &HashSet<ValueKey>,
    ) -> (
        Vec<(Uuid, Vec<(Uuid, ValueKey)>)>,
        HashMap<ValueKey, usize>,
        Vec<Unscored>,
    ) {
        let (mut all, mut users, mut unscored) = (Vec::new(), HashMap::new(), Vec::new());
        let mut queued: HashSet<ValueKey> = HashSet::new();
        for item in vault.items() {
            let mut fields = Vec::new();
            let mut seen_here: Vec<ValueKey> = Vec::new();
            for (field, value) in passwords(item) {
                let key = scores.key_of(value);
                fields.push((field, key));
                if !seen_here.contains(&key) {
                    seen_here.push(key);
                    *users.entry(key).or_default() += 1;
                }
                if scores.get(&key).is_none() && !skip.contains(&key) && queued.insert(key) {
                    let prefix: String = value.chars().take(STRENGTH_SCORED_CHARS).collect();
                    unscored.push((key, Zeroizing::new(prefix)));
                }
            }
            if !fields.is_empty() {
                all.push((item.id, fields));
            }
        }
        (all, users, unscored)
    }

    fn key_comparisons() -> usize {
        KEY_COMPARISONS.with(std::cell::Cell::get)
    }

    /// M-09 (security review 2026-12-11): the plan agrees with the pre-fix list-scan version
    /// on a mixed vault: repeats within an item, values shared across items, empty values,
    /// PINs, a deleted item, a value already scored and one already being scored.
    #[test]
    fn plan_matches_the_pre_m09_plan() {
        let long = "x".repeat(STRENGTH_SCORED_CHARS + 40);
        let mut v = vault();
        login(&mut v, "A", &[STRONG, "123", STRONG, "", "123", STRONG_2]);
        login(&mut v, "B", &[STRONG, STRONG, ""]);
        login(&mut v, "C", &["", ""]);
        login(&mut v, "D", &[&long, "123", "scored", "skipped"]);
        let gone = login(&mut v, "Gone", &[STRONG_2, "123"]);
        v.delete(gone, 2).unwrap();
        login(&mut v, "E", &[STRONG_2, "skipped", "skipped"]);
        let mut pin = Item::new("Pin", v.device_id(), 1);
        pin.fields.push(Field::new(
            "pin",
            FieldKind::Pin,
            SecretString::new(STRONG.into()),
            1,
        ));
        v.insert(pin, 1);

        let mut scores = Scores::default();
        scores.insert(scores.key_of("scored"), 10.);
        let skip = HashSet::from([scores.key_of("skipped")]);
        let (plan, unscored) = plan(&v, &scores, &skip);
        let (fields, users, old_unscored) = quadratic_plan(&v, &scores, &skip);

        assert_eq!(plan.fields, fields);
        let counts: HashMap<ValueKey, usize> =
            plan.users.iter().map(|(k, u)| (*k, u.count)).collect();
        assert_eq!(counts, users);
        assert_eq!(counts[&scores.key_of(STRONG)], 2, "A and B, the PIN not");
        assert_eq!(
            counts[&scores.key_of("123")],
            2,
            "A and D, the deleted item not"
        );
        assert_eq!(counts[&scores.key_of(STRONG_2)], 2);
        assert_eq!(counts[&scores.key_of("skipped")], 2);
        let flat = |u: &[Unscored]| -> Vec<(ValueKey, String)> {
            u.iter().map(|(k, p)| (*k, p.as_str().to_owned())).collect()
        };
        assert_eq!(flat(&unscored), flat(&old_unscored));
        assert_eq!(
            unscored.len(),
            4,
            "STRONG, 123, STRONG_2, long: not scored, not skipped"
        );

        // And the issues built from it equal the synchronous oracle once all is scored.
        for (key, prefix) in &unscored {
            scores.insert(*key, strength_bits(prefix));
        }
        scores.insert(scores.key_of("skipped"), strength_bits("skipped"));
        scores.insert(scores.key_of("scored"), strength_bits("scored"));
        assert_eq!(issues(&plan, &scores), audit_within(&v, None));
    }

    /// One item of `n` password fields, each value twice (n / 2 distinct values), and a
    /// second item holding every one of those values once.
    fn wide_vault(n: usize) -> UnlockedVault {
        let values: Vec<String> = (0..n / 2).map(|i| format!("value-{i}")).collect();
        let wide: Vec<&str> = (0..n).map(|i| values[i % (n / 2)].as_str()).collect();
        let half: Vec<&str> = values.iter().map(String::as_str).collect();
        let mut v = vault();
        login(&mut v, "Wide", &wide);
        login(&mut v, "Twin", &half);
        v
    }

    /// M-09 (security review 2026-12-11): `plan` is linear in the password fields of one
    /// item. Counted, not timed: [`ValueKey`] comparisons stay within a small constant per
    /// field at 1,000 and 10,000 fields (the list scan made about n²/8 here).
    #[test]
    fn plan_is_linear_in_fields_per_item() {
        for n in [1_000, 10_000] {
            let v = wide_vault(n);
            let scores = Scores::default();
            let before = key_comparisons();
            let (plan, unscored) = plan(&v, &scores, &HashSet::new());
            let comparisons = key_comparisons() - before;
            let fields = n + n / 2;
            assert!(
                comparisons <= 4 * fields,
                "{comparisons} key comparisons for {fields} fields"
            );
            assert_eq!(unscored.len(), n / 2);
            assert!(plan.users.values().all(|u| u.count == 2));
        }
        // The counter does see the old cost: the list scan at 1,000 fields is far over.
        let v = wide_vault(1_000);
        let scores = Scores::default();
        let before = key_comparisons();
        let _ = quadratic_plan(&v, &scores, &HashSet::new());
        assert!(key_comparisons() - before > 40 * 1_500);
    }

    #[test]
    fn tombstones_are_excluded() {
        let mut v = vault();
        let a = login(&mut v, "A", &[STRONG]);
        let b = login(&mut v, "B", &[STRONG]);
        let weak = login(&mut v, "Weak", &["123"]);
        v.delete(b, 2).unwrap();
        v.delete(weak, 2).unwrap();
        let issues = audit(&v);
        assert!(!issues.contains_key(&a));
        assert!(issues.is_empty());
    }
}
