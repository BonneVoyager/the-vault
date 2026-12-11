//! Typed, lenient model of the 1PUX `export.data` JSON (security review 2026-11-28 M-07/M-08
//! follow-up). Only the keys the importer reads are named; every other key is skipped by serde
//! without building it (`IgnoredAny`), so an ignored subtree costs no memory, where a
//! `serde_json::Value` tree cost about 99x the JSON. The shape rules match the accessors this
//! replaces: a value of the wrong type reads as absent (empty string, no number, empty list),
//! never as an error, and a key given twice in one object keeps its last value, as a
//! `serde_json::Map` did.
//!
//! Items are not collected: [`Items`] hands each finished [`PItem`] to `super::sink_item` and
//! drops it, so only one item's typed tree is alive at a time. What that tree may hold is
//! bounded while it is read, per item ([`Cost`]):
//!
//! - every string it keeps is charged, before it is copied, against the room the import budget
//!   has left, with the budget's own message ([`charge_text`]);
//! - the elements of all `loginFields` and section `fields` lists of the item count toward one
//!   cap of [`MAX_FIELDS_PER_ITEM`], its sections toward the same number, its tags toward
//!   [`MAX_SOURCE_TAGS`] (one of the [`MAX_TAGS_PER_ITEM`] is the template tag); elements of any type count, and an element that is not an object
//!   (a string for a tag) is skipped without building anything;
//! - a section field's `value` keeps one entry, collapsed to a string or scalar as soon as the
//!   object ends; while it is read it may hold [`MAX_VALUE_NODES`] nodes and
//!   [`MAX_VALUE_KEYS`] keys;
//! - the password history keeps the ten newest entries as it streams ([`Hist`]).
//!
//! When a key repeats, the earlier value is dropped and everything it charged is released
//! before the later one is read (for `items`, `vaults` and `accounts` that includes the items
//! already converted from it, see `super::sink_rollback`), so a repeated list never holds more
//! than one list's worth. A cap failure is a serde error carrying [`LIMIT_PREFIX`] and the text
//! of the `TooLarge` message.
//!
//! Secrets (security scan 2026-12-04): every text the item model keeps as a `Field.value`
//! or history value (login values, the password, notes, the URL, section field values, history
//! values), numbers that become field values included (held as their decimal text), is a
//! `SecretString` from the visitor on and wiped when the tree drops. `Debug` of every type here
//! prints no imported content: secrets are redacted and the plain strings (titles, tags, field
//! names) show only their lengths or counts.
//!
//! Plain copies that remain, because the libraries cannot avoid them:
//!
//! - serde_json's scratch `Vec<u8>` takes every string with escapes (multi-line notes, PEM
//!   keys): it is reused for the next string and freed, unwiped, when parsing ends. A string
//!   without escapes is lent to the visitor from the input slice, with no copy.
//! - the CSV path's `csv::StringRecord`, owned by the importer, is reallocated as rows grow
//!   and freed unwiped (wiping it would need `csv-core` as a direct dependency), as are the
//!   csv reader's own buffers.
//! - the zip inflate window of the archive reader.
//! - booleans, and the key names of section values, are plain (not secret).

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use zeroize::Zeroizing;

use super::{MAX_FIELDS_PER_ITEM, MAX_HISTORY, MAX_IMPORTED_TAG_LEN, MAX_TAGS_PER_ITEM};

/// Marks a serde error that is really an import limit; the rest of the message is the text.
pub(super) const LIMIT_PREFIX: &str = "vault-import-limit:";
/// Most keys in one section field's `value` object (a real one has one).
const MAX_VALUE_KEYS: usize = 1_000;
/// Most JSON nodes one section field's `value` may hold while it is read (a real one is a
/// string or a small object). Only the chosen entry survives the object, as a string.
const MAX_VALUE_NODES: usize = 10_000;
/// Most tag elements an item's source `tags` may hold: the template tag takes the last place.
const MAX_SOURCE_TAGS: usize = MAX_TAGS_PER_ITEM - 1;
/// Most sections one item may hold.
const MAX_SECTIONS_PER_ITEM: usize = MAX_FIELDS_PER_ITEM;

fn limit<E: de::Error>(text: String) -> E {
    E::custom(format!("{LIMIT_PREFIX}{text}"))
}

// ---------------------------------------------------------------------------------------------
// Per-item read accounting
// ---------------------------------------------------------------------------------------------

/// What the typed tree of the item being read has been charged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Cost {
    /// Bytes of strings kept.
    text: usize,
    /// Elements of `loginFields` and section `fields` lists.
    fields: usize,
    sections: usize,
    tags: usize,
}

impl Cost {
    const ZERO: Cost = Cost {
        text: 0,
        fields: 0,
        sections: 0,
        tags: 0,
    };

    fn minus(self, o: Cost) -> Cost {
        Cost {
            text: self.text.saturating_sub(o.text),
            fields: self.fields.saturating_sub(o.fields),
            sections: self.sections.saturating_sub(o.sections),
            tags: self.tags.saturating_sub(o.tags),
        }
    }
}

#[derive(Clone, Copy)]
struct ReadState {
    spent: Cost,
    /// Bytes the import budget has left (its maximum minus what converted items hold).
    room: usize,
    /// For the budget message.
    max_bytes: usize,
    items_done: usize,
}

const UNBOUNDED: ReadState = ReadState {
    spent: Cost::ZERO,
    room: usize::MAX,
    max_bytes: usize::MAX,
    items_done: 0,
};

thread_local! {
    static READ: Cell<ReadState> = const { Cell::new(UNBOUNDED) };
}

/// Set the budget room the next strings are charged against (called when an import starts and
/// after every converted or rolled-back item).
pub(super) fn set_room(room: usize, max_bytes: usize, items_done: usize) {
    READ.with(|r| {
        let spent = r.get().spent;
        r.set(ReadState {
            spent,
            room,
            max_bytes,
            items_done,
        });
    });
}

/// Forget everything (end of an import).
pub(super) fn reset() {
    READ.with(|r| r.set(UNBOUNDED));
}

/// A new item starts: nothing of it is held yet.
fn begin_item() {
    READ.with(|r| {
        let mut s = r.get();
        s.spent = Cost::ZERO;
        r.set(s);
    });
}

/// Bytes of strings the tree of the item just read keeps.
pub(super) fn tree_text() -> usize {
    spent().text
}

fn spent() -> Cost {
    READ.with(|r| r.get().spent)
}

fn release(c: Cost) {
    READ.with(|r| {
        let mut s = r.get();
        s.spent = s.spent.minus(c);
        r.set(s);
    });
}

/// Charge `n` bytes of a string the tree is about to keep.
fn charge_text<E: de::Error>(n: usize) -> Result<(), E> {
    let s = READ.with(|r| {
        let mut s = r.get();
        s.spent.text = s.spent.text.saturating_add(n);
        r.set(s);
        s
    });
    if s.spent.text > s.room {
        return Err(limit(super::over_budget_text(s.max_bytes, s.items_done)));
    }
    Ok(())
}

/// Which per-item element count a list feeds.
const FIELDS: u8 = 0;
const SECTIONS: u8 = 1;
const TAGS: u8 = 2;

/// Count one more list element of kind `kind` for the item being read.
fn count<E: de::Error>(kind: u8) -> Result<(), E> {
    let s = READ.with(|r| {
        let mut s = r.get();
        match kind {
            FIELDS => s.spent.fields += 1,
            SECTIONS => s.spent.sections += 1,
            _ => s.spent.tags += 1,
        }
        r.set(s);
        s.spent
    });
    let text = match kind {
        FIELDS if s.fields > MAX_FIELDS_PER_ITEM => {
            format!("an item holds more than {MAX_FIELDS_PER_ITEM} fields")
        }
        SECTIONS if s.sections > MAX_SECTIONS_PER_ITEM => {
            format!("an item holds more than {MAX_SECTIONS_PER_ITEM} sections")
        }
        // One of the item's tags is reserved for the template tag the importer adds, so the
        // source may give 999 tag elements of any type (bug hunt 2026-11-30 F2).
        TAGS if s.tags > MAX_SOURCE_TAGS => {
            format!("an item holds more than {MAX_TAGS_PER_ITEM} tags")
        }
        _ => return Ok(()),
    };
    Err(limit(text))
}

// ---------------------------------------------------------------------------------------------
// Readers
// ---------------------------------------------------------------------------------------------

fn drain_seq<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
    Ok(())
}

/// Scalar visits that read as "absent" (`Default`).
macro_rules! absent_scalars {
    () => {
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Ok(Default::default())
        }
    };
}

/// A JSON string, charged before it is copied; anything else reads as absent.
#[derive(Default)]
pub(super) struct OStr(Option<String>);

/// Length only: a plain string read from the input is never printed.
impl fmt::Debug for OStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OStr(len {})", self.as_str().len())
    }
}

impl OStr {
    pub(super) fn as_str(&self) -> &str {
        self.0.as_deref().unwrap_or("")
    }
}

impl<'de> Deserialize<'de> for OStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OStr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<OStr, E> {
                charge_text(v.len())?;
                Ok(OStr(Some(v.to_owned())))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<OStr, E> {
                Ok(OStr(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<OStr, E> {
                Ok(OStr(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<OStr, E> {
                Ok(OStr(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<OStr, E> {
                Ok(OStr(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<OStr, E> {
                Ok(OStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<OStr, A::Error> {
                drain_seq(a).map(|()| OStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<OStr, A::Error> {
                drain_map(a).map(|()| OStr(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// Like [`OStr`], for a value the item model keeps secret (a login value, the password, the
/// notes, a history value): held in a `SecretString`, wiped on drop, `Debug` redacted.
#[derive(Debug, Default)]
pub(super) struct SStr(Option<SecretString>);

impl SStr {
    pub(super) fn as_str(&self) -> &str {
        self.0.as_ref().map_or("", |s| s.expose_secret().as_str())
    }
}

impl<'de> Deserialize<'de> for SStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = SStr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<SStr, E> {
                charge_text(v.len())?;
                Ok(SStr(Some(SecretString::new(v.to_owned()))))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<SStr, E> {
                Ok(SStr(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<SStr, E> {
                Ok(SStr(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<SStr, E> {
                Ok(SStr(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<SStr, E> {
                Ok(SStr(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<SStr, E> {
                Ok(SStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<SStr, A::Error> {
                drain_seq(a).map(|()| SStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<SStr, A::Error> {
                drain_map(a).map(|()| SStr(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// A non-negative JSON integer; anything else reads as absent (`Value::as_u64`).
#[derive(Debug, Default)]
pub(super) struct OU64(pub(super) Option<u64>);

impl<'de> Deserialize<'de> for OU64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OU64;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<OU64, E> {
                Ok(OU64(Some(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<OU64, E> {
                Ok(OU64(u64::try_from(v).ok()))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<OU64, E> {
                Ok(OU64(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<OU64, E> {
                Ok(OU64(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<OU64, E> {
                Ok(OU64(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<OU64, E> {
                Ok(OU64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<OU64, A::Error> {
                drain_seq(a).map(|()| OU64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<OU64, A::Error> {
                drain_map(a).map(|()| OU64(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// A JSON object read as `T`; anything else reads as `T::default()`.
#[derive(Debug, Default)]
pub(super) struct LStruct<T>(pub(super) T);

impl<'de, T: Deserialize<'de> + Default> Deserialize<'de> for LStruct<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ObjVisitor::<T>(PhantomData))
            .map(|o| LStruct(o.unwrap_or_default()))
    }
}

/// A JSON object read as `Some(T)`; anything else is `None`, and nothing is built for it.
struct LObj<T>(Option<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for LObj<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ObjVisitor::<T>(PhantomData)).map(LObj)
    }
}

struct ObjVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjVisitor<T> {
    type Value = Option<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    absent_scalars!();
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Option<T>, A::Error> {
        T::deserialize(MapAccessDeserializer::new(a)).map(Some)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Option<T>, A::Error> {
        drain_seq(a).map(|()| None)
    }
}

/// A JSON array whose object elements are kept as `T`. Every element, object or not, counts
/// toward the item's cap of kind `KIND` before it is kept; non-objects are skipped. Anything
/// but an array reads as an empty list.
#[derive(Debug)]
pub(super) struct List<T, const KIND: u8>(pub(super) Vec<T>);

impl<T, const KIND: u8> Default for List<T, KIND> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>, const KIND: u8> Deserialize<'de> for List<T, KIND> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const KIND: u8>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const KIND: u8> Visitor<'de> for V<T, KIND> {
            type Value = List<T, KIND>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            absent_scalars!();
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(LObj(element)) = a.next_element::<LObj<T>>()? {
                    count(KIND)?;
                    out.extend(element);
                }
                Ok(List(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
                drain_map(a).map(|()| List(Vec::new()))
            }
        }
        d.deserialize_any(V::<T, KIND>(PhantomData))
    }
}

/// One element of a tag list: a string of at most [`MAX_IMPORTED_TAG_LEN`] raw bytes (padding included),
/// charged before it is copied. A longer string reads as absent: it is dropped without being
/// charged or copied (it still counts as an element toward the item's tag cap, like any
/// non-string element). Anything but a string reads as absent.
struct TagStr(Option<String>);

impl<'de> Deserialize<'de> for TagStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = TagStr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<TagStr, E> {
                if v.len() > MAX_IMPORTED_TAG_LEN {
                    return Ok(TagStr(None));
                }
                charge_text(v.len())?;
                Ok(TagStr(Some(v.to_owned())))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<TagStr, E> {
                Ok(TagStr(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<TagStr, E> {
                Ok(TagStr(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<TagStr, E> {
                Ok(TagStr(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<TagStr, E> {
                Ok(TagStr(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<TagStr, E> {
                Ok(TagStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<TagStr, A::Error> {
                drain_seq(a).map(|()| TagStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<TagStr, A::Error> {
                drain_map(a).map(|()| TagStr(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// An item's `tags`: the non-empty strings of a JSON array. Every element counts toward the
/// item's tag cap; anything but an array reads as no tags.
#[derive(Default)]
pub(super) struct Tags(pub(super) Vec<String>);

/// Count only.
impl fmt::Debug for Tags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tags({} tags)", self.0.len())
    }
}

impl<'de> Deserialize<'de> for Tags {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Tags;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            absent_scalars!();
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Tags, A::Error> {
                let mut out = Vec::new();
                while let Some(TagStr(tag)) = a.next_element::<TagStr>()? {
                    count(TAGS)?;
                    out.extend(tag.filter(|t| !t.is_empty()));
                }
                Ok(Tags(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Tags, A::Error> {
                drain_map(a).map(|()| Tags(Vec::new()))
            }
        }
        d.deserialize_any(V)
    }
}

/// A JSON array whose elements are read for their side effect (items reaching the sink) and
/// dropped one by one; it keeps nothing, so a million empty accounts or vaults cost nothing.
#[derive(Debug)]
struct Each<T>(PhantomData<T>);

impl<T> Default for Each<T> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Each<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Each<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            absent_scalars!();
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Each<T>, A::Error> {
                while a.next_element::<T>()?.is_some() {}
                Ok(Each(PhantomData))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Each<T>, A::Error> {
                drain_map(a).map(|()| Each(PhantomData))
            }
        }
        d.deserialize_any(V(PhantomData))
    }
}

/// The ten newest `(replaced_at millis, value)` password-history entries, newest first, ties
/// in document order, kept while the array streams past: a million entries cost ten strings.
/// An entry that is not kept, or is pushed out later, gives its charge back.
#[derive(Debug, Default)]
pub(super) struct Hist(pub(super) Vec<(u64, SecretString)>);

#[derive(Debug, Default)]
struct PHist {
    value: SStr,
    time: OU64,
}

impl<'de> Deserialize<'de> for Hist {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Hist;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            absent_scalars!();
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Hist, A::Error> {
                let mut kept: Vec<(u64, SecretString, Cost)> = Vec::new();
                loop {
                    let before = spent();
                    let Some(LObj(entry)) = a.next_element::<LObj<PHist>>()? else {
                        break;
                    };
                    let cost = spent().minus(before);
                    let Some(PHist {
                        value: SStr(Some(value)),
                        time,
                    }) = entry.filter(|e| !e.value.as_str().is_empty())
                    else {
                        release(cost);
                        continue;
                    };
                    let at = time.0.unwrap_or(0).saturating_mul(1000);
                    let pos = kept.partition_point(|(t, _, _)| *t >= at);
                    if pos < MAX_HISTORY {
                        kept.insert(pos, (at, value, cost));
                        if let Some((_, _, out)) = kept.get(MAX_HISTORY) {
                            release(*out);
                            kept.truncate(MAX_HISTORY);
                        }
                    } else {
                        release(cost);
                    }
                }
                Ok(Hist(kept.into_iter().map(|(t, v, _)| (t, v)).collect()))
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Hist, A::Error> {
                drain_map(a).map(|()| Hist(Vec::new()))
            }
        }
        d.deserialize_any(V)
    }
}

/// A section field's `value` object reduced to the entry the importer uses: the first
/// non-null entry in document order, a repeated key keeping the position of its first
/// occurrence and the value of its last (what the app's build of the value-tree importer did:
/// `serde_json::Map` with `preserve_order`, whose `insert` on an existing key keeps the slot and
/// replaces the value). Absent for anything that is not an object. An array or object entry is
/// kept as its compact JSON text with every object's keys in that same order, so a field keeps
/// one string, never a tree; the key and that text are charged to the item. Nothing here goes
/// through `serde_json::Map`, so the result does not depend on serde_json's features.
#[derive(Debug, Default)]
pub(super) struct FieldValue(pub(super) Option<(String, FieldVal)>);

/// The kept entry of a field value. Text, which is where passwords, card numbers and TOTP
/// secrets live, is a `SecretString`; `Debug` prints no content, not even a number.
pub(super) enum FieldVal {
    Bool(bool),
    /// The number's decimal text, as `serde_json::Number` prints it.
    Number(SecretString),
    Str(SecretString),
}

impl fmt::Debug for FieldVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FieldVal::Bool(_) => "FieldVal::Bool(..)",
            FieldVal::Number(_) => "FieldVal::Number(..)",
            FieldVal::Str(_) => "FieldVal::Str(..)",
        })
    }
}

impl FieldVal {
    pub(super) fn as_i64(&self) -> Option<i64> {
        match self {
            FieldVal::Number(n) => n.expose_secret().parse().ok(),
            _ => None,
        }
    }

    pub(super) fn as_f64(&self) -> Option<f64> {
        match self {
            FieldVal::Number(n) => n.expose_secret().parse().ok(),
            _ => None,
        }
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            FieldVal::Str(s) => Some(s.expose_secret().as_str()),
            _ => None,
        }
    }
}

/// One JSON node of a field value, objects as ordered entry lists.
enum Node {
    Null,
    Bool(bool),
    /// Decimal text, as `serde_json::Number` prints it.
    Number(SecretString),
    String(SecretString),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl Node {
    fn is_null(&self) -> bool {
        matches!(self, Node::Null)
    }

    /// Compact JSON text, as `serde_json::Value`'s `Display` writes it, keys in entry order.
    fn write<W: fmt::Write>(&self, out: &mut W) -> fmt::Result {
        match self {
            Node::Null => out.write_str("null"),
            Node::Bool(b) => out.write_str(if *b { "true" } else { "false" }),
            Node::Number(n) => out.write_str(n.expose_secret()),
            Node::String(s) => write_json_str(s.expose_secret(), out),
            Node::Array(items) => {
                out.write_char('[')?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.write_char(',')?;
                    }
                    item.write(out)?;
                }
                out.write_char(']')
            }
            Node::Object(entries) => {
                out.write_char('{')?;
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.write_char(',')?;
                    }
                    write_json_str(k, out)?;
                    out.write_char(':')?;
                    v.write(out)?;
                }
                out.write_char('}')
            }
        }
    }

    /// Length of [`Node::write`]'s text.
    fn text_len(&self) -> Result<usize, fmt::Error> {
        struct Count(usize);
        impl fmt::Write for Count {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0 += s.len();
                Ok(())
            }
        }
        let mut c = Count(0);
        self.write(&mut c)?;
        Ok(c.0)
    }
}

/// A JSON string literal with serde_json's escaping.
///
/// Written straight into `out` through the serializer: no intermediate copy of `s` is made
/// (a `Value::String(s.to_owned()).to_string()` would leave two plain ones).
fn write_json_str<W: fmt::Write>(s: &str, out: &mut W) -> fmt::Result {
    struct Sink<'a, W>(&'a mut W);
    impl<W: fmt::Write> std::io::Write for Sink<'_, W> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            // serde_json writes whole `&str` pieces and escape sequences, so each write is
            // valid UTF-8 on its own.
            let text = std::str::from_utf8(buf)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            self.0
                .write_str(text)
                .map_err(|_| std::io::Error::other("sink refused text"))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Sink(out), s).map_err(|_| fmt::Error)
}

/// Fold repeated keys the way an insertion-ordered map does: each key stays at its first
/// position and takes its last value.
fn dedup_entries(entries: Vec<(String, Node)>) -> Vec<(String, Node)> {
    let mut slot: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut out: Vec<(String, Node)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        match slot.get(&k) {
            Some(&i) => out[i].1 = v,
            None => {
                slot.insert(k.clone(), out.len());
                out.push((k, v));
            }
        }
    }
    out
}

/// Builds a nested value, spending one of the value's node allowance per node.
struct Bounded<'a>(&'a Cell<usize>);

impl Bounded<'_> {
    fn spend<E: de::Error>(&self) -> Result<(), E> {
        match self.0.get().checked_sub(1) {
            Some(left) => {
                self.0.set(left);
                Ok(())
            }
            None => Err(limit("a field value holds too many elements".to_owned())),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Bounded<'_> {
    type Value = Node;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Node, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Bounded<'_> {
    type Value = Node;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Node, E> {
        self.spend()?;
        Ok(Node::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Node, E> {
        self.spend()?;
        Ok(Node::Number(SecretString::new(v.to_string())))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Node, E> {
        self.spend()?;
        Ok(Node::Number(SecretString::new(v.to_string())))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Node, E> {
        self.spend()?;
        Ok(serde_json::Number::from_f64(v).map_or(Node::Null, |n| {
            Node::Number(SecretString::new(n.to_string()))
        }))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Node, E> {
        self.spend()?;
        Ok(Node::String(SecretString::new(v.to_owned())))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Node, E> {
        self.spend()?;
        Ok(Node::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Node, A::Error> {
        self.spend()?;
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(Bounded(self.0))? {
            out.push(v);
        }
        Ok(Node::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Node, A::Error> {
        self.spend()?;
        let mut out = Vec::new();
        while let Some(k) = a.next_key::<String>()? {
            // A repeated key's earlier value is folded away by `dedup_entries`; its nodes stay
            // spent.
            out.push((k, a.next_value_seed(Bounded(self.0))?));
        }
        Ok(Node::Object(dedup_entries(out)))
    }
}

impl<'de> Deserialize<'de> for FieldValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FieldValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            absent_scalars!();
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<FieldValue, A::Error> {
                drain_seq(a).map(|()| FieldValue(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<FieldValue, A::Error> {
                let nodes = Cell::new(MAX_VALUE_NODES);
                let mut entries = Vec::new();
                while let Some(key) = a.next_key::<String>()? {
                    if entries.len() >= MAX_VALUE_KEYS {
                        return Err(limit("a field value holds too many keys".to_owned()));
                    }
                    entries.push((key, a.next_value_seed(Bounded(&nodes))?));
                }
                let Some((key, node)) = dedup_entries(entries)
                    .into_iter()
                    .find(|(_, v)| !v.is_null())
                else {
                    return Ok(FieldValue(None));
                };
                let value = match node {
                    Node::Bool(b) => FieldVal::Bool(b),
                    Node::Number(n) => FieldVal::Number(n),
                    Node::String(s) => FieldVal::Str(s),
                    composite => {
                        // Measured first, so the text (an `sshKey` private key, say) is built
                        // in one allocation that never reallocates and leaves pieces behind.
                        let render = || -> Result<_, fmt::Error> {
                            let mut text =
                                Zeroizing::new(String::with_capacity(composite.text_len()?));
                            composite.write(&mut *text)?;
                            Ok(text)
                        };
                        let mut text = render()
                            .map_err(|_| de::Error::custom("a field value cannot be rendered"))?;
                        FieldVal::Str(SecretString::new(std::mem::take(&mut *text)))
                    }
                };
                let text = match &value {
                    FieldVal::Str(s) => s.expose_secret().len(),
                    _ => 0,
                };
                charge_text(key.len().saturating_add(text))?;
                Ok(FieldValue(Some((key, value))))
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------------------------------------
// Objects
// ---------------------------------------------------------------------------------------------

/// Reads an object key as the matching name from a fixed list, without copying it.
struct KeyIn(&'static [&'static str]);

impl<'de> DeserializeSeed<'de> for KeyIn {
    type Value = Option<&'static str>;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for KeyIn {
    type Value = Option<&'static str>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.0.iter().copied().find(|k| *k == v))
    }
}

/// What reading one key's value took: its charges and where the sink stood before it.
type Taken = Option<(Cost, super::SinkMark)>;

/// Read the value of a named key into `slot`. When the key was seen before in the same object,
/// the earlier value is dropped and its charges (and any items converted from it) are given
/// back first, so the last value wins and a repeated key never holds two values' worth.
fn read_slot<'de, A: MapAccess<'de>, T: Deserialize<'de> + Default>(
    a: &mut A,
    slot: &mut T,
    taken: &mut Taken,
) -> Result<(), A::Error> {
    if let Some((cost, mark)) = taken.take() {
        *slot = T::default();
        release(cost);
        super::sink_rollback(mark);
    }
    let (before, mark) = (spent(), super::sink_mark());
    *slot = a.next_value()?;
    *taken = Some((spent().minus(before), mark));
    Ok(())
}

/// `Deserialize` for a struct of lenient fields: named keys are read with [`read_slot`] (last
/// wins), every other key is skipped unbuilt.
macro_rules! lenient_struct {
    ($ty:ident { $($field:ident = $key:literal),* $(,)? }) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $ty;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<$ty, A::Error> {
                        const KEYS: &[&str] = &[$($key),*];
                        let mut out = <$ty>::default();
                        $( let mut $field: Taken = None; )*
                        while let Some(key) = a.next_key_seed(KeyIn(KEYS))? {
                            match key {
                                $( Some($key) => read_slot(&mut a, &mut out.$field, &mut $field)?, )*
                                _ => {
                                    a.next_value::<IgnoredAny>()?;
                                }
                            }
                        }
                        Ok(out)
                    }
                }
                d.deserialize_map(V)
            }
        }
    };
}

lenient_struct!(PHist {
    value = "value",
    time = "time",
});

#[derive(Debug, Default)]
pub(super) struct PField {
    pub(super) title: OStr,
    pub(super) id: OStr,
    pub(super) value: FieldValue,
}
lenient_struct!(PField {
    title = "title",
    id = "id",
    value = "value",
});

#[derive(Debug, Default)]
pub(super) struct PSection {
    pub(super) title: OStr,
    pub(super) fields: List<PField, FIELDS>,
}
lenient_struct!(PSection {
    title = "title",
    fields = "fields",
});

#[derive(Debug, Default)]
pub(super) struct PLogin {
    pub(super) value: SStr,
    pub(super) designation: OStr,
    pub(super) field_type: OStr,
}
lenient_struct!(PLogin {
    value = "value",
    designation = "designation",
    field_type = "fieldType",
});

#[derive(Debug, Default)]
pub(super) struct PDetails {
    pub(super) login_fields: List<PLogin, FIELDS>,
    pub(super) password: SStr,
    pub(super) notes_plain: SStr,
    pub(super) sections: List<PSection, SECTIONS>,
    pub(super) password_history: Hist,
}
lenient_struct!(PDetails {
    login_fields = "loginFields",
    password = "password",
    notes_plain = "notesPlain",
    sections = "sections",
    password_history = "passwordHistory",
});

#[derive(Debug, Default)]
pub(super) struct POverview {
    pub(super) title: OStr,
    pub(super) url: SStr,
    pub(super) tags: Tags,
}
lenient_struct!(POverview {
    title = "title",
    url = "url",
    tags = "tags",
});

#[derive(Debug, Default)]
pub(super) struct PItem {
    pub(super) state: OStr,
    pub(super) category_uuid: OStr,
    pub(super) created_at: OU64,
    pub(super) fav_index: OU64,
    pub(super) overview: LStruct<POverview>,
    pub(super) details: LStruct<PDetails>,
}
lenient_struct!(PItem {
    state = "state",
    category_uuid = "categoryUuid",
    created_at = "createdAt",
    fav_index = "favIndex",
    overview = "overview",
    details = "details",
});

/// The `items` array of a vault: each element is handed to `super::sink_item` as it is read,
/// and the per-item accounting starts over for the next one.
#[derive(Debug, Default)]
struct Items;

impl<'de> Deserialize<'de> for Items {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Items;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            absent_scalars!();
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Items, A::Error> {
                loop {
                    begin_item();
                    let Some(LStruct(item)) = a.next_element::<LStruct<PItem>>()? else {
                        break;
                    };
                    super::sink_item(item).map_err(|()| de::Error::custom("import stopped"))?;
                }
                begin_item();
                Ok(Items)
            }
            fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<Items, A::Error> {
                drain_map(a).map(|()| Items)
            }
        }
        d.deserialize_any(V)
    }
}

// The three structs below are read only for the side effect of their `items`.
#[derive(Debug, Default)]
#[allow(dead_code)]
struct PVault {
    items: Items,
}
lenient_struct!(PVault { items = "items" });

#[derive(Debug, Default)]
#[allow(dead_code)]
struct PAccount {
    vaults: Each<LStruct<PVault>>,
}
lenient_struct!(PAccount { vaults = "vaults" });

/// The whole `export.data`. Reading it runs `super::sink_item` for every item.
#[derive(Debug, Default)]
#[allow(dead_code)]
pub(super) struct PRoot {
    accounts: Each<LStruct<PAccount>>,
}
lenient_struct!(PRoot {
    accounts = "accounts"
});

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() {
        reset();
        begin_item();
    }

    #[test]
    fn a_field_value_keeps_one_string_not_a_tree() {
        fresh();
        let numbers = format!("[{}]", vec!["0"; 9_990].join(","));
        let json = format!(r#"{{"title":"a","value":{{"string":{numbers},"z":[1]}}}}"#);
        let f: PField = serde_json::from_str(&json).unwrap();
        let Some((key, FieldVal::Str(text))) = f.value.0 else {
            panic!("expected one string entry");
        };
        let text = text.expose_secret().clone();
        // Document order: `string` comes first.
        assert_eq!(key, "string");
        assert_eq!(spent().text, 1 + key.len() + text.len());
    }

    #[test]
    fn history_keeps_only_the_charge_of_kept_entries() {
        fresh();
        let entries: Vec<String> = (0..1_000)
            .map(|i| format!(r#"{{"value":"{}","time":{i}}}"#, "v".repeat(i % 7 + 1)))
            .collect();
        let h: Hist = serde_json::from_str(&format!("[{}]", entries.join(","))).unwrap();
        assert_eq!(h.0.len(), MAX_HISTORY);
        assert_eq!(
            spent().text,
            h.0.iter()
                .map(|(_, v)| v.expose_secret().len())
                .sum::<usize>()
        );
    }

    #[test]
    fn a_repeated_key_releases_what_the_earlier_value_charged() {
        fresh();
        let json = r#"{"notesPlain":"0123456789","sections":[{"title":"abc","fields":[0,0,0]},0],
            "notesPlain":"xy","sections":[{"fields":[{}]}]}"#;
        let d: PDetails = serde_json::from_str(json).unwrap();
        assert_eq!(d.notes_plain.as_str(), "xy");
        assert_eq!(d.sections.0.len(), 1);
        assert_eq!(
            spent(),
            Cost {
                text: 2,
                fields: 1,
                sections: 1,
                tags: 0
            }
        );
    }

    #[test]
    fn a_login_field_type_is_charged_and_a_repeat_releases_the_earlier_value() {
        fresh();
        let l: PLogin = serde_json::from_str(r#"{"fieldType":"PPPP"}"#).unwrap();
        assert_eq!(l.field_type.as_str(), "PPPP");
        assert_eq!(spent().text, 4);
        fresh();
        let l: PLogin =
            serde_json::from_str(r#"{"fieldType":"TTTTTTTT","fieldType":"P"}"#).unwrap();
        assert_eq!(l.field_type.as_str(), "P");
        assert_eq!(spent().text, 1);
    }

    /// The escaping of `write_json_str` is serde_json's own, byte for byte.
    #[test]
    fn json_string_escaping_matches_serde_json() {
        for text in [
            "plain",
            "quo\"te",
            "back\\slash",
            "\u{0}\u{1}\u{8}\t\n\u{c}\r\u{1f}\u{7f}",
            "caf\u{e9} \u{4e2d}\u{6587} \u{1f512} \u{2028}",
            "-----BEGIN KEY-----\nabc\n-----END KEY-----\n",
            "",
        ] {
            let mut ours = String::new();
            write_json_str(text, &mut ours).unwrap();
            assert_eq!(ours, serde_json::Value::String(text.to_owned()).to_string());
        }
    }

    #[test]
    fn a_composite_value_renders_like_serde_json_in_one_allocation() {
        fresh();
        let json = r#"{"title":"k","value":{"string":["a\"b",1,2.50,-3,true,null,{"k":"\n"}]}}"#;
        let f: PField = serde_json::from_str(json).unwrap();
        let (_, FieldVal::Str(text)) = f.value.0.unwrap() else {
            panic!("expected text");
        };
        let text = text.expose_secret();
        assert_eq!(text, r#"["a\"b",1,2.5,-3,true,null,{"k":"\n"}]"#);
        assert_eq!(text.len(), text.capacity());
    }

    #[test]
    fn numbers_keep_their_text_and_conversions() {
        fresh();
        for (json, i, f) in [
            ("202912", Some(202_912), Some(202_912.0)),
            ("-5", Some(-5), Some(-5.0)),
            ("1.5", None, Some(1.5)),
            ("18446744073709551615", None, Some(18446744073709551615.0)),
        ] {
            let p: PField =
                serde_json::from_str(&format!(r#"{{"value":{{"n":{json}}}}}"#)).unwrap();
            let (_, v) = p.value.0.unwrap();
            assert_eq!((v.as_i64(), v.as_f64()), (i, f), "{json}");
        }
    }

    const MARK: &str = "S3CR3T-MARKER-7f3a";

    fn is_secret<T: 'static>() -> bool {
        use std::any::TypeId;
        let t = TypeId::of::<T>();
        t == TypeId::of::<SStr>() || t == TypeId::of::<SecretString>()
    }

    /// Compile-time shape: the secret fields of the model are the secret types.
    #[test]
    fn secret_fields_have_secret_types() {
        fn of<T: 'static>(_: &T) -> bool {
            is_secret::<T>()
        }
        let (l, d, h, f) = (
            PLogin::default(),
            PDetails::default(),
            PHist::default(),
            FieldValue::default(),
        );
        assert!(of(&l.value) && of(&d.password) && of(&d.notes_plain) && of(&h.value));
        let _: &Vec<(u64, SecretString)> = &Hist::default().0;
        let _: Option<&(String, FieldVal)> = f.0.as_ref();
        let _ = FieldVal::Str(SecretString::new(String::new()));
    }

    #[test]
    fn debug_of_the_model_never_prints_a_secret() {
        fresh();
        let json = format!(
            r#"{{"state":"active","overview":{{"title":"t"}},"details":{{
                "loginFields":[{{"value":"{MARK}-login","designation":"password"}}],
                "password":"{MARK}-pw","notesPlain":"{MARK}-note",
                "passwordHistory":[{{"value":"{MARK}-old","time":1}}],
                "sections":[{{"title":"s","fields":[
                    {{"title":"a","value":{{"concealed":"{MARK}-c"}}}},
                    {{"title":"b","value":{{"creditCardNumber":4111111111111111}}}},
                    {{"title":"c","value":{{"string":["{MARK}-arr",{{"k":"{MARK}-obj"}}]}}}}]}}]}}}}"#
        );
        let item: PItem = serde_json::from_str(&json).unwrap();
        let shown = format!("{item:?} {:#?}", item.details);
        assert!(!shown.contains(MARK), "{shown}");
        assert!(!shown.contains("4111111111111111"), "{shown}");
        assert!(shown.contains("REDACTED"));
        // The text really was read.
        assert_eq!(item.details.0.password.as_str(), format!("{MARK}-pw"));
    }
}
