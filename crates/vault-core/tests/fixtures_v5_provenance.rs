//! Where the `v5-from-*` and `v5-twin-*` fixtures (01 §9) came from, and the check that
//! they are what this build's upgrade makes.
//!
//! **These generators read formats below 5. They are deleted together with formats 1 to 4,
//! and must never be rerun once packages 2 and 3 have pinned the bytes of these files**
//! (golden bytes and golden merges): every one refuses to write over a file that exists
//! ([`write_new`]). The non-ignored tests below go with them: they show, while this build
//! still reads the old fixtures, that each committed file holds what the upgrade of its
//! source gives today. The tests that outlive formats 1 to 4 are in `tests/fixtures_v5.rs`.
//!
//! - `v5-from-<old>.vault`: the committed `<old>.vault` unlocked with its password, the
//!   device set to [`UPGRADER`], `upgrade_format`, `serialize` (the path a user's vault
//!   took). `v5-from-v1-attach.vault.attachments/` holds the source's two blobs, byte for
//!   byte (a blob binds the vault id, not the file version).
//! - `v5-twin-base`, `v5-twin-a`, `v5-twin-b`: [`twin_ancestor`] builds ONE vault at
//!   format 4 through the public API (the committed `v4-empty.vault` filled; `create` makes
//!   version 5 vaults); its saved bytes are unlocked three times and each copy upgraded on
//!   its own, as three Macs would: the base without edits, A and B edited differently.

mod common;

use common::{assert_vault_content_eq, assert_vaults_eq, pw, secret, v4_vault};
use vault_core::attachment::new_ref;
use vault_core::format::encode_item_plain_for;
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, LockedVault, Rev, SecretString, UnlockedVault, Uuid,
};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
/// The fixtures upgraded into `v5-from-*`.
const SOURCES: [&str; 9] = [
    "v1-basic",
    "v1-attach",
    "v1-icon",
    "v2-trash-legacy",
    "v2-field-icon",
    "v3-meta",
    "v4-basic",
    "v4-epoch",
    "v4-meta",
];
/// The device of every upgrade into `v5-from-*`; the clock it passed (unused by the upgrade).
const UPGRADER: [u8; 16] = [0x55; 16];
const UPGRADE_CLOCK: u64 = 1_700_000_001_000;

// The twins: devices, items, fields, the attachment, the stamps.
const DEV_BASE: [u8; 16] = [0x70; 16];
const DEV_A: [u8; 16] = [0x7A; 16];
const DEV_B: [u8; 16] = [0x7B; 16];
const TW_LOGIN: [u8; 16] = [0x60; 16];
const TW_NOTE: [u8; 16] = [0x61; 16];
const TW_TRASHED: [u8; 16] = [0x62; 16];
const TW_SPARE: [u8; 16] = [0x63; 16];
const TW_MADE: [u8; 16] = [0x64; 16];
const TW_USERNAME: [u8; 16] = [0x65; 16];
const TW_PASSWORD: [u8; 16] = [0x66; 16];
const TW_PIN: [u8; 16] = [0x67; 16];
const TW_OLD: [u8; 16] = [0x68; 16];
const TW_NOTES: [u8; 16] = [0x69; 16];
const TW_TRASHED_PIN: [u8; 16] = [0x6A; 16];
const TW_SPARE_MAIL: [u8; 16] = [0x6B; 16];
const TW_MADE_PASSWORD: [u8; 16] = [0x6C; 16];
const TW_ATT: [u8; 16] = [0x6D; 16];
const TW: u64 = 1_700_000_000_300;

fn id(bytes: [u8; 16]) -> Uuid {
    Uuid::from_bytes(bytes)
}

fn field(fid: [u8; 16], name: &str, kind: FieldKind, value: &str, now: u64) -> Field {
    let mut f = Field::new(name, kind, secret(value), now);
    f.id = id(fid);
    f
}

fn open(bytes: &[u8], device: [u8; 16]) -> UnlockedVault {
    let mut v = LockedVault::parse(bytes).unwrap().unlock(&pw()).unwrap();
    v.set_device_id(id(device));
    v
}

fn upgrade(mut v: UnlockedVault) -> UnlockedVault {
    assert!(v.header().format_version < 5);
    v.upgrade_format(&pw(), UPGRADE_CLOCK).unwrap();
    assert_eq!(v.header().format_version, 5);
    v
}

/// `<name>.vault` upgraded by [`UPGRADER`], in memory.
fn upgraded(name: &str) -> UnlockedVault {
    let bytes = std::fs::read(format!("{DIR}/{name}.vault")).unwrap();
    upgrade(open(&bytes, UPGRADER))
}

fn committed(name: &str) -> UnlockedVault {
    let bytes = std::fs::read(format!("{DIR}/{name}.vault")).unwrap();
    assert_eq!(&bytes[4..6], &[0, 5], "{name}");
    LockedVault::parse(&bytes).unwrap().unlock(&pw()).unwrap()
}

/// Writes a fixture that does not exist yet; these files are frozen once written.
fn write_new(path: &str, bytes: &[u8]) {
    let frozen = "frozen: packages 2 and 3 pin these bytes; never regenerate (01 §9)";
    assert!(
        !std::path::Path::new(path).exists(),
        "{path} exists, {frozen}"
    );
    std::fs::write(path, bytes).unwrap();
}

#[test]
#[ignore]
fn regenerate_v5_from_fixtures() {
    for name in SOURCES {
        write_new(
            &format!("{DIR}/v5-from-{name}.vault"),
            &upgraded(name).serialize(),
        );
    }
    let to = format!("{DIR}/v5-from-v1-attach.vault.attachments");
    std::fs::create_dir(&to).unwrap();
    for blob in std::fs::read_dir(format!("{DIR}/v1-attach.vault.attachments")).unwrap() {
        let blob = blob.unwrap();
        let name = blob.file_name().into_string().unwrap();
        write_new(
            &format!("{to}/{name}"),
            &std::fs::read(blob.path()).unwrap(),
        );
    }
}

/// The common ancestor at format 4, saved: a login whose password was set four times and
/// its PIN twice (history), the record of the first password deleted (a legacy
/// `removed_history` stamp), a field removed (a `removed_fields` marker) and an attachment
/// reference (metadata only, no blob); a note; an item in the trash; a spare login.
fn twin_ancestor() -> Vec<u8> {
    let mut v = v4_vault();
    v.set_device_id(id(DEV_BASE));
    let mut login = Item::new("Shared login", id(DEV_BASE), TW);
    login.id = id(TW_LOGIN);
    login.tags = vec!["login".into()];
    login.fields = vec![
        field(
            TW_USERNAME,
            "username",
            FieldKind::Text,
            "chris@example.com",
            TW,
        ),
        field(TW_PASSWORD, "password", FieldKind::Password, "p0", TW),
        field(TW_PIN, "pin", FieldKind::Pin, "1111", TW),
        field(TW_OLD, "old", FieldKind::Text, "to be removed", TW),
    ];
    let login = v.insert(login, TW);
    for (n, value) in ["p1", "p2", "p3"].into_iter().enumerate() {
        let now = TW + 1 + n as u64;
        v.set_field(login, id(TW_PASSWORD), secret(value), now)
            .unwrap();
    }
    v.set_field(login, id(TW_PIN), secret("2222"), TW + 4)
        .unwrap();
    v.remove_history_entry(login, TW + 1, TW + 5).unwrap();
    v.remove_field(login, id(TW_OLD), TW + 6).unwrap();
    let mut att = new_ref("receipt.pdf", 1234, TW + 7).unwrap();
    att.id = id(TW_ATT);
    v.add_attachment_ref(login, att, TW + 7).unwrap();

    let mut note = Item::new("Shared note", id(DEV_BASE), TW);
    note.id = id(TW_NOTE);
    note.fields = vec![field(
        TW_NOTES,
        "notes",
        FieldKind::Notes,
        "first draft",
        TW,
    )];
    v.insert(note, TW);
    let mut gone = Item::new("Trashed at 4", id(DEV_BASE), TW);
    gone.id = id(TW_TRASHED);
    gone.fields = vec![field(TW_TRASHED_PIN, "pin", FieldKind::Pin, "0000", TW)];
    let gone = v.insert(gone, TW);
    v.delete(gone, TW + 8).unwrap();
    let mut spare = Item::new("Spare login", id(DEV_BASE), TW);
    spare.id = id(TW_SPARE);
    spare.fields = vec![field(
        TW_SPARE_MAIL,
        "email",
        FieldKind::Email,
        "spare@example.com",
        TW,
    )];
    v.insert(spare, TW);
    assert_eq!(v.header().format_version, 4);
    v.serialize()
}

/// Twin A: the password edited, the record of `p1` deleted by id, an item added (whose
/// password changed once at 5, so its record has a random id).
fn twin_a(ancestor: &[u8]) -> UnlockedVault {
    let mut v = upgrade(open(ancestor, DEV_A));
    let login = id(TW_LOGIN);
    v.set_field(login, id(TW_PASSWORD), secret("a-5"), TW + 21)
        .unwrap();
    let held = &v.get(login).unwrap().history;
    let p1 = held.iter().find(|h| h.value.expose_secret() == "p1");
    let p1 = p1.and_then(|h| h.rev.clone()).expect("the record of p1");
    v.remove_history_entry_by_rev(login, &p1, TW + 22).unwrap();
    let mut made = Item::new("Made on A", id(DEV_A), TW + 23);
    made.id = id(TW_MADE);
    made.fields = vec![field(
        TW_MADE_PASSWORD,
        "password",
        FieldKind::Password,
        "m0",
        TW + 23,
    )];
    let made = v.insert(made, TW + 23);
    v.set_field(made, id(TW_MADE_PASSWORD), secret("m1"), TW + 24)
        .unwrap();
    v
}

/// Twin B: the same password edited to another value later than A, the note edited, the
/// spare login moved to the trash.
fn twin_b(ancestor: &[u8]) -> UnlockedVault {
    let mut v = upgrade(open(ancestor, DEV_B));
    v.set_field(id(TW_LOGIN), id(TW_PASSWORD), secret("b-5"), TW + 25)
        .unwrap();
    v.set_field(id(TW_NOTE), id(TW_NOTES), secret("edited on B"), TW + 26)
        .unwrap();
    v.delete(id(TW_SPARE), TW + 27).unwrap();
    v
}

#[test]
#[ignore]
fn regenerate_v5_twin_fixtures() {
    let ancestor = twin_ancestor();
    let base = upgrade(open(&ancestor, DEV_BASE));
    write_new(&format!("{DIR}/v5-twin-base.vault"), &base.serialize());
    write_new(
        &format!("{DIR}/v5-twin-a.vault"),
        &twin_a(&ancestor).serialize(),
    );
    write_new(
        &format!("{DIR}/v5-twin-b.vault"),
        &twin_b(&ancestor).serialize(),
    );
}

/// The UUID version nibble of a value id is 5 (`Rev::is_derived`, which is not public),
/// read through the public payload encoder. Nothing of the id is printed.
fn is_derived(rev: &Rev) -> bool {
    use ciborium::Value;
    let mut probe = Item::new("", Uuid::nil(), 1);
    let mut f = Field::new("", FieldKind::Text, SecretString::new(String::new()), 1);
    f.rev = Some(rev.clone());
    probe.fields.push(f);
    let payload = encode_item_plain_for(5, &probe);
    let key = |name: &str, map: &[(Value, Value)]| -> Value {
        let hit = map.iter().find(|(k, _)| k == &Value::Text(name.into()));
        hit.map(|(_, v)| v.clone()).expect("key")
    };
    let Ok(Value::Map(item)) = ciborium::from_reader::<Value, _>(&payload[..]) else {
        panic!("payload")
    };
    let Value::Array(fields) = key("fields", &item) else {
        panic!("fields")
    };
    let Value::Map(f) = &fields[0] else {
        panic!("field")
    };
    let Value::Bytes(b) = key("rev", f) else {
        panic!("rev")
    };
    b.len() == 16 && b[6] >> 4 == 5
}

/// Header facts the upgrade decides (the slot wrapping has fresh nonces and differs).
fn assert_same_header(a: &UnlockedVault, b: &UnlockedVault, name: &str) {
    let (x, y) = (a.header(), b.header());
    assert_eq!(
        (x.format_version, x.vault_id, x.created_at, x.key_epoch),
        (y.format_version, y.vault_id, y.created_at, y.key_epoch),
        "{name}"
    );
    assert_eq!(
        (x.slots_modified_at, x.slots_device_id),
        (y.slots_modified_at, y.slots_device_id)
    );
    let kdf = |h: &vault_core::Header| (h.kdf.m_cost_kib, h.kdf.t_cost, h.kdf.p_cost, h.kdf.salt);
    assert_eq!(kdf(x), kdf(y), "{name}");
    assert_eq!(
        (&x.extras, &x.kdf_extras),
        (&y.extras, &y.kdf_extras),
        "{name}"
    );
    let slots = |v: &UnlockedVault| v.slots().collect::<Vec<_>>();
    assert_eq!(slots(a), slots(b), "{name}");
}

/// Attachment references, the random members (key, chunk nonces) only when `one_source`:
/// both sides read the same committed reference, not two made by `new_ref`.
fn assert_same_attachments(a: &UnlockedVault, b: &UnlockedVault, one_source: bool) {
    for (x, y) in a.items_including_deleted().zip(b.items_including_deleted()) {
        assert_eq!(x.attachments.len(), y.attachments.len());
        for (r, s) in x.attachments.iter().zip(&y.attachments) {
            assert_eq!(
                (r.id, &r.name, r.size, r.added_at, &r.extras),
                (s.id, &s.name, s.size, s.added_at, &s.extras)
            );
            assert_eq!(r.chunk_count(), s.chunk_count());
            let same = *r.key == *s.key && r.chunk_nonces == s.chunk_nonces;
            assert!(!one_source || same, "attachment key of {}", x.title);
        }
    }
}

#[test]
fn each_v5_from_fixture_is_its_source_upgraded_today() {
    for name in SOURCES {
        let (file, fresh) = (committed(&format!("v5-from-{name}")), upgraded(name));
        assert_same_header(&file, &fresh, name);
        // Every id the upgrade gives is derived, so all of them compare equal.
        assert_vaults_eq(&file, &fresh);
        assert_same_attachments(&file, &fresh, true);
        for item in file.items_including_deleted() {
            let fields = item.fields.iter().filter_map(|f| f.rev.as_ref());
            let entries = item.history.iter().filter_map(|h| h.rev.as_ref());
            assert!(
                fields.chain(entries).all(is_derived),
                "{name}: {}",
                item.title
            );
            assert!(item.fields.iter().all(|f| f.prior.is_empty()));
            assert!(item.removed_history_ids.is_empty());
        }
    }
    let blobs = |dir: &str| {
        let mut all: Vec<_> = std::fs::read_dir(format!("{DIR}/{dir}"))
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.file_name(), std::fs::read(e.path()).unwrap()))
            .collect();
        all.sort();
        all
    };
    let source = blobs("v1-attach.vault.attachments");
    assert_eq!(source.len(), 2);
    assert!(
        source == blobs("v5-from-v1-attach.vault.attachments"),
        "blob bytes"
    );
}

/// Two ids at one place: the same when derived, both random otherwise.
fn assert_same_rev(a: Option<&Rev>, b: Option<&Rev>, what: &str) {
    let (a, b) = (a.expect(what), b.expect(what));
    assert!(
        is_derived(a) == is_derived(b),
        "{what}: derived on one side only"
    );
    assert!(!is_derived(a) || a == b, "{what}: derived ids differ");
}

/// Content equal and every id equal where the upgrade derives it; random ids by structure.
fn assert_same_twin(file: &UnlockedVault, fresh: &UnlockedVault, name: &str) {
    assert_same_header(file, fresh, name);
    assert_vault_content_eq(file, fresh);
    assert_same_attachments(file, fresh, false);
    for (x, y) in file
        .items_including_deleted()
        .zip(fresh.items_including_deleted())
    {
        for (f, g) in x.fields.iter().zip(&y.fields) {
            assert_same_rev(f.rev.as_ref(), g.rev.as_ref(), &f.name);
            assert_eq!(f.prior.len(), g.prior.len());
            for (p, q) in f.prior.iter().zip(&g.prior) {
                assert_eq!(p.1, q.1);
                assert_same_rev(Some(&p.0), Some(&q.0), "prior");
            }
        }
        fn sorted(item: &Item) -> Vec<&vault_core::HistoryEntry> {
            let mut all: Vec<_> = item.history.iter().collect();
            all.sort_by_key(|h| (h.replaced_at, h.value.expose_secret().clone(), h.field_id));
            all
        }
        for (h, k) in sorted(x).into_iter().zip(sorted(y)) {
            assert_same_rev(h.rev.as_ref(), k.rev.as_ref(), "history entry");
        }
        fn marks(item: &Item) -> Vec<&vault_core::HistoryTombstone> {
            let mut all: Vec<_> = item.removed_history_ids.iter().collect();
            all.sort_by(|m, n| (m.removed_at, &m.rev).cmp(&(n.removed_at, &n.rev)));
            all
        }
        assert_eq!(marks(x).len(), marks(y).len(), "{name}: markers");
        for (m, n) in marks(x).into_iter().zip(marks(y)) {
            assert_eq!(m.removed_at, n.removed_at);
            assert_same_rev(Some(&m.rev), Some(&n.rev), "marker");
        }
    }
}

#[test]
fn the_twins_are_one_format_4_vault_upgraded_three_times_and_edited_apart() {
    let ancestor = twin_ancestor();
    let base = upgrade(open(&ancestor, DEV_BASE));
    let pairs = [
        ("v5-twin-base", base),
        ("v5-twin-a", twin_a(&ancestor)),
        ("v5-twin-b", twin_b(&ancestor)),
    ];
    for (name, fresh) in &pairs {
        assert_same_twin(&committed(name), fresh, name);
    }
    // The base holds derived ids only, so it is equal in every id.
    assert_vaults_eq(&committed("v5-twin-base"), &pairs[0].1);
}
