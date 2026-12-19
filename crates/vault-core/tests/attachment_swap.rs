//! `attachment_refs` / `replace_attachment_refs` (02 "attachments", 03 §1.2; security review
//! 2026-11-28 L-29): swapping every reference for a re-sealed one, all or nothing, and how
//! the swap travels through a merge.

mod common;

use common::*;
use vault_core::attachment::{MAX_ATTACHMENT_SIZE, new_ref};
use vault_core::format::encode_item_plain_for;
use vault_core::{
    AttachmentRef, AttachmentTombstone, ExposeSecret, Item, ItemIcon, KdfParams, LockedVault,
    ResealRefusal, SecretString, SecretVec, SlotKind, TamperKind, UnlockedVault, Uuid, VaultError,
};

const T0: u64 = 1_000;
/// When the swap under test happens.
const T_SWAP: u64 = 2_000;

fn dev_a() -> Uuid {
    Uuid::from_u128(0xAAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA_AAAA)
}

fn dev_b() -> Uuid {
    Uuid::from_u128(0xBBBB_BBBB_BBBB_BBBB_BBBB_BBBB_BBBB_BBBB)
}

/// Adds `n` references to `item`, one per millisecond from `at`, and returns them.
fn add_refs(v: &mut UnlockedVault, item: Uuid, n: u64, at: u64) -> Vec<AttachmentRef> {
    (0..n)
        .map(|i| {
            let r = new_ref(&format!("f{i}.bin"), 10 + i, at + i).unwrap();
            v.add_attachment_ref(item, r.clone(), at + i).unwrap();
            r
        })
        .collect()
}

/// A vault (device A) with one sample item at `T0` holding `n` references added from
/// `T0 + 100` on, so the item's stamp is `T0 + 100 + n - 1`.
fn vault_with_refs(n: u64) -> (UnlockedVault, Uuid, Vec<AttachmentRef>) {
    let mut v = new_vault();
    v.set_device_id(dev_a());
    let item = v.insert(sample_item(1, T0), T0);
    let refs = add_refs(&mut v, item, n, T0 + 100);
    (v, item, refs)
}

/// What a re-seal hands back (03 §1.2): new id, key and nonces; same name, size, `added_at`.
fn resealed(old: &AttachmentRef) -> AttachmentRef {
    let new = new_ref(&old.name, old.size, old.added_at).unwrap();
    assert_ne!(new.id, old.id);
    new
}

fn same_ref(a: &AttachmentRef, b: &AttachmentRef) -> bool {
    a.id == b.id
        && a.name == b.name
        && a.size == b.size
        && a.key.as_ref() == b.key.as_ref()
        && a.chunk_nonces == b.chunk_nonces
        && a.added_at == b.added_at
        && a.extras == b.extras
}

fn ref_ids(v: &UnlockedVault, item: Uuid) -> Vec<Uuid> {
    let item = v.get(item).unwrap();
    item.attachments.iter().map(|a| a.id).collect()
}

/// The vault's state independent of `serialize`'s fresh nonces: the header and every item's
/// `(id, modified_at, canonical plaintext)`, reference keys and tombstones included.
type Items = Vec<(Uuid, u64, Vec<u8>)>;

fn items_of(v: &UnlockedVault) -> Items {
    let version = v.header().format_version;
    v.items_including_deleted()
        .map(|i| {
            (
                i.id,
                i.modified_at,
                encode_item_plain_for(version, i).to_vec(),
            )
        })
        .collect()
}

fn snapshot(v: &UnlockedVault) -> (vault_core::Header, Items) {
    (v.header().clone(), items_of(v))
}

fn reopen(v: &UnlockedVault, device: Uuid) -> UnlockedVault {
    let mut copy = unlock(&v.serialize()).unwrap();
    copy.set_device_id(device);
    copy
}

/// The usual rounds (tests/merge.rs): merge both ways from saved snapshots, twice, then
/// require byte-equal item content on both sides and an idempotent merge.
fn converge(a: &mut UnlockedVault, b: &mut UnlockedVault) {
    for round in 0..2 {
        let (a_snap, b_snap) = (reopen(a, dev_a()), reopen(b, dev_b()));
        a.merge_from(&b_snap).unwrap();
        b.merge_from(&a_snap).unwrap();
        assert!(!a.merge_from(&b_snap).unwrap().changed(), "round {round}");
        assert!(!b.merge_from(&a_snap).unwrap().changed(), "round {round}");
    }
    assert_eq!(items_of(a), items_of(b), "converged, byte-equal content");
    assert!(!a.merge_from(&reopen(b, dev_b())).unwrap().changed());
    assert!(!b.merge_from(&reopen(a, dev_a())).unwrap().changed());
}

fn value(v: &UnlockedVault, item: Uuid, field: &str) -> String {
    let item = v.get(item).unwrap();
    item.field(field).unwrap().value.expose_secret().clone()
}

fn malformed(result: Result<(), VaultError>, needle: &str) {
    match result {
        Err(VaultError::Malformed(m)) if m.contains(needle) => {}
        other => panic!("expected Malformed(..{needle}..), got {other:?}"),
    }
}

#[test]
fn single_swap_replaces_the_ref_leaves_a_marker_and_stamps_once() {
    let (mut v, item, refs) = vault_with_refs(1);
    let mut twin = reopen(&v, dev_a());
    let old = &refs[0];
    let new = resealed(old);
    assert_eq!(v.get(item).unwrap().modified_at, T0 + 100);

    v.replace_attachment_refs(&[(item, old.id, new.clone())], T_SWAP)
        .unwrap();

    let it = v.get(item).unwrap();
    assert_eq!(it.attachments.len(), 1);
    assert!(same_ref(&it.attachments[0], &new));
    assert_eq!(it.attachments[0].added_at, old.added_at);
    let marker = AttachmentTombstone {
        id: old.id,
        removed_at: T_SWAP,
    };
    assert_eq!(it.removed_attachments, [marker]);
    assert!(marker.removed_at >= old.added_at);
    assert_eq!(it.modified_at, T_SWAP);
    assert_eq!(it.device_id, dev_a());
    assert_eq!(it.fields.len(), 5, "nothing else moved");

    // The same marker and reference `remove_attachment_ref` + `add_attachment_ref` leave,
    // under one stamp instead of two.
    twin.remove_attachment_ref(item, old.id, T_SWAP).unwrap();
    twin.add_attachment_ref(item, new.clone(), T_SWAP).unwrap();
    let t = twin.get(item).unwrap();
    assert_eq!(t.removed_attachments, it.removed_attachments);
    assert!(same_ref(&t.attachments[0], &it.attachments[0]));
    assert_eq!(t.modified_at, T_SWAP + 1);

    // It is what the file holds, and `attachment_refs` now names the new reference.
    let back = reopen(&v, dev_a());
    assert_eq!(items_of(&back), items_of(&v));
    let listed: Vec<_> = back.attachment_refs().map(|(i, r)| (i, r.id)).collect();
    assert_eq!(listed, [(item, new.id)]);
}

#[test]
fn many_swaps_stamp_each_item_once_and_keep_the_canonical_order() {
    let (mut v, x, xr) = vault_with_refs(2);
    let y = v.insert(sample_item(2, T0), T0);
    let yr = add_refs(&mut v, y, 1, T0 + 200);
    let z = v.insert(sample_item(3, T0), T0);
    add_refs(&mut v, z, 1, T0 + 300);
    let z_before = encode_item_plain_for(v.header().format_version, v.get(z).unwrap()).to_vec();
    let (x_stamp, y_stamp) = (v.get(x).unwrap().modified_at, v.get(y).unwrap().modified_at);
    assert_eq!((x_stamp, y_stamp), (T0 + 101, T0 + 200));

    let (n0, n1, ny) = (resealed(&xr[0]), resealed(&xr[1]), resealed(&yr[0]));
    // Out of order on purpose, and under a clock that is far behind.
    let swaps = [
        (x, xr[1].id, n1.clone()),
        (y, yr[0].id, ny.clone()),
        (x, xr[0].id, n0.clone()),
    ];
    v.replace_attachment_refs(&swaps, 5).unwrap();

    let ix = v.get(x).unwrap();
    assert_eq!(
        ix.modified_at,
        x_stamp + 1,
        "two swaps, one stamp: previous + 1"
    );
    assert_eq!(ref_ids(&v, x), [n0.id, n1.id], "(added_at, id) order");
    let mut markers = vec![xr[0].id, xr[1].id];
    markers.sort();
    let expected: Vec<_> = markers
        .into_iter()
        .map(|id| AttachmentTombstone {
            id,
            removed_at: x_stamp + 1,
        })
        .collect();
    assert_eq!(ix.removed_attachments, expected);

    let iy = v.get(y).unwrap();
    assert_eq!(iy.modified_at, y_stamp + 1);
    assert_eq!(ref_ids(&v, y), [ny.id]);
    assert_eq!(
        encode_item_plain_for(v.header().format_version, v.get(z).unwrap()).to_vec(),
        z_before
    );

    // References sharing one `added_at` are ordered by id, whatever order the swaps came in.
    let w = v.insert(sample_item(4, T0), T0);
    let (mut w1, w2) = (
        new_ref("a", 1, T0 + 10).unwrap(),
        new_ref("b", 1, T0 + 10).unwrap(),
    );
    w1.extras = vec![(
        ciborium::Value::Text("future".into()),
        ciborium::Value::Bool(true),
    )];
    v.add_attachment_ref(w, w1.clone(), T0 + 10).unwrap();
    v.add_attachment_ref(w, w2.clone(), T0 + 10).unwrap();
    let (m1, m2) = (resealed(&w1), resealed(&w2));
    let mut sorted = [m1.id, m2.id];
    sorted.sort();
    let swaps = [(w, w1.id, m1), (w, w2.id, m2)];
    for order in [[0, 1], [1, 0]] {
        let mut copy = reopen(&v, dev_a());
        let picked = order.map(|i| swaps[i].clone());
        copy.replace_attachment_refs(&picked, T_SWAP).unwrap();
        assert_eq!(ref_ids(&copy, w), sorted);
    }
}

/// The marker must cover the reference it removes even when that reference sits ahead of the
/// clock (carried in by `insert`), and a new reference never sits ahead of its item.
#[test]
fn stamp_is_lifted_to_the_removed_ref_and_a_new_ref_is_clamped_to_it() {
    let mut v = new_vault();
    let mut item = sample_item(1, T0);
    let ahead = new_ref("ahead.bin", 3, 9_000).unwrap();
    item.attachments.push(ahead.clone());
    let id = v.insert(item, T0);
    assert_eq!(v.get(id).unwrap().modified_at, T0);

    let mut new = resealed(&ahead);
    new.added_at = 50_000;
    v.replace_attachment_refs(&[(id, ahead.id, new.clone())], T_SWAP)
        .unwrap();
    let it = v.get(id).unwrap();
    assert_eq!(it.modified_at, 9_000);
    assert_eq!(it.removed_attachments[0].removed_at, 9_000);
    assert_eq!(it.attachments[0].id, new.id);
    assert_eq!(it.attachments[0].added_at, 9_000);
}

#[test]
fn image_icon_is_repointed_in_any_spelling_and_other_icons_are_left_alone() {
    type Spell = fn(&[AttachmentRef]) -> String;
    let cases: [(&str, Spell, bool); 6] = [
        ("image", |r| r[0].id.to_string(), true),
        ("image", |r| r[0].id.to_string().to_uppercase(), true),
        ("image", |r| r[0].id.as_simple().to_string(), true),
        ("image", |r| r[1].id.to_string(), false),
        ("image", |_| "not-a-uuid".to_owned(), false),
        ("symbol", |r| r[0].id.to_string(), false),
    ];
    for (kind, spell, repointed) in cases {
        let (mut v, item, refs) = vault_with_refs(2);
        let mut icon = ItemIcon::new(kind, spell(&refs));
        icon.color = Some("#336699".into());
        icon.extras = vec![(
            ciborium::Value::Text("future".into()),
            ciborium::Value::Integer(7.into()),
        )];
        let set = icon.clone();
        v.update(item, T0 + 300, |i| i.icon = Some(set)).unwrap();
        assert_eq!(v.get(item).unwrap().icon_modified_at, Some(T0 + 300));

        let new = resealed(&refs[0]);
        v.replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
            .unwrap();
        let it = v.get(item).unwrap();
        let after = it.icon.clone().unwrap();
        if repointed {
            assert_eq!(after.value, new.id.to_string(), "lowercase hyphenated");
            assert_eq!(it.icon_modified_at, Some(T_SWAP));
            assert_eq!(it.icon_modified_at, Some(it.modified_at));
            icon.value = new.id.to_string();
        } else {
            assert_eq!(it.icon_modified_at, Some(T0 + 300), "{kind} {}", icon.value);
        }
        assert_eq!(after, icon, "kind, colour and unknown keys kept");
        assert_eq!(it.title_modified_at, Some(T0), "other attributes untouched");
    }
}

#[test]
fn trashed_item_stays_in_the_trash_with_its_content() {
    let (mut v, item, refs) = vault_with_refs(1);
    v.delete(item, 1_500).unwrap();
    let new = resealed(&refs[0]);
    v.replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
        .unwrap();

    let it = v.get(item).unwrap();
    assert_eq!(it.deleted_at, Some(1_500), "deleted_at untouched");
    assert_eq!(it.modified_at, T_SWAP, "restamped past deleted_at");
    assert!(it.is_trashed(), "content keeps it in the trash");
    assert_eq!(it.fields.len(), 5);
    assert_eq!(ref_ids(&v, item), [new.id]);
    assert_eq!(it.removed_attachments[0].id, refs[0].id);
    assert_eq!(v.deleted_items().map(|i| i.id).collect::<Vec<_>>(), [item]);
    assert_eq!(v.items().count(), 0);
    // The retention window still counts from the untouched `deleted_at`.
    assert_eq!(v.expire_deleted(1_500, 3_000), 0, "inside the window: kept");

    // A second re-seal, under a clock that is behind, changes none of that.
    let newer = resealed(&new);
    v.replace_attachment_refs(&[(item, new.id, newer.clone())], 0)
        .unwrap();
    let it = v.get(item).unwrap();
    assert_eq!((it.deleted_at, it.modified_at), (Some(1_500), T_SWAP + 1));
    assert!(it.is_trashed());
    let back = reopen(&v, dev_a());
    assert!(back.get(item).unwrap().is_trashed());

    // And the item comes back whole, with the reference that has a blob.
    v.recover(item, 4_000).unwrap();
    let it = v.get(item).unwrap();
    assert!(!it.is_deleted());
    assert_eq!(it.fields.len(), 5);
    assert_eq!(ref_ids(&v, item), [newer.id]);

    // A tombstone whose only content is the reference stays in the trash too: the swapped
    // reference is content, so the stamp half of the rule is never consulted.
    let bare = v.insert(Item::new("only a file", dev_a(), T0), T0);
    let r = add_refs(&mut v, bare, 1, T0 + 1);
    v.delete(bare, 1_500).unwrap();
    v.replace_attachment_refs(&[(bare, r[0].id, resealed(&r[0]))], T_SWAP)
        .unwrap();
    let it = v.get(bare).unwrap();
    assert!(it.modified_at > it.deleted_at.unwrap());
    assert!(it.is_trashed());

    // A stripped tombstone holds nothing to swap and is left exactly as it was.
    v.delete_permanently(bare, 5_000).unwrap();
    let before = snapshot(&v);
    let stale = (bare, r[0].id, resealed(&r[0]));
    malformed(
        v.replace_attachment_refs(&[stale], 6_000),
        "unknown attachment",
    );
    assert_eq!(snapshot(&v), before);
    assert!(!v.get(bare).unwrap().is_trashed());
}

#[test]
fn every_failure_leaves_the_vault_unchanged() {
    let (mut v, x, xr) = vault_with_refs(2);
    let y = v.insert(sample_item(2, T0), T0);
    let yr = add_refs(&mut v, y, 2, T0 + 200);
    v.remove_attachment_ref(y, yr[1].id, T0 + 300).unwrap();
    let (y_live, y_marker) = (yr[0].id, yr[1].id);
    let before = snapshot(&v);

    let fresh = || resealed(&xr[1]);
    let with_id = |id: Uuid| {
        let mut r = fresh();
        r.id = id;
        r
    };
    let mut extra_nonce = fresh();
    extra_nonce.chunk_nonces.push([7; 24]);
    let mut no_nonce = fresh();
    no_nonce.chunk_nonces.clear();
    let mut too_large = fresh();
    too_large.size = MAX_ATTACHMENT_SIZE + 1;

    // A swap that would succeed on its own; every case below is tried alone and after it,
    // so a late failure must also undo the swaps that were already applied.
    let good = (x, xr[0].id, resealed(&xr[0]));
    let cases: Vec<(&str, (Uuid, Uuid, AttachmentRef), &str)> = vec![
        (
            "unknown item",
            (Uuid::new_v4(), xr[1].id, fresh()),
            "unknown item",
        ),
        (
            "old id of another item",
            (x, y_live, fresh()),
            "unknown attachment",
        ),
        (
            "old id nobody holds",
            (x, Uuid::new_v4(), fresh()),
            "unknown attachment",
        ),
        (
            "old id already removed",
            (y, y_marker, fresh()),
            "unknown attachment",
        ),
        (
            "one nonce too many",
            (x, xr[1].id, extra_nonce),
            "attachment",
        ),
        ("no nonce", (x, xr[1].id, no_nonce), "attachment"),
        ("over the size cap", (x, xr[1].id, too_large), "attachment"),
        (
            "new id = a ref of another item",
            (x, xr[1].id, with_id(y_live)),
            "duplicate attachment",
        ),
        (
            "new id = a ref of the same item",
            (x, xr[1].id, with_id(xr[0].id)),
            "duplicate attachment",
        ),
        (
            "new id = its own old id",
            (x, xr[1].id, with_id(xr[1].id)),
            "duplicate attachment",
        ),
        (
            "new id = a removal marker",
            (x, xr[1].id, with_id(y_marker)),
            "duplicate attachment",
        ),
    ];
    for (name, bad, needle) in cases {
        let alone = std::slice::from_ref(&bad);
        malformed(v.replace_attachment_refs(alone, T_SWAP), needle);
        assert_eq!(snapshot(&v), before, "{name}, alone");
        malformed(
            v.replace_attachment_refs(&[good.clone(), bad], T_SWAP),
            needle,
        );
        assert_eq!(snapshot(&v), before, "{name}, after a good swap");
    }

    // Two new references sharing one id, on one item and across items.
    let twice = with_id(good.2.id);
    malformed(
        v.replace_attachment_refs(&[good.clone(), (x, xr[1].id, twice.clone())], T_SWAP),
        "duplicate attachment",
    );
    malformed(
        v.replace_attachment_refs(&[good.clone(), (y, y_live, twice)], T_SWAP),
        "duplicate attachment",
    );
    // The same (item, old id) twice.
    malformed(
        v.replace_attachment_refs(&[good.clone(), (x, xr[0].id, fresh())], T_SWAP),
        "unknown attachment",
    );
    assert_eq!(snapshot(&v), before);

    // The vault still saves and opens, and the good swap alone goes through.
    assert_eq!(items_of(&reopen(&v, dev_a())), before.1);
    v.replace_attachment_refs(std::slice::from_ref(&good), T_SWAP)
        .unwrap();
    assert_eq!(ref_ids(&v, x), [good.2.id, xr[1].id]);
}

#[test]
fn empty_slice_is_ok_and_changes_nothing() {
    let (mut v, item, _) = vault_with_refs(2);
    let before = snapshot(&v);
    v.replace_attachment_refs(&[], T_SWAP).unwrap();
    assert_eq!(snapshot(&v), before, "no restamp");
    assert_eq!(v.get(item).unwrap().modified_at, T0 + 101);
}

#[test]
fn attachment_refs_covers_live_and_trashed_items_and_skips_stripped_ones() {
    let mut v = new_vault();
    let mut expected = Vec::new();
    let mut stripped = Vec::new();
    for i in 0..6 {
        let item = v.insert(sample_item(i, T0), T0);
        // Added newest first, so the stored order is not the insertion order.
        let late = new_ref("late.bin", 5, T0 + 50).unwrap();
        let early = new_ref("early.bin", 5, T0 + 10).unwrap();
        v.add_attachment_ref(item, late.clone(), T0 + 60).unwrap();
        v.add_attachment_ref(item, early.clone(), T0 + 61).unwrap();
        match i % 3 {
            0 => {}
            1 => v.delete(item, T0 + 100).unwrap(),
            _ => {
                v.delete(item, T0 + 100).unwrap();
                v.delete_permanently(item, T0 + 200).unwrap();
                stripped.push(item);
                continue;
            }
        }
        expected.push((item, [early.id, late.id]));
    }
    v.insert(sample_item(9, T0), T0); // no references at all
    expected.sort();
    let expected: Vec<(Uuid, Uuid)> = expected
        .into_iter()
        .flat_map(|(item, refs)| refs.map(|r| (item, r)))
        .collect();

    let listed: Vec<(Uuid, Uuid)> = v.attachment_refs().map(|(i, r)| (i, r.id)).collect();
    assert_eq!(listed, expected, "item id order, then stored order");
    assert_eq!(listed.len(), 8);
    assert!(listed.iter().all(|(i, _)| !stripped.contains(i)));
    assert!(v.attachment_refs().all(|(i, r)| {
        let held = v.get(i).unwrap().attachment(r.id);
        held.is_some_and(|h| same_ref(h, r))
    }));
    assert_eq!(
        v.attachment_ids().collect::<Vec<_>>(),
        listed.iter().map(|(_, r)| *r).collect::<Vec<_>>()
    );
    // Deterministic across a save.
    let back = reopen(&v, device());
    let again: Vec<(Uuid, Uuid)> = back.attachment_refs().map(|(i, r)| (i, r.id)).collect();
    assert_eq!(again, listed);
}

/// Two devices over the same file: `swapper` re-seals, the other still holds the old
/// reference. Returns (swapping device, peer, item, old ref, new ref) after the swap.
fn swapped_pair(
    swap_on_a: bool,
) -> (
    UnlockedVault,
    UnlockedVault,
    Uuid,
    AttachmentRef,
    AttachmentRef,
) {
    let (mut a, item, refs) = vault_with_refs(1);
    let icon = ItemIcon::new("image", refs[0].id.to_string());
    a.update(item, T0 + 300, |i| i.icon = Some(icon)).unwrap();
    let b = reopen(&a, dev_b());
    let (mut swapper, peer) = if swap_on_a { (a, b) } else { (b, a) };
    let new = resealed(&refs[0]);
    swapper
        .replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
        .unwrap();
    (swapper, peer, item, refs[0].clone(), new)
}

/// `converge` wants device A first.
fn converge_pair(swap_on_a: bool, swapper: &mut UnlockedVault, peer: &mut UnlockedVault) {
    if swap_on_a {
        converge(swapper, peer);
    } else {
        converge(peer, swapper);
    }
}

#[test]
fn peer_holding_the_old_ref_converges_on_the_new_one_and_keeps_its_own_edit() {
    for swap_on_a in [true, false] {
        // The peer's edit of another field lands before, at, or after the swap.
        for edit_at in [1_500, T_SWAP, 2_500] {
            let (mut swapper, mut peer, item, old, new) = swapped_pair(swap_on_a);
            peer.set_field_named(item, "username", secret("edited on the peer"), edit_at)
                .unwrap();
            assert_eq!(ref_ids(&peer, item), [old.id]);

            converge_pair(swap_on_a, &mut swapper, &mut peer);

            for v in [&swapper, &peer] {
                let it = v.get(item).unwrap();
                assert_eq!(it.attachments.len(), 1, "the new reference only");
                assert!(same_ref(&it.attachments[0], &new));
                let marker = AttachmentTombstone {
                    id: old.id,
                    removed_at: T_SWAP,
                };
                assert_eq!(it.removed_attachments, [marker]);
                assert_eq!(value(v, item, "username"), "edited on the peer");
                let icon = it.icon.as_ref().unwrap();
                assert_eq!(icon.value, new.id.to_string(), "icon follows the swap");
                assert_eq!(it.icon_modified_at, Some(T_SWAP));
            }
        }
    }
}

/// The peer removed the attachment while we re-sealed it. Its marker names the OLD id; the
/// new reference has another id, so no marker can match it and it survives on both sides:
/// the removed attachment is back under its new id. Stated, not fixed (the merge cannot
/// know that two ids are one file); the user removes it again.
#[test]
fn concurrent_removal_of_the_old_ref_does_not_remove_the_re_sealed_one() {
    for swap_on_a in [true, false] {
        for removed_at in [1_500, 2_500] {
            let (mut swapper, mut peer, item, old, new) = swapped_pair(swap_on_a);
            peer.remove_attachment_ref(item, old.id, removed_at)
                .unwrap();
            assert!(ref_ids(&peer, item).is_empty());

            converge_pair(swap_on_a, &mut swapper, &mut peer);

            for v in [&swapper, &peer] {
                let it = v.get(item).unwrap();
                assert_eq!(ref_ids(v, item), [new.id]);
                let marker = AttachmentTombstone {
                    id: old.id,
                    removed_at: removed_at.max(T_SWAP),
                };
                assert_eq!(it.removed_attachments, [marker], "one marker, the later");
            }
        }
    }
}

#[test]
fn swap_on_a_trashed_item_reaches_a_peer_holding_the_same_tombstone() {
    for swap_on_a in [true, false] {
        let (mut a, item, refs) = vault_with_refs(1);
        a.delete(item, 1_500).unwrap();
        let b = reopen(&a, dev_b());
        let (mut swapper, mut peer) = if swap_on_a { (a, b) } else { (b, a) };
        let new = resealed(&refs[0]);
        swapper
            .replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
            .unwrap();

        converge_pair(swap_on_a, &mut swapper, &mut peer);

        for v in [&swapper, &peer] {
            let it = v.get(item).unwrap();
            assert_eq!(it.deleted_at, Some(1_500));
            assert!(it.is_trashed());
            assert_eq!(it.fields.len(), 5);
            assert_eq!(ref_ids(v, item), [new.id]);
        }
    }
}

/// Residuals of the whole-item rules (03 §5), pinned with their exact outcomes so a change
/// is noticed. Whenever a tombstone is involved the merge takes ONE side whole, and a swap
/// restamps the item like any edit, so it can lose to, or undo, a concurrent delete,
/// recover, edit or strip that the swapping device had not merged yet. Here: a peer's delete
/// stamped AFTER the swap wins and holds the OLD reference; a peer's recover of the trashed
/// item wins (a recover beats the tombstone by `deleted_at`, whatever the swap's stamp) and
/// holds the OLD reference. The old blob is the one vault-sync deletes after a rotation (03
/// §1.2 phase 4), so that attachment then reads as Missing. W2 to W5 below are the others.
#[test]
fn whole_item_merges_take_one_side_whole_residual() {
    // Swap on a live item against a later delete.
    let (mut a, mut b, item, old, _) = swapped_pair(true);
    b.delete(item, 2_500).unwrap();
    converge(&mut a, &mut b);
    assert!(a.get(item).unwrap().is_trashed());
    assert_eq!(ref_ids(&a, item), [old.id]);

    // Swap on a trashed item against a recover.
    let (mut a, item, refs) = vault_with_refs(1);
    a.delete(item, 1_500).unwrap();
    let mut b = reopen(&a, dev_b());
    let swap = (item, refs[0].id, resealed(&refs[0]));
    a.replace_attachment_refs(&[swap], T_SWAP).unwrap();
    b.recover(item, 1_800).unwrap();
    converge(&mut a, &mut b);
    assert!(!a.get(item).unwrap().is_deleted());
    assert_eq!(ref_ids(&a, item), [refs[0].id]);
}

/// W2. A trashes at 1500 (both devices hold the tombstone), B deletes it permanently at 1800
/// without syncing, A swaps at 2000. Both are tombstones, the swap's stamp is the later one,
/// so A's content tombstone wins whole: the permanently deleted item is back in Recently
/// Deleted on BOTH devices, with its fields and the re-sealed reference. It stays there for
/// the rest of its retention window: a sweep whose cutoff is not past `deleted_at` strips
/// nothing; only once the window has passed does `expire_deleted` strip it again.
#[test]
fn w2_swap_after_an_unsynced_permanent_delete_brings_the_item_back_into_the_trash() {
    let (mut a, item, refs) = vault_with_refs(1);
    a.delete(item, 1_500).unwrap();
    let mut b = reopen(&a, dev_b());
    b.delete_permanently(item, 1_800).unwrap();
    assert!(!b.get(item).unwrap().is_trashed());
    let new = resealed(&refs[0]);
    a.replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
        .unwrap();

    converge(&mut a, &mut b);

    for v in [&mut a, &mut b] {
        let it = v.get(item).unwrap();
        assert_eq!(it.deleted_at, Some(1_500));
        assert!(it.is_trashed(), "back in the trash");
        assert_eq!(it.fields.len(), 5, "with its content");
        assert_eq!(ref_ids(v, item), [new.id], "and the re-sealed reference");
        assert_eq!(v.deleted_items().count(), 1);
        // Inside the retention window (cutoff not past `deleted_at`): nothing is stripped.
        assert_eq!(v.expire_deleted(1_500, 5_000), 0);
        assert!(v.get(item).unwrap().is_trashed());
    }
    // After the window the ordinary sweep strips it, as any trashed item.
    assert_eq!(a.expire_deleted(1_501, 5_000), 1);
    assert!(!a.get(item).unwrap().has_content());
}

/// W3. B deletes the LIVE item at 1800 without syncing, A swaps at 2000. One tombstone, and
/// the live side's stamp is past `deleted_at`, so the swap counts as an edit after the
/// delete: the item is live again on both devices, with the new reference. The control
/// without the swap stays deleted.
#[test]
fn w3_swap_after_an_unsynced_delete_resurrects_the_item() {
    for swap in [true, false] {
        let (mut a, item, refs) = vault_with_refs(1);
        let mut b = reopen(&a, dev_b());
        b.delete(item, 1_800).unwrap();
        let new = resealed(&refs[0]);
        if swap {
            a.replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
                .unwrap();
        }

        converge(&mut a, &mut b);

        for v in [&a, &b] {
            let it = v.get(item).unwrap();
            if swap {
                assert!(!it.is_deleted(), "the delete is undone");
                assert_eq!(ref_ids(v, item), [new.id]);
                assert_eq!(v.items().count(), 1);
            } else {
                assert_eq!(it.deleted_at, Some(1_800), "control: stays deleted");
                assert!(it.is_trashed());
                assert_eq!(ref_ids(v, item), [refs[0].id]);
            }
        }
    }
}

/// W4. A trashes at 1500 and B, not having seen that, edits a field at 1700; A swaps on its
/// tombstone at 2000. One tombstone again, and B's edit is past `deleted_at`, so B's live
/// item wins WHOLE whatever the tombstone's later stamp: both end live with B's edit and the
/// OLD reference, and the new reference is gone from both.
#[test]
fn w4_swap_on_a_trashed_item_loses_to_an_unsynced_edit_of_the_live_item() {
    let (mut a, item, refs) = vault_with_refs(1);
    let mut b = reopen(&a, dev_b());
    a.delete(item, 1_500).unwrap();
    b.set_field_named(item, "username", secret("edited after the delete"), 1_700)
        .unwrap();
    let new = resealed(&refs[0]);
    a.replace_attachment_refs(&[(item, refs[0].id, new.clone())], T_SWAP)
        .unwrap();
    assert!(a.get(item).unwrap().is_trashed());

    converge(&mut a, &mut b);

    for v in [&a, &b] {
        let it = v.get(item).unwrap();
        assert!(!it.is_deleted(), "live on both");
        assert_eq!(value(v, item, "username"), "edited after the delete");
        assert_eq!(ref_ids(v, item), [refs[0].id], "the OLD reference");
        assert!(it.attachment(new.id).is_none(), "the new one is gone");
        assert!(it.removed_attachments.is_empty(), "and so is its marker");
    }
}

/// W5. The removal-marker cap (`ATTACHMENT_TOMBSTONE_CAP` = 64, applied only in a merge and
/// only to markers whose reference neither merging side holds). A swap writes one marker
/// per reference, so an item with 65 attachments carries 65 after a re-seal. Two devices
/// that have both merged the swap cap the list to 64; a third device that still holds the
/// 65 old references then gets all but ONE of them removed: the old reference whose marker
/// fell off the cap comes back next to the 65 new ones (its blob is gone after a rotation,
/// so it reads as Missing).
#[test]
fn w5_marker_cap_lets_one_old_ref_of_65_return_from_a_third_device() {
    use vault_core::vault::ATTACHMENT_TOMBSTONE_CAP;
    const N: usize = 65;
    assert_eq!(ATTACHMENT_TOMBSTONE_CAP, 64);
    let (mut a, item, refs) = vault_with_refs(N as u64);
    let mut b = reopen(&a, dev_b());
    let c = reopen(&a, Uuid::from_u128(0xCCCC));
    let swaps: Vec<_> = refs.iter().map(|r| (item, r.id, resealed(r))).collect();
    a.replace_attachment_refs(&swaps, T_SWAP).unwrap();
    assert_eq!(
        a.get(item).unwrap().removed_attachments.len(),
        N,
        "no local cap"
    );

    // Merge both ways until nothing changes. Not `converge`: the cap fires on the first
    // merge in which NEITHER side holds the old references, one contact after the swap
    // arrived, so the pair needs one round more than an uncapped item (03 §5).
    let mut rounds = 0;
    loop {
        let (a_snap, b_snap) = (reopen(&a, dev_a()), reopen(&b, dev_b()));
        let changed = a.merge_from(&b_snap).unwrap().changed();
        if !(b.merge_from(&a_snap).unwrap().changed() || changed) {
            break;
        }
        rounds += 1;
        assert!(rounds <= 4, "the two devices settle");
    }
    assert_eq!(items_of(&a), items_of(&b));
    let it = a.get(item).unwrap();
    assert_eq!(it.attachments.len(), N);
    assert_eq!(it.removed_attachments.len(), ATTACHMENT_TOMBSTONE_CAP);

    // The third device was offline throughout and still holds every old reference.
    assert_eq!(c.get(item).unwrap().attachments.len(), N);
    a.merge_from(&c).unwrap();
    let it = a.get(item).unwrap();
    let old: Vec<Uuid> = refs.iter().map(|r| r.id).collect();
    let returned: Vec<Uuid> = it
        .attachments
        .iter()
        .map(|r| r.id)
        .filter(|id| old.contains(id))
        .collect();
    assert_eq!(returned.len(), N - ATTACHMENT_TOMBSTONE_CAP, "exactly one");
    assert_eq!(it.attachments.len(), N + 1);
    assert!(
        swaps
            .iter()
            .all(|(_, _, new)| it.attachment(new.id).is_some())
    );
    assert!(it.removed_attachments.iter().all(|t| t.id != returned[0]));
}

/// The item is stamped with the SWAPPING device's id, whoever stamped it last.
#[test]
fn swapped_item_carries_the_swapping_device_id() {
    let (a, item, refs) = vault_with_refs(2);
    assert_eq!(a.get(item).unwrap().device_id, dev_a());
    let mut b = reopen(&a, dev_b());
    assert_eq!(b.get(item).unwrap().device_id, dev_a(), "as read");
    let swap = (item, refs[0].id, resealed(&refs[0]));
    b.replace_attachment_refs(&[swap], T_SWAP).unwrap();
    assert_eq!(b.get(item).unwrap().device_id, dev_b());
    assert_eq!(reopen(&b, dev_a()).get(item).unwrap().device_id, dev_b());

    // The combined call stamps the same way (it must name every reference, I-35).
    let mut c = reopen(&a, Uuid::from_u128(0xCCCC));
    let swaps = refs.iter().map(|r| (item, r.id, resealed(r)));
    let swaps: Vec<_> = swaps.collect();
    c.replace_attachment_refs_and_rotate(&swaps, &pw(), None, None, T_SWAP)
        .unwrap();
    assert_eq!(c.get(item).unwrap().device_id, Uuid::from_u128(0xCCCC));
}

/// `added_at` of a new reference is `min(given, floor)`, where `floor` is the item's new
/// stamp: a value ABOVE the floor is lowered to it (a reference never sits ahead of the item
/// that carries it), a value at or BELOW it is kept as given, whatever the old reference's
/// `added_at` was. The core never raises it and never copies the old one.
#[test]
fn new_ref_added_at_is_the_minimum_of_the_given_value_and_the_item_stamp() {
    let (v, item, refs) = vault_with_refs(1);
    let old = &refs[0];
    assert_eq!(old.added_at, T0 + 100);
    for (given, stored) in [
        (T_SWAP + 1, T_SWAP),
        (u64::MAX, T_SWAP),
        (T_SWAP, T_SWAP),
        (T_SWAP - 1, T_SWAP - 1),
        (old.added_at, old.added_at),
        (old.added_at - 50, old.added_at - 50),
        (0, 0),
    ] {
        let mut copy = reopen(&v, dev_a());
        let mut new = resealed(old);
        new.added_at = given;
        copy.replace_attachment_refs(&[(item, old.id, new.clone())], T_SWAP)
            .unwrap();
        let it = copy.get(item).unwrap();
        assert_eq!(it.modified_at, T_SWAP, "the floor");
        assert_eq!(it.attachments[0].id, new.id);
        assert_eq!(it.attachments[0].added_at, stored, "given {given}");
        // The marker for the old reference is at the floor either way.
        assert_eq!(it.removed_attachments[0].removed_at, T_SWAP);
    }
}

/// Guarantee 6 (02) is unaffected: the swap and the merge that carries it both move the
/// item to a `(id, modified_at)` pair no earlier record used, so an older record of the
/// same item put back into the newer file is `Tampered(Manifest)` on either device.
#[test]
fn guarantee_6_holds_across_a_swap_and_its_merge() {
    let stale_is_refused = |current: &UnlockedVault, older: &[u8], item: Uuid| {
        let stale = splice(&current.serialize(), older, item);
        assert_eq!(
            unlock(&stale).unwrap_err(),
            VaultError::Tampered(TamperKind::Manifest)
        );
    };
    // The peer's own edit lands before the swap's stamp, or exactly on it (the equal-stamp
    // branch of the guarantee).
    for edit_at in [1_500, T_SWAP] {
        let (mut a, item, refs) = vault_with_refs(1);
        let mut b = reopen(&a, dev_b());
        let before_swap = a.serialize();
        let swap = (item, refs[0].id, resealed(&refs[0]));
        a.replace_attachment_refs(&[swap], T_SWAP).unwrap();
        stale_is_refused(&a, &before_swap, item);

        b.set_field_named(item, "username", secret("peer"), edit_at)
            .unwrap();
        let (a_file, b_file) = (a.serialize(), b.serialize());
        a.merge_from(&unlock(&b_file).unwrap()).unwrap();
        b.merge_from(&unlock(&a_file).unwrap()).unwrap();
        for merged in [&a, &b] {
            for older in [&before_swap, &a_file, &b_file] {
                stale_is_refused(merged, older, item);
            }
        }
    }
}

/// 01 §9 through a re-seal: the caller hands over the complete new reference, unknown keys
/// included, and that is what the vault stores, saves and reads back. Nothing is copied from
/// the old reference, so a new one built without them has none.
#[test]
fn new_ref_unknown_keys_survive_the_swap_a_save_and_a_reload() {
    // In canonical CBOR key order (shorter key first), the order a reload hands them back in.
    let unknown = vec![
        (
            ciborium::Value::Text("x_label".into()),
            ciborium::Value::Text("scan".into()),
        ),
        (
            ciborium::Value::Text("x_future".into()),
            ciborium::Value::Integer(7.into()),
        ),
    ];
    let mut v = new_vault();
    let item = v.insert(sample_item(1, T0), T0);
    let mut old = new_ref("scan.pdf", 4_096, T0 + 10).unwrap();
    old.extras = unknown.clone();
    v.add_attachment_ref(item, old.clone(), T0 + 10).unwrap();
    assert_eq!(
        reopen(&v, device()).get(item).unwrap().attachments[0].extras,
        unknown
    );

    // What vault-sync builds: name, size, `added_at` and the unknown keys of the old one.
    let mut new = resealed(&old);
    new.extras = old.extras.clone();
    v.replace_attachment_refs(&[(item, old.id, new.clone())], T_SWAP)
        .unwrap();
    let held = &v.get(item).unwrap().attachments[0];
    assert!(same_ref(held, &new));
    assert_eq!(held.extras, unknown);
    assert_eq!(
        (held.name.as_str(), held.size, held.added_at),
        ("scan.pdf", 4_096, T0 + 10)
    );
    let back = reopen(&v, device());
    let reloaded = &back.get(item).unwrap().attachments[0];
    assert!(same_ref(reloaded, &new), "after a save and a reload");
    assert_eq!(reloaded.extras, unknown);

    // The caller's duty, not the core's: a new reference without them stores none.
    let bare = resealed(&new);
    assert!(bare.extras.is_empty());
    v.replace_attachment_refs(&[(item, new.id, bare)], T_SWAP + 1)
        .unwrap();
    assert!(
        reopen(&v, device()).get(item).unwrap().attachments[0]
            .extras
            .is_empty()
    );
}

// ---------------------------------------------------------------------------------------
// `replace_attachment_refs_and_rotate`: the swap and the key rotation as one step (03 §1.2)
// ---------------------------------------------------------------------------------------

fn new_pw() -> SecretString {
    secret("a new password nobody has seen")
}

fn fresh_kdf(salt: u8) -> KdfParams {
    let mut kdf = KdfParams::for_tests();
    kdf.salt = [salt; 32];
    kdf
}

fn kinds(v: &UnlockedVault) -> Vec<SlotKind> {
    v.slots().map(|(_, k)| k).collect()
}

fn unlock_with(bytes: &[u8], password: &SecretString) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(bytes)?.unlock(password)
}

/// `current` with the slot set and KDF params of `earlier` (no key needed to assemble it).
fn with_header_of(current: &[u8], earlier: &[u8]) -> Vec<u8> {
    let earlier = vault_core::format::VaultFile::parse(earlier)
        .unwrap()
        .header;
    rewrite(current, |f| {
        f.header.slots = earlier.slots;
        f.header.kdf = earlier.kdf;
        f.header.slots_modified_at = earlier.slots_modified_at;
        f.header.slots_device_id = earlier.slots_device_id;
    })
}

/// A vault ready for phase 3: a live item with two references, the first of them its image
/// icon; an item in the trash holding one; an enclave slot; and a swap for every reference.
struct Phase3 {
    v: UnlockedVault,
    live: Uuid,
    trashed: Uuid,
    swaps: Vec<(Uuid, Uuid, AttachmentRef)>,
    enclave: (Uuid, SecretVec<u8>),
}

fn phase3() -> Phase3 {
    let (mut v, live, refs) = vault_with_refs(2);
    let icon = ItemIcon::new("image", refs[0].id.to_string());
    v.update(live, T0 + 300, |i| i.icon = Some(icon)).unwrap();
    let trashed = v.insert(sample_item(2, T0), T0);
    let held = add_refs(&mut v, trashed, 1, T0 + 200);
    v.delete(trashed, 1_500).unwrap();
    let kek = SecretVec::new(vec![0x42; 32]);
    let slot = v.add_enclave_slot(&kek, T0);
    let swaps = vec![
        (live, refs[0].id, resealed(&refs[0])),
        (trashed, held[0].id, resealed(&held[0])),
        (live, refs[1].id, resealed(&refs[1])),
    ];
    assert_eq!(v.attachment_refs().count(), swaps.len(), "every reference");
    Phase3 {
        v,
        live,
        trashed,
        swaps,
        enclave: (slot, kek),
    }
}

/// The item half of a successful call: every reference swapped, the icon repointed, the
/// trashed item still in the trash with its content.
fn assert_swapped(v: &UnlockedVault, fx: &Phase3) {
    let new = |i: usize| fx.swaps[i].2.id;
    assert_eq!(ref_ids(v, fx.live), [new(0), new(2)]);
    let live = v.get(fx.live).unwrap();
    assert_eq!(live.icon.as_ref().unwrap().value, new(0).to_string());
    assert_eq!(live.modified_at, T_SWAP);
    assert_eq!(live.removed_attachments.len(), 2);
    let trashed = v.get(fx.trashed).unwrap();
    assert_eq!(ref_ids(v, fx.trashed), [new(1)]);
    assert_eq!(trashed.deleted_at, Some(1_500));
    assert!(trashed.is_trashed());
    assert_eq!(trashed.fields.len(), 5);
    let listed: Vec<Uuid> = v.attachment_refs().map(|(_, r)| r.id).collect();
    assert_eq!(listed.len(), 3);
    assert!(fx.swaps.iter().all(|(_, old, _)| !listed.contains(old)));
}

/// The key half: the file written before the call gives no way into the one written after.
fn assert_key_replaced(before: &[u8], after: &[u8], fx: &Phase3, old_password: &SecretString) {
    let grafted = with_header_of(after, before);
    let err = unlock_with(&grafted, old_password).unwrap_err();
    assert!(
        matches!(err, VaultError::Tampered(TamperKind::Item(_))),
        "{err:?}"
    );
    let (slot, kek) = &fx.enclave;
    let locked = LockedVault::parse(after).unwrap();
    assert!(matches!(
        locked.unlock_with_kek(*slot, kek),
        Err(VaultError::Malformed(m)) if m.contains("no such slot")
    ));
}

#[test]
fn swap_and_rotate_keeps_the_password_when_new_and_kdf_are_none() {
    let mut fx = phase3();
    let before = fx.v.serialize();
    let mut twin = reopen(&fx.v, dev_a());
    let header = fx.v.header().clone();

    fx.v.replace_attachment_refs_and_rotate(&fx.swaps, &pw(), None, None, T_SWAP)
        .unwrap();

    assert_swapped(&fx.v, &fx);
    let after_header = fx.v.header();
    assert_eq!(kinds(&fx.v), [SlotKind::Password], "enclave dropped");
    assert_eq!(after_header.kdf, header.kdf, "password and KDF params kept");
    let (slot, was) = (
        after_header.slots[0].as_key().unwrap(),
        header.slots[0].as_key().unwrap(),
    );
    assert_eq!((slot.id, slot.created_at), (was.id, was.created_at));
    assert_ne!(slot.nonce, was.nonce);
    assert_ne!(slot.wrapped_key, was.wrapped_key);
    assert_eq!(
        after_header.slots_modified_at,
        Some(header.slots_stamp() + 1),
        "one bump"
    );

    let after = fx.v.serialize();
    let reopened = unlock_with(&after, &pw()).unwrap();
    assert_eq!(items_of(&reopened), items_of(&fx.v));
    assert_key_replaced(&before, &after, &fx, &pw());

    // Equal to the two separate calls up to randomness: the items exactly (the swap draws
    // nothing random), the header in everything but the nonce and the wrapped key.
    twin.replace_attachment_refs(&fx.swaps, T_SWAP).unwrap();
    twin.rotate_vault_key(&pw(), T_SWAP).unwrap();
    assert_eq!(items_of(&twin), items_of(&fx.v));
    let (t, o) = (twin.header(), fx.v.header());
    assert_eq!(kinds(&twin), kinds(&fx.v));
    assert_eq!(t.kdf, o.kdf);
    assert_eq!(t.slots_modified_at, o.slots_modified_at);
    assert_eq!(t.slots_device_id, o.slots_device_id);
    assert_eq!(t.slots[0].id(), o.slots[0].id());
    assert_eq!(t.format_version, o.format_version);
    let crossed = with_header_of(&after, &twin.serialize());
    assert!(unlock_with(&crossed, &pw()).is_err(), "independent keys");
}

#[test]
fn swap_and_rotate_changes_the_password_when_new_and_kdf_are_given() {
    let mut fx = phase3();
    let before = fx.v.serialize();
    let mut twin = reopen(&fx.v, dev_a());
    let header = fx.v.header().clone();
    let kdf = fresh_kdf(0x31);

    fx.v.replace_attachment_refs_and_rotate(
        &fx.swaps,
        &pw(),
        Some(&new_pw()),
        Some(kdf.clone()),
        T_SWAP,
    )
    .unwrap();

    assert_swapped(&fx.v, &fx);
    let after_header = fx.v.header();
    assert_eq!(kinds(&fx.v), [SlotKind::Password]);
    assert_eq!(after_header.kdf, kdf);
    let (slot, was) = (
        after_header.slots[0].as_key().unwrap(),
        header.slots[0].as_key().unwrap(),
    );
    assert_ne!(slot.id, was.id, "a fresh password slot");
    assert_eq!(slot.created_at, was.created_at);
    assert_eq!(
        after_header.slots_modified_at,
        Some(header.slots_stamp() + 1),
        "one bump"
    );

    let after = fx.v.serialize();
    let reopened = unlock_with(&after, &new_pw()).unwrap();
    assert_eq!(items_of(&reopened), items_of(&fx.v));
    assert_eq!(
        unlock_with(&after, &pw()).unwrap_err(),
        VaultError::WrongPassword
    );
    assert_key_replaced(&before, &after, &fx, &pw());

    twin.replace_attachment_refs(&fx.swaps, T_SWAP).unwrap();
    twin.change_password_and_rotate(&pw(), &new_pw(), kdf, T_SWAP)
        .unwrap();
    assert_eq!(items_of(&twin), items_of(&fx.v));
    let (t, o) = (twin.header(), fx.v.header());
    assert_eq!(kinds(&twin), kinds(&fx.v));
    assert_eq!(t.kdf, o.kdf);
    assert_eq!(t.slots_modified_at, o.slots_modified_at);
    assert_eq!(t.slots_device_id, o.slots_device_id);
    assert_eq!(t.format_version, o.format_version);
    let created = |h: &vault_core::Header| h.slots[0].as_key().unwrap().created_at;
    assert_eq!(created(t), created(o));

    // The same password with fresh params is allowed: a rotation under a new salt.
    let mut same = phase3();
    let before = same.v.serialize();
    let kdf = fresh_kdf(0x32);
    same.v
        .replace_attachment_refs_and_rotate(
            &same.swaps,
            &pw(),
            Some(&pw()),
            Some(kdf.clone()),
            T_SWAP,
        )
        .unwrap();
    assert_swapped(&same.v, &same);
    assert_eq!(same.v.header().kdf, kdf);
    let after = same.v.serialize();
    assert!(unlock_with(&after, &pw()).is_ok());
    assert_key_replaced(&before, &after, &same, &pw());
}

/// A vault without attachments: the call is the rotation alone and no item is restamped.
#[test]
fn swap_and_rotate_with_no_swaps_is_the_rotation_alone() {
    for change in [false, true] {
        // No reference anywhere: an empty swap set is then the complete one (I-35).
        let mut v = new_vault();
        v.set_device_id(dev_a());
        let live = v.insert(sample_item(1, T0), T0);
        let trashed = v.insert(sample_item(2, T0), T0);
        v.delete(trashed, 1_500).unwrap();
        let kek = SecretVec::new(vec![0x42; 32]);
        let slot = v.add_enclave_slot(&kek, T0);
        let mut fx = Phase3 {
            v,
            live,
            trashed,
            swaps: Vec::new(),
            enclave: (slot, kek),
        };
        assert_eq!(fx.v.attachment_refs().count(), 0);
        let before = fx.v.serialize();
        let items = items_of(&fx.v);
        let kdf = fresh_kdf(0x33);
        let new = new_pw();
        let (new, kdf) = if change {
            (Some(&new), Some(kdf))
        } else {
            (None, None)
        };
        fx.v.replace_attachment_refs_and_rotate(&[], &pw(), new, kdf, T_SWAP)
            .unwrap();
        assert_eq!(items_of(&fx.v), items, "no item touched");
        assert_eq!(kinds(&fx.v), [SlotKind::Password]);
        let after = fx.v.serialize();
        let opens_with = if change { new_pw() } else { pw() };
        assert_eq!(items_of(&unlock_with(&after, &opens_with).unwrap()), items);
        assert_key_replaced(&before, &after, &fx, &pw());
    }
}

/// All or nothing across both parts: whichever half refuses, and whichever argument
/// combination is refused, header, key, items and stamps are exactly as before.
#[test]
fn swap_and_rotate_failures_leave_the_vault_unchanged() {
    let mut fx = phase3();
    let before = snapshot(&fx.v);
    let wrong = secret("not the password");
    let good = fx.swaps.clone();
    let mut bad_swap = good.clone();
    bad_swap.push((fx.live, Uuid::new_v4(), resealed(&good[0].2)));
    let mut bad_ref = good.clone();
    bad_ref[2].2.chunk_nonces.clear();
    let mut zero_t = fresh_kdf(0x34);
    zero_t.t_cost = 0;
    let mut thin = fresh_kdf(0x35);
    (thin.m_cost_kib, thin.p_cost) = (15, 2);
    let new = new_pw();
    let stale = fx.v.header().kdf.clone();

    type Case<'a> = (
        &'a str,
        &'a [(Uuid, Uuid, AttachmentRef)],
        &'a SecretString,
        Option<&'a SecretString>,
        Option<KdfParams>,
        Option<&'a str>,
    );
    // A swap set that does not fit the vault is a typed refusal (I-35), checked after the
    // argument combination and before everything else. `bad_swap` names a reference the
    // item does not hold; an empty set misses the first reference the vault lists.
    let unknown_attachment = "a swap names attachment";
    let missing = "no swap names attachment";
    assert!(
        ResealRefusal::Unknown {
            item: fx.live,
            attachment: bad_swap[3].1
        }
        .to_string()
        .contains(unknown_attachment)
    );
    let old = pw();
    let cases: Vec<Case> = vec![
        ("wrong password, keep", &good, &wrong, None, None, None),
        (
            "wrong password, change",
            &good,
            &wrong,
            Some(&new),
            Some(fresh_kdf(1)),
            None,
        ),
        (
            "no swaps before a wrong password",
            &[],
            &wrong,
            None,
            None,
            Some(missing),
        ),
        (
            "bad swap, keep",
            &bad_swap,
            &old,
            None,
            None,
            Some(unknown_attachment),
        ),
        (
            "bad swap, change",
            &bad_swap,
            &old,
            Some(&new),
            Some(fresh_kdf(2)),
            Some(unknown_attachment),
        ),
        (
            "invalid new ref",
            &bad_ref,
            &old,
            None,
            None,
            Some("attachment"),
        ),
        (
            "new password without kdf",
            &good,
            &old,
            Some(&new),
            None,
            Some("needs kdf params"),
        ),
        (
            "kdf without new password",
            &good,
            &old,
            None,
            Some(fresh_kdf(3)),
            Some("without a new password"),
        ),
        (
            "kdf t_cost 0",
            &good,
            &old,
            Some(&new),
            Some(zero_t),
            Some("t_cost"),
        ),
        (
            "kdf under 8 KiB per lane",
            &good,
            &old,
            Some(&new),
            Some(thin),
            Some("m_cost"),
        ),
        (
            "stale salt",
            &good,
            &old,
            Some(&new),
            Some(stale.clone()),
            Some("kdf salt must be fresh"),
        ),
        (
            "stale salt, same password",
            &good,
            &old,
            Some(&old),
            Some(stale.clone()),
            Some("kdf salt must be fresh"),
        ),
        (
            "stale salt before a wrong password",
            &good,
            &wrong,
            Some(&new),
            Some(stale.clone()),
            Some("kdf salt must be fresh"),
        ),
        (
            "bad swap before a stale salt",
            &bad_swap,
            &old,
            Some(&new),
            Some(stale),
            Some(unknown_attachment),
        ),
        // Precedence: the combination, then the swaps, then the password.
        (
            "combination before a bad swap",
            &bad_swap,
            &wrong,
            Some(&new),
            None,
            Some("needs kdf params"),
        ),
        (
            "bad swap before a wrong password",
            &bad_swap,
            &wrong,
            None,
            None,
            Some(unknown_attachment),
        ),
    ];
    for (name, swaps, old, new, kdf, needle) in cases {
        let err =
            fx.v.replace_attachment_refs_and_rotate(swaps, old, new, kdf, T_SWAP)
                .unwrap_err();
        match needle {
            Some(needle) if needle == unknown_attachment || needle == missing => {
                assert!(
                    matches!(&err, VaultError::ResealRefused(r) if r.to_string().contains(needle)),
                    "{name}: {err:?}"
                );
            }
            Some(needle) => assert!(
                matches!(&err, VaultError::Malformed(m) if m.contains(needle)),
                "{name}: {err:?}"
            ),
            None => assert_eq!(err, VaultError::WrongPassword, "{name}"),
        }
        assert_eq!(snapshot(&fx.v), before, "{name}");
    }

    // The key did not move: the old password and the enclave KEK open a fresh save, the
    // new password does not; and the same call with the right arguments then goes through.
    let bytes = fx.v.serialize();
    assert_eq!(items_of(&unlock_with(&bytes, &pw()).unwrap()), before.1);
    let (slot, kek) = &fx.enclave;
    let locked = LockedVault::parse(&bytes).unwrap();
    assert_eq!(
        items_of(&locked.unlock_with_kek(*slot, kek).unwrap()),
        before.1
    );
    assert_eq!(
        locked.unlock(&new_pw()).unwrap_err(),
        VaultError::WrongPassword
    );
    fx.v.replace_attachment_refs_and_rotate(&good, &pw(), None, None, T_SWAP)
        .unwrap();
    assert_swapped(&fx.v, &fx);
}

// ---------------------------------------------------------------------------------------
// Security review 2026-12-04 I-35: a rotation's swap set must be complete
// ---------------------------------------------------------------------------------------

/// Runs the combined call in both forms (password kept, password changed) and returns the
/// refusal, asserting that the vault is exactly as before and that the key did not move.
fn refused_reseal(fx: &mut Phase3, swaps: &[(Uuid, Uuid, AttachmentRef)]) -> ResealRefusal {
    let before = snapshot(&fx.v);
    let tag = fx.v.local_state_tag();
    let mut seen = Vec::new();
    for change in [false, true] {
        let new = new_pw();
        let (new, kdf) = match change {
            true => (Some(&new), Some(fresh_kdf(0x51))),
            false => (None, None),
        };
        let err =
            fx.v.replace_attachment_refs_and_rotate(swaps, &pw(), new, kdf, T_SWAP)
                .unwrap_err();
        let VaultError::ResealRefused(refusal) = err else {
            panic!("change {change}: {err:?}");
        };
        assert_eq!(snapshot(&fx.v), before, "change {change}");
        assert_eq!(fx.v.local_state_tag(), tag, "change {change}: key");
        assert_eq!(fx.v.key_epoch(), 0, "change {change}: epoch");
        seen.push(refusal);
    }
    assert_eq!(
        seen[0], seen[1],
        "the same refusal with and without a password change"
    );
    seen[0]
}

/// A swap set that leaves out any one reference is refused as `Missing`, naming that
/// reference, whether it sits on a live item, is the one the image icon names, or is held
/// by an item in the trash; so is the empty set, which names the first reference
/// `attachment_refs` lists. Nothing changes, and the complete set then goes through.
#[test]
fn a_rotation_whose_swap_set_misses_a_reference_is_refused() {
    let mut fx = phase3();
    let complete = fx.swaps.clone();
    for left_out in 0..complete.len() {
        let mut partial = complete.clone();
        let (item, attachment, _) = partial.remove(left_out);
        assert_eq!(
            refused_reseal(&mut fx, &partial),
            ResealRefusal::Missing { item, attachment },
            "without swap {left_out}"
        );
    }
    let (item, first) = fx.v.attachment_refs().next().unwrap();
    let first = ResealRefusal::Missing {
        item,
        attachment: first.id,
    };
    assert_eq!(refused_reseal(&mut fx, &[]), first);
    // Only the trashed item's reference named: the first missing one is still reported in
    // `attachment_refs` order, not in the order of the swaps.
    let only_trashed = complete.iter().filter(|s| s.0 == fx.trashed).cloned();
    let only_trashed: Vec<_> = only_trashed.collect();
    assert!(matches!(
        refused_reseal(&mut fx, &only_trashed),
        ResealRefusal::Missing { item, .. } if item == fx.live
    ));
    // The text names the pair and nothing else of the vault.
    let ResealRefusal::Missing { attachment, .. } = first else {
        unreachable!()
    };
    assert_eq!(
        VaultError::ResealRefused(first).to_string(),
        format!("re-seal refused: no swap names attachment {attachment} on item {item}")
    );

    fx.v.replace_attachment_refs_and_rotate(&complete, &pw(), None, None, T_SWAP)
        .unwrap();
    assert_swapped(&fx.v, &fx);
    assert_eq!(fx.v.key_epoch(), 1);
}

/// A swap that names something the vault does not hold is refused as `Unknown`: an item
/// that does not exist, an attachment id the named item does not hold, another item's
/// attachment, a reference already removed (its marker is not a reference), and a
/// reference of an item whose tombstone was stripped. The complete set beside it does not
/// help, and the first such swap in call order is the one named.
#[test]
fn a_rotation_whose_swap_set_names_a_reference_the_vault_does_not_hold_is_refused() {
    let mut fx = phase3();
    let complete = fx.swaps.clone();
    let spare = |name: &str| new_ref(name, 3, T0).unwrap();
    let ghost_item = Uuid::from_u128(0x6057);
    let ghost_ref = Uuid::from_u128(0x6058);
    let on_trashed = complete[1].1;
    let extras = [
        ("unknown item", ghost_item, complete[0].1),
        ("unknown attachment", fx.live, ghost_ref),
        ("another item's attachment", fx.live, on_trashed),
        ("both unknown", ghost_item, ghost_ref),
    ];
    for (what, item, attachment) in extras {
        let expected = ResealRefusal::Unknown { item, attachment };
        let extra = (item, attachment, spare("extra.bin"));
        // Alone, after the complete set, before it, and in its middle.
        let alone = vec![extra.clone()];
        let mut last = complete.clone();
        last.push(extra.clone());
        let mut first = complete.clone();
        first.insert(0, extra.clone());
        let mut middle = complete.clone();
        middle.insert(1, extra);
        for (place, swaps) in [
            ("alone", alone),
            ("last", last),
            ("first", first),
            ("middle", middle),
        ] {
            assert_eq!(refused_reseal(&mut fx, &swaps), expected, "{what}, {place}");
        }
    }
    // Two unknown swaps: the first in call order is reported.
    let two = [
        (fx.live, ghost_ref, spare("a.bin")),
        (ghost_item, ghost_ref, spare("b.bin")),
    ];
    assert_eq!(
        refused_reseal(&mut fx, &two),
        ResealRefusal::Unknown {
            item: fx.live,
            attachment: ghost_ref
        }
    );

    // A removed reference leaves a marker, and a marker is not a reference: the swap set
    // for the remaining ones is complete, and one that still names the removed id is not.
    let (removed_item, removed, _) = complete[2].clone();
    fx.v.remove_attachment_ref(removed_item, removed, 1_900)
        .unwrap();
    assert_eq!(
        refused_reseal(&mut fx, &complete),
        ResealRefusal::Unknown {
            item: removed_item,
            attachment: removed
        }
    );
    // A stripped tombstone holds no reference: naming its former one is refused too.
    let (stripped_item, stripped, _) = complete[1].clone();
    fx.v.delete_permanently(stripped_item, 1_950).unwrap();
    assert_eq!(
        refused_reseal(&mut fx, &complete[..2]),
        ResealRefusal::Unknown {
            item: stripped_item,
            attachment: stripped
        }
    );
    fx.v.replace_attachment_refs_and_rotate(&complete[..1], &pw(), None, None, T_SWAP)
        .unwrap();
    assert_eq!(ref_ids(&fx.v, fx.live), [complete[0].2.id]);
    assert_eq!(fx.v.attachment_refs().count(), 1);
}

/// Two swaps for one reference are refused as `Duplicate` at the second of them, whether
/// the two new references are the same or differ, and wherever the pair stands. An
/// unknown swap standing before the repeat is reported instead (call order).
#[test]
fn a_rotation_whose_swap_set_names_a_reference_twice_is_refused() {
    let mut fx = phase3();
    let complete = fx.swaps.clone();
    for (i, (item, attachment, new)) in complete.iter().enumerate() {
        let expected = ResealRefusal::Duplicate {
            item: *item,
            attachment: *attachment,
        };
        for again in [new.clone(), new_ref("other.bin", 4, T0).unwrap()] {
            let repeat = (*item, *attachment, again);
            let mut at_end = complete.clone();
            at_end.push(repeat.clone());
            assert_eq!(
                refused_reseal(&mut fx, &at_end),
                expected,
                "swap {i} at the end"
            );
            let mut adjacent = complete.clone();
            adjacent.insert(i, repeat.clone());
            assert_eq!(
                refused_reseal(&mut fx, &adjacent),
                expected,
                "swap {i} adjacent"
            );
            // Nothing but the same swap twice: the repeat is found before what is missing.
            let twice = [repeat.clone(), repeat];
            assert_eq!(
                refused_reseal(&mut fx, &twice),
                expected,
                "swap {i} twice, alone"
            );
        }
    }
    let ghost = (Uuid::from_u128(0x6059), Uuid::from_u128(0x605A));
    let mut mixed = complete.clone();
    mixed.push((ghost.0, ghost.1, new_ref("g.bin", 1, T0).unwrap()));
    mixed.push(complete[0].clone());
    assert_eq!(
        refused_reseal(&mut fx, &mixed),
        ResealRefusal::Unknown {
            item: ghost.0,
            attachment: ghost.1
        }
    );
    // Two swaps to one NEW id for two different references stay the swap error they were.
    let mut same_new = complete.clone();
    same_new[2].2 = same_new[0].2.clone();
    let err =
        fx.v.replace_attachment_refs_and_rotate(&same_new, &pw(), None, None, T_SWAP)
            .unwrap_err();
    assert!(
        matches!(&err, VaultError::Malformed(m) if m.contains("duplicate attachment")),
        "{err:?}"
    );
    fx.v.replace_attachment_refs_and_rotate(&complete, &pw(), None, None, T_SWAP)
        .unwrap();
    assert_swapped(&fx.v, &fx);
}

/// The rule belongs to the rotation. `replace_attachment_refs` keeps the key, so the
/// references it leaves alone stay readable and a partial set is what it is for; its
/// refusals of an unknown item or attachment stay `Malformed` with their texts. The rule
/// holds in every format version a rotation starts from (below 4 the rotation is also the
/// upgrade), and a refusal leaves the version where it was.
#[test]
fn the_completeness_rule_is_the_rotations_only_and_holds_from_every_version() {
    let mut fx = phase3();
    let before = snapshot(&fx.v);
    malformed(
        fx.v.replace_attachment_refs(
            &[(Uuid::from_u128(1), fx.swaps[0].1, resealed(&fx.swaps[0].2))],
            T_SWAP,
        ),
        "unknown item",
    );
    malformed(
        fx.v.replace_attachment_refs(
            &[(fx.live, Uuid::from_u128(2), resealed(&fx.swaps[0].2))],
            T_SWAP,
        ),
        "unknown attachment",
    );
    assert_eq!(snapshot(&fx.v), before);
    fx.v.replace_attachment_refs(&fx.swaps[..1], T_SWAP)
        .unwrap();
    assert_eq!(
        fx.v.attachment_refs().count(),
        3,
        "a partial swap without a rotation"
    );

    for (version, bytes) in [
        (1, include_bytes!("fixtures/v1-attach.vault").to_vec()),
        (3, {
            let mut v = v3_vault();
            let item = v.insert(sample_item(1, T0), T0);
            add_refs(&mut v, item, 2, T0 + 100);
            v.serialize()
        }),
    ] {
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(dev_a());
        assert_eq!(v.header().format_version, version);
        let refs: Vec<_> = v.attachment_refs().map(|(i, r)| (i, r.clone())).collect();
        assert_eq!(refs.len(), 2, "version {version}");
        let complete: Vec<_> = refs.iter().map(|(i, r)| (*i, r.id, resealed(r))).collect();
        let before = snapshot(&v);
        for partial in [&complete[..1], &complete[1..], &[]] {
            let err = v
                .replace_attachment_refs_and_rotate(partial, &pw(), None, None, T_SWAP)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    VaultError::ResealRefused(ResealRefusal::Missing { .. })
                ),
                "version {version}: {err:?}"
            );
            assert_eq!(snapshot(&v), before, "version {version}");
            assert_eq!(
                v.header().format_version,
                version,
                "no upgrade on a refusal"
            );
        }
        v.replace_attachment_refs_and_rotate(&complete, &pw(), None, None, T_SWAP)
            .unwrap();
        assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
        assert_eq!(v.key_epoch(), 1);
        let ids: Vec<Uuid> = v.attachment_refs().map(|(_, r)| r.id).collect();
        assert!(
            complete
                .iter()
                .all(|s| ids.contains(&s.2.id) && !ids.contains(&s.1))
        );
        unlock(&v.serialize()).unwrap();
    }
}

// ---------------------------------------------------------------------------------------
// One item holding one attachment id twice (security review of the I-35 fix, 2026-12-05)
// ---------------------------------------------------------------------------------------

/// A saved vault whose item holds the reference `refs[0]` TWICE beside `refs[1]`, written
/// by a key holder (no call of the crate writes it; the decoder accepts it). `later` moves
/// the second copy's `added_at` ahead of everything else on the item.
fn file_with_a_reference_held_twice(later: bool) -> (Vec<u8>, Uuid, Vec<AttachmentRef>) {
    let (v, item, refs) = vault_with_refs(2);
    let saved = v.serialize();
    let mut doubled = v.get(item).unwrap().clone();
    let mut copy = refs[0].clone();
    if later {
        copy.added_at = doubled.modified_at;
    }
    doubled.attachments.push(copy);
    (reseal_item(&saved, &doubled), item, refs)
}

fn held(v: &UnlockedVault, item: Uuid, id: Uuid) -> usize {
    let refs = &v.get(item).unwrap().attachments;
    refs.iter().filter(|a| a.id == id).count()
}

/// The reviewer's reproduction. One swap for the doubled reference used to pass the
/// completeness check (it compared sets), the rotation returned `Ok`, and the second copy
/// stayed, with the old id and key, beside the first copy's removal marker; every `update`
/// of the item then failed. Now such a vault opens, reads and saves as before, and every
/// rotation is refused as `Duplicate` naming the reference, whatever the swaps say and
/// before the password is looked at; the swap without a rotation refuses the doubled
/// reference too. Nothing changes on a refusal.
#[test]
fn a_vault_holding_a_reference_twice_opens_and_reads_but_refuses_the_rotation() {
    for later in [false, true] {
        let (file, item, refs) = file_with_a_reference_held_twice(later);
        let twice = refs[0].id;
        let mut v = reopen_bytes(&file);
        assert_eq!(held(&v, item, twice), 2, "the decoder is not tightened");
        assert_eq!(v.attachment_refs().count(), 3);
        assert_eq!(v.attachment_ids().filter(|id| *id == twice).count(), 2);
        // A save keeps what was read, and the saved file opens again.
        assert_eq!(held(&reopen_bytes(&v.serialize()), item, twice), 2);

        let expected = VaultError::ResealRefused(ResealRefusal::Duplicate {
            item,
            attachment: twice,
        });
        let one = vec![(item, twice, resealed(&refs[0]))];
        let both = vec![
            (item, twice, resealed(&refs[0])),
            (item, refs[1].id, resealed(&refs[1])),
        ];
        let named_twice = vec![
            (item, twice, resealed(&refs[0])),
            (item, twice, resealed(&refs[0])),
            (item, refs[1].id, resealed(&refs[1])),
        ];
        let before = snapshot(&v);
        let wrong = secret("not the password");
        for (what, swaps) in [
            ("the reviewer's single swap", &one),
            ("a swap per id", &both),
            ("the doubled one named twice", &named_twice),
            ("no swap", &Vec::new()),
        ] {
            for old in [pw(), wrong.clone()] {
                for change in [false, true] {
                    let new = new_pw();
                    let (new, kdf) = match change {
                        true => (Some(&new), Some(fresh_kdf(0x52))),
                        false => (None, None),
                    };
                    let err = v
                        .replace_attachment_refs_and_rotate(swaps, &old, new, kdf, T_SWAP)
                        .unwrap_err();
                    assert_eq!(err, expected, "{what}, change {change}");
                    assert_eq!(snapshot(&v), before, "{what}");
                    assert_eq!(v.key_epoch(), 0, "{what}");
                }
            }
        }
        // The swap without a rotation: the doubled reference is refused, the other is not.
        malformed(
            v.replace_attachment_refs(&one, T_SWAP),
            "duplicate attachment",
        );
        assert_eq!(snapshot(&v), before);
        v.replace_attachment_refs(&both[1..], T_SWAP).unwrap();
        assert_eq!(held(&v, item, twice), 2);
    }
}

/// What such a vault can do, and the two repairs.
///
/// - An ordinary `update` (here a title change) still works and keeps both copies: the
///   item stays editable. `update` only refuses to make it worse (a third copy).
/// - Repair 1, keep the attachment: drop the extra copy inside `update`. No marker is
///   written, the id is held once, and the rotation with a complete swap set goes through.
/// - Repair 2, remove the attachment: `remove_attachment_ref` removes EVERY copy and
///   leaves one marker that covers the newest of them, so nothing stays beside the marker
///   and later updates work; the rotation then needs only the remaining reference.
#[test]
fn a_reference_held_twice_is_repaired_by_dropping_a_copy_or_removing_the_attachment() {
    for later in [false, true] {
        let (file, item, refs) = file_with_a_reference_held_twice(later);
        let twice = refs[0].id;

        let mut v = reopen_bytes(&file);
        v.update(item, T_SWAP, |i| i.title = "still editable".into())
            .unwrap();
        assert_eq!(held(&v, item, twice), 2);
        let before = snapshot(&v);
        let third = refs[0].clone();
        malformed(
            v.update(item, T_SWAP + 1, |i| i.attachments.push(third)),
            "duplicate attachment",
        );
        assert_eq!(snapshot(&v), before, "restored");

        // Repair 1.
        v.update(item, T_SWAP + 2, |i| {
            let at = i.attachments.iter().rposition(|a| a.id == twice).unwrap();
            i.attachments.remove(at);
        })
        .unwrap();
        assert_eq!(held(&v, item, twice), 1);
        assert!(v.get(item).unwrap().removed_attachments.is_empty());
        let swaps: Vec<_> = refs.iter().map(|r| (item, r.id, resealed(r))).collect();
        v.replace_attachment_refs_and_rotate(&swaps, &pw(), None, None, T_SWAP + 3)
            .unwrap();
        assert_eq!(ref_ids(&v, item), [swaps[0].2.id, swaps[1].2.id]);
        v.update(item, T_SWAP + 4, |i| i.favorite = !i.favorite)
            .unwrap();
        assert_eq!(v.attachment_refs().count(), 2);
        reopen_bytes(&v.serialize());

        // Repair 2.
        let mut v = reopen_bytes(&file);
        let newest = v.get(item).unwrap().attachments.iter();
        let newest = newest.filter(|a| a.id == twice).map(|a| a.added_at).max();
        v.remove_attachment_ref(item, twice, 0).unwrap();
        let it = v.get(item).unwrap();
        assert_eq!(held(&v, item, twice), 0, "every copy");
        let markers: Vec<_> = it
            .removed_attachments
            .iter()
            .filter(|t| t.id == twice)
            .collect();
        assert_eq!(markers.len(), 1);
        assert!(
            markers[0].removed_at >= newest.unwrap(),
            "covers the newest copy"
        );
        v.update(item, T_SWAP + 5, |i| i.title = "after the removal".into())
            .unwrap();
        let rest = vec![(item, refs[1].id, resealed(&refs[1]))];
        v.replace_attachment_refs_and_rotate(&rest, &pw(), None, None, T_SWAP + 6)
            .unwrap();
        assert_eq!(ref_ids(&v, item), [rest[0].2.id]);
        // A peer still holding both copies drops them at the merge (the marker).
        let mut peer = reopen_bytes(&file);
        peer.set_device_id(dev_b());
        peer.merge_from(&v).unwrap();
        assert_eq!(held(&peer, item, twice), 0);
    }
}

/// Writer side: no call puts an attachment id on an item twice. `try_insert` refuses an
/// item that carries one (`insert` panics on it), `update` refuses a closure that leaves
/// one and restores the item, and `add_attachment_ref` refused it already.
#[test]
fn no_call_writes_one_attachment_id_twice_on_an_item() {
    let (mut v, item, refs) = vault_with_refs(2);
    let before = snapshot(&v);
    let mut doubled = sample_item(7, T0);
    doubled.attachments = vec![refs[0].clone(), refs[1].clone(), refs[0].clone()];
    let err = v.try_insert(doubled.clone(), T0).unwrap_err();
    assert!(
        matches!(&err, VaultError::Malformed(m) if m.contains("duplicate attachment")),
        "{err:?}"
    );
    assert!(v.get(doubled.id).is_none());
    let copy = refs[1].clone();
    malformed(
        v.update(item, T_SWAP, |i| i.attachments.push(copy)),
        "duplicate attachment",
    );
    malformed(
        v.add_attachment_ref(item, refs[0].clone(), T_SWAP),
        "duplicate attachment",
    );
    assert_eq!(snapshot(&v), before);
    // The same references once each are fine, on a new item as well (blob names are
    // vault-wide, but that is the caller's rule; this one is per item).
    doubled.attachments.pop();
    v.try_insert(doubled, T0).unwrap();
    let panicked = std::panic::catch_unwind(|| {
        let (mut v, _, refs) = vault_with_refs(1);
        let mut twice = sample_item(8, T0);
        twice.attachments = vec![refs[0].clone(), refs[0].clone()];
        v.insert(twice, T0);
    });
    assert!(panicked.is_err(), "insert has no error channel");
}

fn reopen_bytes(bytes: &[u8]) -> UnlockedVault {
    let mut v = unlock(bytes).unwrap();
    v.set_device_id(dev_a());
    v
}
