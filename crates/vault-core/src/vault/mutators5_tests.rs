//! The last calls opened at format 5 (2026-12-19): the attachment references, the slot
//! calls, the password change and the three rotations. None has a rule of its own there
//! (design §3: header, key slots and attachments are unchanged); what is pinned is that
//! each works on a vault at 5, loses no id, pair or marker, writes a file that reads back,
//! and meets the header rule of the format 5 merge. In-crate, because a vault at 5 exists
//! only here. An id is compared, never printed.

use secrecy::{SecretString, SecretVec};

use super::fleet5::{copy, reopen};
use super::format5_tests::{pw, secret, state, titled};
use super::lineage::tests::same;
use super::write5_tests::{five, four, settled};
use super::*;
use crate::attachment::new_ref;
use crate::format::{VALUE_ID_VERSION as V5, encode_item_plain_for};
use crate::kdf::KdfParams;

/// The vault is in the normal form with every id, and its saved file, opened with the key
/// it runs on, reads back as held and is written again to the same payloads.
fn check(v: &UnlockedVault) {
    assert!(settled(v));
    let back = reopen(v);
    let pairs = v.items.values().zip(back.items.values());
    assert!(pairs.clone().all(|(a, b)| same(a, b)) && pairs.count() == v.items.len());
    assert!(state(&back) == state(v) && state(&reopen(&back)) == state(v));
}

/// Every item's format 5 payload without what an attachment call may write: references,
/// their markers and the record's stamp and device. Values, names, kinds, field stamps,
/// history, `rev`, `prior` and id markers are all in it.
fn rest(v: &UnlockedVault) -> Vec<Vec<u8>> {
    let of = |item: &Item| {
        let mut i = item.clone();
        (i.attachments, i.removed_attachments) = (Vec::new(), Vec::new());
        (i.modified_at, i.device_id) = (0, Uuid::nil());
        encode_item_plain_for(V5, &i).to_vec()
    };
    v.items.values().map(of).collect()
}

fn locked(v: &UnlockedVault) -> LockedVault {
    let file = VaultFile::parse(&v.serialize()).unwrap();
    LockedVault { file }
}

fn kek() -> SecretVec<u8> {
    SecretVec::new(vec![7u8; 32])
}

#[test]
fn attachment_references_are_added_swapped_and_removed_at_5_and_no_id_moves() {
    let (mut v, login, password, _) = five();
    let trashed = titled(&v, "trashed").id;
    let before = copy(&v);
    let [a, b, c] = ["a", "b", "c"].map(|name| new_ref(name, 1, 1).unwrap());
    v.add_attachment_ref(login, a.clone(), 20_000).unwrap();
    v.add_attachment_ref(trashed, b.clone(), 20_000).unwrap();
    let ids = |v: &UnlockedVault, id| -> Vec<Uuid> {
        let refs = v.items[&id].attachments.iter();
        refs.map(|r| r.id).collect()
    };
    assert!(ids(&v, login) == [a.id] && v.items[&login].modified_at == 20_000);
    assert!(ids(&v, trashed) == [b.id] && v.items[&trashed].is_trashed());
    assert!(rest(&v) == rest(&before) && v.attachment_refs().count() == 2);
    check(&v);
    // The copy from before the calls takes both records as they are; nothing comes back.
    let mut peer = copy(&before);
    let report = peer.merge_from(&v).unwrap();
    assert!(report.updated == 2 && state(&peer) == state(&v));
    assert!(!v.merge_from(&before).unwrap().changed());

    v.replace_attachment_refs(&[(login, a.id, c.clone())], 21_000)
        .unwrap();
    v.remove_attachment_ref(trashed, b.id, 22_000).unwrap();
    let marker = |v: &UnlockedVault, id| v.items[&id].removed_attachments.clone();
    let at = |id, removed_at| vec![AttachmentTombstone { id, removed_at }];
    assert!(ids(&v, login) == [c.id] && marker(&v, login) == at(a.id, 21_000));
    assert!(ids(&v, trashed).is_empty() && marker(&v, trashed) == at(b.id, 22_000));
    assert!(v.items[&login].modified_at == 21_000 && v.items[&trashed].is_trashed());
    assert!(rest(&v) == rest(&before));
    check(&v);
    // A refusal changes nothing at 5 either: an id already held, an id no longer held.
    let was = state(&v);
    assert!(v.add_attachment_ref(login, c.clone(), 23_000).is_err());
    assert!(v.remove_attachment_ref(login, a.id, 23_000).is_err() && state(&v) == was);
    // The copy that still holds the two old references drops them by the markers.
    assert!(peer.merge_from(&v).unwrap().updated == 2 && state(&peer) == state(&v));
    // And a value written afterwards follows the write rule beside the reference.
    v.set_field(login, password, secret("p4"), 24_000).unwrap();
    assert!(ids(&v, login) == [c.id] && rest(&v) != rest(&before));
    check(&v);
}

#[test]
fn the_slot_calls_and_a_password_change_at_5_write_the_header_only() {
    let (mut v, ..) = five();
    let before = copy(&v);
    let slot = v.try_add_enclave_slot(&kek(), 20_000).unwrap();
    let second = v.add_enclave_slot(&kek(), 20_001);
    let third = v
        .try_add_enclave_slot_with_created_at(&kek(), 5, 20_002)
        .unwrap();
    v.remove_slot(second, 20_003).unwrap();
    v.remove_slot(third, 20_004).unwrap();
    v.change_password(&pw(), &secret("new"), KdfParams::for_tests(), 20_005)
        .unwrap();
    // The header moved, under its own version; no item, key or epoch did.
    assert!(v.header.format_version == V5 && v.header.slots_modified_at == Some(20_005));
    assert!(state(&v).1 == state(&before).1 && v.local_state_tag() == before.local_state_tag());
    assert!(v.key_epoch() == before.key_epoch() && v.slots().count() == 2);
    check(&v);
    // A refusal leaves it alone at 5 too.
    let was = state(&v);
    let wrong = v.change_password(&pw(), &pw(), KdfParams::for_tests(), 20_006);
    assert!(wrong == Err(VaultError::WrongPassword) && v.remove_slot(second, 20_006).is_err());
    assert!(state(&v) == was);
    // The saved file is a format 5 file: the new password and the enclave KEK open it
    // (slots wrapped under the AAD of 5), the old password does not.
    let file = locked(&v);
    let old = file.unlock(&pw()).map(|_| ());
    assert!(old == Err(VaultError::WrongPassword));
    for opened in [
        file.unlock(&secret("new")),
        file.unlock_with_kek(slot, &kek()),
    ] {
        assert!(state(&opened.unwrap()) == state(&v));
    }
    // The header merge at 5: the copy from before takes the later header, and no item.
    let mut peer = copy(&before);
    let report = peer.merge_from(&v).unwrap();
    assert!(report.header_updated && report.unchanged == peer.items.len());
    assert!(state(&peer) == state(&v) && !v.merge_from(&before).unwrap().changed());
}

type Rotate = fn(&mut UnlockedVault) -> Result<(), VaultError>;

/// Each rotation at 5: the version stays, the epoch rises, every item is held as before
/// (a re-seal moves the references and the stamps of their items, nothing else), the file
/// opens with the password and not with the old key, and the header rule of the format 5
/// merge treats the rotated vault as 03 §5 says: it wins over its copy from before, over a
/// later slot change of that copy, and over a device still at format 4; the pair with a
/// format 4 vault that rotated more often is refused until that vault upgrades.
#[test]
fn a_rotation_at_5_keeps_the_version_and_every_id_and_wins_the_header_merge() {
    let rotations: [(Rotate, fn() -> SecretString); 3] = [
        (|v| v.rotate_vault_key(&pw(), 30_000), pw),
        (
            |v| {
                let (new, kdf) = (secret("new"), KdfParams::for_tests());
                v.change_password_and_rotate(&pw(), &new, kdf, 30_000)
            },
            || secret("new"),
        ),
        (
            |v| {
                let again = |(item, r): (Uuid, &AttachmentRef)| {
                    let new = new_ref(&r.name, r.size, r.added_at).unwrap();
                    (item, r.id, new)
                };
                let swaps: Vec<_> = v.attachment_refs().map(again).collect();
                v.replace_attachment_refs_and_rotate(&swaps, &pw(), None, None, 30_000)
            },
            pw,
        ),
    ];
    for (n, (rotate, password)) in rotations.into_iter().enumerate() {
        let (mut v, login, ..) = five();
        let trashed = titled(&v, "trashed").id;
        for id in [login, trashed] {
            let reference = new_ref("a", 1, 20_000).unwrap();
            v.add_attachment_ref(id, reference, 20_000).unwrap();
        }
        v.add_enclave_slot(&kek(), 20_000);
        let before = copy(&v);
        rotate(&mut v).unwrap();
        assert!(v.header.format_version == V5 && v.key_epoch() == before.key_epoch() + 1);
        assert!(v.local_state_tag() != before.local_state_tag(), "{n}");
        let password_only = |s: &Slot| s.is_key_of(SlotKind::Password);
        assert!(v.header.slots.iter().all(password_only), "{n}");
        // Only the re-seal writes an item: two references swapped, their items restamped.
        let reseal = n == 2;
        assert!(rest(&v) == rest(&before) && (state(&v).1 != state(&before).1) == reseal);
        let old_refs: Vec<Uuid> = before.attachment_ids().collect();
        let kept = |id: Uuid| old_refs.contains(&id);
        assert!(v.attachment_ids().all(|id| kept(id) != reseal), "{n}");
        check(&v);
        let file = locked(&v);
        let opened = file.unlock(&password()).unwrap();
        assert!(state(&opened) == state(&v), "{n}");
        let old_key = before.keys.vault_key.clone();
        assert!(file.unlock_with_vault_key(old_key, false, None).is_err());

        // The copy from before the rotation changed its slot set LATER: the epoch decides.
        let mut stale = copy(&before);
        stale.add_enclave_slot(&kek(), 99_000);
        let report = stale.merge_from(&v).unwrap();
        assert!(report.header_updated && stale.local_state_tag() == v.local_state_tag());
        assert!(state(&stale) == state(&v) && !v.merge_from(&before).unwrap().changed());
        // A device still at format 4 takes the rotated header in as its own upgrade.
        let mut old = four();
        assert!(old.merge_from(&v).unwrap().header_updated && state(&old) == state(&v));
        assert!(old.local_state_tag() == v.local_state_tag());
        // One that rotated twice at format 4 holds the newer key under the older version:
        // refused in both directions, nothing touched, until it upgrades; then it wins.
        let mut ahead = four();
        ahead.rotate_vault_key(&pw(), 1).unwrap();
        // (After ONE rotation the counts are equal: no refusal, the version decides as
        // the header tuple says, and the key rotated to at format 4 is the one replaced.)
        let mut level = copy(&ahead);
        assert!(level.merge_from(&v).unwrap().header_updated, "{n}");
        assert!(level.local_state_tag() == v.local_state_tag(), "{n}");
        ahead.rotate_vault_key(&pw(), 2).unwrap();
        let refused = |ours: &mut UnlockedVault, peer: &UnlockedVault| {
            let was = (state(ours), ours.local_state_tag());
            ours.merge_from(peer).err() == Some(VaultError::StaleKeyEpoch)
                && (state(ours), ours.local_state_tag()) == was
        };
        assert!(refused(&mut v, &ahead) && refused(&mut ahead, &v), "{n}");
        ahead.upgrade_format(&pw(), 3).unwrap();
        let report = v.merge_from(&ahead).unwrap();
        assert!(report.header_updated && v.key_epoch() == 2, "{n}");
        assert!(v.local_state_tag() == ahead.local_state_tag() && rest(&v) == rest(&before));
        check(&v);
    }
}
