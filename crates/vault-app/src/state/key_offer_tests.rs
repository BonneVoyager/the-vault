//! The key-offer prompt (owner decision 2026-12-22 on review W-b, "ask instead"; 05 §3):
//! a plain unlock leaves a conflicted copy under another vault key in place and offers it;
//! only Continue with the master password takes its key. Also security review 2026-12-22
//! L-64: sync events raised by an unlock wait for its finish. Security review 2026-12-23
//! M-13: a copy whose merge would keep the key is offered too, with its own wording.

use super::*;
use crate::state::sync::VAULT_UPDATED;
use crate::state::{KEY_OFFER, KEY_OFFER_KEEPS_KEY};

fn offers(s: &AppState) -> Vec<PathBuf> {
    s.vault.as_ref().unwrap().key_offers()
}

fn tag(s: &AppState) -> [u8; 32] {
    s.unlocked_vault().unwrap().local_state_tag()
}

/// An edit the autosave has not written yet.
fn unsaved(state: &Entity<AppState>, cx: &mut TestAppContext) {
    state.update(cx, |s, _| {
        let t = now();
        let v = s.vault.as_mut().unwrap();
        v.edit(|v| v.insert(Item::new("unsaved", Uuid::nil(), t), t))
            .unwrap();
        assert!(v.is_dirty());
    });
}

/// No copy, no prompt; a key mismatch hides it; "Not now" hides it until the next unlock
/// or a new offer, and leaves the copy untouched.
#[gpui::test]
fn the_prompt_shows_for_an_offer_only_and_not_now_hides_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _bio, _, _pb, _, planted) = offered_copy(dir.path(), false, cx);
    let bytes = std::fs::read(&planted).unwrap();
    state.update(cx, |s, cx| {
        s.sync.key_mismatch = true;
        assert!(!s.sync.offers_key() && s.sync.has_banner());
        s.sync.key_mismatch = false;
        s.dismiss_key_offer(cx);
        assert!(!s.sync.offers_key() && !s.sync.has_banner());
        s.tick(0.0, cx);
        assert!(!s.sync.offers_key(), "ticks do not bring it back");
        // A new offer (vault-sync raises one per copy content).
        s.handle_sync_event(SyncEvent::KeyOfferedByConflictCopy(planted.clone()), cx);
        assert!(s.sync.offers_key(), "a new offer");
        s.dismiss_key_offer(cx);
    });
    lock(&state, cx);
    state.update(cx, |s, cx| {
        assert!(!s.sync.key_offer);
        s.unlock(pw(), cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.sync.offers_key(), "offered again at the next unlock");
        assert_eq!(offers(s), std::slice::from_ref(&planted));
    });
    assert_eq!(std::fs::read(&planted).unwrap(), bytes, "copy untouched");

    // Without a copy: the same unlock, no prompt.
    std::fs::remove_file(&planted).unwrap();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    assert!(
        state.read_with(cx, |s, _| !s.sync.key_offer),
        "went with its file"
    );
    lock(&state, cx);
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked);
        assert!(!s.sync.offers_key() && !s.sync.has_banner());
    });
}

/// Continue with the right password: the key is taken, an unsaved edit made before it
/// is kept and saved, Touch ID cleaned up, the notice shown, the copy absorbed, the
/// prompt gone.
#[gpui::test]
fn continue_takes_the_key_and_keeps_an_unsaved_edit(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, a_tag, pb, enrolment, planted) = offered_copy(dir.path(), false, cx);
    unsaved(&state, cx);
    state.update(cx, |s, cx| s.accept_key_offers(pw(), cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.busy.is_none());
        assert_eq!(tag(s), a_tag);
        assert_eq!(titles(s), ["A1", "A2", "B1", "unsaved"]);
        assert!(!planted.exists(), "absorbed");
        assert!(!s.sync.offers_key() && s.sync.key_offer_error.is_none());
        assert!(unenrolled(&bio));
        assert!(!s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
        assert!(s.foreign_strip().is_none());
        assert!(toast(s).starts_with(KEY_FROM_COPY), "{}", toast(s));
    });
    assert!(!kek_opens(&pb, &enrolment));
    let mut fresh = SyncedVault::open(&pb, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    let on_disk = fresh.vault().unwrap();
    assert_eq!(on_disk.local_state_tag(), a_tag);
    assert!(on_disk.items().any(|i| i.title == "unsaved"), "saved");
}

/// A wrong password changes nothing: the red line, the prompt stays, the copy is
/// byte-identical, the key and Touch ID are as they were, the unsaved edit is still there.
#[gpui::test]
fn a_wrong_password_changes_nothing(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, a_tag, _pb, _, planted) = offered_copy(dir.path(), false, cx);
    let bytes = std::fs::read(&planted).unwrap();
    unsaved(&state, cx);
    let own = state.read_with(cx, |s, _| tag(s));
    state.update(cx, |s, cx| s.accept_key_offers(pw2(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.sync.key_offer_error.as_deref(),
            Some("Wrong password. Try again.")
        );
        assert!(s.sync.offers_key(), "the prompt stays");
        assert_eq!((tag(s), offers(s)), (own, vec![planted.clone()]));
        assert_ne!(own, a_tag);
        assert_eq!(titles(s), ["A1", "B1", "unsaved"]);
        assert!(!unenrolled(&bio) && s.owned_policy().is_some());
    });
    assert_eq!(std::fs::read(&planted).unwrap(), bytes);
}

/// A lock while the step runs: it locks at once; the step's key change is cleaned up
/// before the vault locks, and its notice waits for the next unlock, which finds the
/// vault this Mac's (no strip) and the copy gone.
#[gpui::test]
fn a_lock_during_the_step_still_cleans_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, a_tag, _pb, _, planted) = offered_copy(dir.path(), true, cx);
    let work = Duration::from_secs(2);
    state.update(cx, |s, cx| {
        s.fake_work_time = work;
        s.accept_key_offers(pw(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert_eq!(s.busy, Some(Busy::Reverifying));
        s.lock(cx);
        assert!(s.locked && !s.sync.key_offer);
        s.fake_work_time = Duration::ZERO;
    });
    cx.executor().advance_clock(work);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert!(unenrolled(&bio), "cleaned up before the lock");
        assert!(!s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
        assert_eq!(s.local_session().unwrap().tag.0, a_tag);
    });
    assert!(!planted.exists());
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(tag(s), a_tag);
        assert!(s.foreign_strip().is_none(), "accepted at equal epochs");
        assert!(!s.sync.offers_key());
        assert!(toast(s).starts_with(KEY_FROM_COPY), "{}", toast(s));
    });
}

/// The real unlock hold with a tick inside it, over a planted copy under another key: the
/// unlock's events are still queued after its finish. Returns the copy's path. Both Macs at
/// 5 since package 4f (B was a stale upgrade to 5, A's copy at 4).
fn held_unlock_with_offer(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, PathBuf) {
    let (pa, mut a, pb, mut b) = two_macs_at_5(dir);
    add(&mut b, "B1");
    later();
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    drop(a);
    let (state, _bio) = app_on(b, &dir.join("local"), cx);
    lock(&state, cx);
    let planted = pb.join("vault 2.bin");
    std::fs::copy(pa.join(VAULT_FILE_NAME), pb.join(".copy.tmp")).unwrap();
    std::fs::rename(pb.join(".copy.tmp"), &planted).unwrap();
    state.update(cx, |s, cx| {
        let v = s.vault.as_mut().unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        s.tick(0.0, cx);
        s.unlock_hold = MIN_UNLOCK_HOLD;
        s.unlock(pw(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert_eq!(s.busy, Some(Busy::Unlocking), "held");
        assert!(s.locked);
        s.tick(0.0, cx);
        let queued = s.sync_events.as_ref().unwrap().len();
        assert!(queued > 0, "the unlock's events wait for its finish");
    });
    cx.executor().advance_clock(MIN_UNLOCK_HOLD);
    cx.run_until_parked();
    (state, planted)
}

/// L-64: with the real unlock hold, a tick between the unlock's work and its finish
/// leaves the unlock's events queued (it used to handle them while "locked"), and the
/// prompt is up once the finish has run, before any later tick.
#[gpui::test]
fn the_prompt_is_up_after_a_held_unlock_with_a_tick_inside(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, planted) = held_unlock_with_offer(dir.path(), cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.busy.is_none(), "{:?}", s.error);
        assert!(s.sync.offers_key(), "up at the finish");
        assert_eq!(offers(s), std::slice::from_ref(&planted));
    });
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(s.sync.offers_key(), "and after the queued offer is handled");
        assert!(s.sync_events.as_ref().unwrap().is_empty());
    });
}

/// "Not now" clicked before the unlock's own offer event is handled (within the tick after
/// the finish, also with a task holding the vault then) holds: that event does not bring
/// the prompt back; an offer reported later for the copy (other bytes) does.
#[gpui::test]
fn not_now_holds_against_the_unlocks_own_queued_offer(cx: &mut TestAppContext) {
    for task_holds in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, planted) = held_unlock_with_offer(dir.path(), cx);
        state.update(cx, |s, cx| {
            assert!(s.sync.offers_key());
            assert!(!s.sync_events.as_ref().unwrap().is_empty(), "still queued");
            if task_holds {
                s.busy = Some(Busy::Attaching);
            }
            s.dismiss_key_offer(cx);
            s.busy = None;
            s.tick(0.0, cx);
            assert!(s.sync_events.as_ref().unwrap().is_empty());
            assert!(!s.sync.offers_key(), "held (task_holds {task_holds})");
            s.handle_sync_event(SyncEvent::KeyOfferedByConflictCopy(planted.clone()), cx);
            assert!(s.sync.offers_key(), "a later report brings it back");
        });
    }
}

/// Review 2026-12-22 W2 (probe A1): the offered copy comes from a Mac that replaced its key
/// and rewrote its password slots under the same password, so the accept also reports
/// `PasswordChangedElsewhere`, which locks. The key change's cleanup runs all the same: the
/// Keychain item goes, the local entry moves to the new key, and the next unlock (also at
/// equal key epochs) shows no foreign strip. Both Macs at 5 since package 4f (B was a stale
/// upgrade to 5, A's copy at 4).
#[gpui::test]
fn w2_accepting_a_copy_with_other_password_slots_still_cleans_up(cx: &mut TestAppContext) {
    for b_rotates in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, mut a, pb, mut b) = two_macs_at_5(dir.path());
        if b_rotates {
            b.edit(|v| v.rotate_vault_key(&pw(), now()))
                .unwrap()
                .unwrap();
        }
        add(&mut b, "B1");
        let enrolment = enrol(&mut b);
        later();
        let mut kdf = a.vault().unwrap().header().kdf.clone();
        kdf.salt[0] ^= 1;
        a.edit(|v| v.change_password_and_rotate(&pw(), &pw(), kdf, now()))
            .unwrap()
            .unwrap();
        add(&mut a, "A2");
        let a_tag = a.vault().unwrap().local_state_tag();
        drop(a);
        let (state, bio) = app_on(b, &dir.path().join("local"), cx);
        use_slot(&state, &bio, enrolment.0, cx);
        lock(&state, cx);
        let planted = copy_then_unlock(&state, &pa, &pb, cx);
        assert!(state.read_with(cx, |s, _| s.sync.offers_key()));
        state.update(cx, |s, cx| s.accept_key_offers(pw(), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| s.tick(0.0, cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked, "the password change locks");
            assert!(
                unenrolled(&bio),
                "Keychain item kept (b_rotates {b_rotates})"
            );
            assert!(!s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
            assert_eq!(s.local_session().unwrap().tag.0, a_tag);
        });
        assert!(!planted.exists());
        state.update(cx, |s, cx| s.unlock(pw(), cx));
        cx.run_until_parked();
        state.update(cx, |s, cx| s.tick(0.0, cx));
        state.read_with(cx, |s, _| {
            assert!(!s.locked, "{:?}", s.error);
            assert_eq!(tag(s), a_tag);
            assert!(
                s.foreign_strip().is_none(),
                "foreign strip (b_rotates {b_rotates})"
            );
            assert!(toast(s).starts_with(KEY_FROM_COPY), "{}", toast(s));
        });
    }
}

/// `bytes` put at `<pkg>/<name>` by rename, as a provider delivers a conflicted copy.
fn plant(pkg: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let to = pkg.join(name);
    std::fs::write(pkg.join(".plant.tmp"), bytes).unwrap();
    std::fs::rename(pkg.join(".plant.tmp"), &to).unwrap();
    to
}

/// While locked: the copies planted so far seen (a rescan), then the password unlock and a
/// few ticks for its events (as `copy_then_unlock`).
fn rescan_then_unlock(state: &Entity<AppState>, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| {
        let v = s.vault.as_mut().unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        s.tick(0.0, cx);
    });
    state.update(cx, |s, cx| s.unlock(pw(), cx));
    cx.run_until_parked();
    for _ in 0..3 {
        state.update(cx, |s, cx| s.tick(0.0, cx));
        cx.run_until_parked();
    }
}

/// Review 2026-12-23 M-13 (as `review_1223.rs` in vault-sync): Mac B, the app, replaced the
/// vault key keeping the password ((5, 1), "B1") and is enrolled for real under it; Mac A,
/// still on the key from before ((5, 0)), saved "A2" later. Returns the app state locked
/// with its fake Keychain, B's key tag, A's and B's packages and the enrolment. A's file
/// planted beside B's is a copy whose header loses: its merge would keep B's key.
#[allow(clippy::type_complexity)]
fn older_key_copy(
    dir: &Path,
    cx: &mut TestAppContext,
) -> (
    Entity<AppState>,
    Arc<FakeBiometrics>,
    [u8; 32],
    PathBuf,
    PathBuf,
    (Uuid, SecretVec<u8>),
) {
    let (pa, mut a, pb, mut b) = two_macs_at_5(dir);
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let enrolment = enrol(&mut b);
    later();
    add(&mut a, "A2");
    drop(a);
    let (state, bio) = app_on(b, &dir.join("local"), cx);
    use_slot(&state, &bio, enrolment.0, cx);
    let b_tag = state.read_with(cx, |s, _| tag(s));
    lock(&state, cx);
    (state, bio, b_tag, pa, pb, enrolment)
}

/// M-13: the plain unlock leaves a copy from before the key replacement in place and offers
/// it with the second wording (no listed copy would replace the key); nothing merged, the
/// key, Touch ID and the copy untouched, no key-change notice.
#[gpui::test]
fn m13_an_older_key_copy_is_offered_with_the_keep_key_wording(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, b_tag, pa, pb, _) = older_key_copy(dir.path(), cx);
    let planted = copy_then_unlock(&state, &pa, &pb, cx);
    let bytes = std::fs::read(&planted).unwrap();
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(offers(s), std::slice::from_ref(&planted));
        assert!(
            s.vault
                .as_ref()
                .unwrap()
                .key_offers_replacing_key()
                .is_empty()
        );
        assert!(s.sync.offers_key(), "the prompt is up");
        assert_eq!(s.sync.key_offer_text(), KEY_OFFER_KEEPS_KEY);
        assert_eq!(titles(s), ["A1", "B1"], "not merged at the unlock");
        assert_eq!(tag(s), b_tag);
        assert!(!unenrolled(&bio) && s.owned_policy().is_some());
        assert!(!toast(s).contains(KEY_FROM_COPY), "{}", toast(s));
    });
    assert_eq!(std::fs::read(&planted).unwrap(), bytes, "copy untouched");
}

/// M-13: with both kinds listed the prompt says the key-replacing text; the wording follows
/// the offers as they change (the key-replacing copy gone: the second wording, the prompt
/// still up for the other).
#[gpui::test]
fn m13_both_kinds_listed_show_the_key_wording_until_that_copy_goes(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a, pb, mut b) = two_macs_at_5(dir.path());
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    later();
    add(&mut a, "A2");
    // A's file before its own replacement: under the older key, its header loses.
    let older = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    later();
    // A replaces the key after B (equal epochs, the later stamp): its header wins.
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A3");
    let newer = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    drop(a);
    let (state, _bio) = app_on(b, &dir.path().join("local"), cx);
    lock(&state, cx);
    let keeps = plant(&pb, "vault 2.bin", &older);
    let replaces = plant(&pb, "vault 3.bin", &newer);
    rescan_then_unlock(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(offers(s), [keeps.clone(), replaces.clone()]);
        assert_eq!(
            s.vault.as_ref().unwrap().key_offers_replacing_key(),
            std::slice::from_ref(&replaces)
        );
        assert!(s.sync.offers_key());
        assert_eq!(s.sync.key_offer_text(), KEY_OFFER);
    });
    std::fs::remove_file(&replaces).unwrap();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert_eq!(offers(s), std::slice::from_ref(&keeps));
        assert!(s.sync.offers_key(), "still up for the other copy");
        assert_eq!(s.sync.key_offer_text(), KEY_OFFER_KEEPS_KEY);
    });
}

/// M-13: Continue on a copy whose header loses merges it with an unsaved edit and keeps the
/// session's key: no Touch ID entry removed (the enrolment still opens the file), no
/// key-change notice, only the merge's "Vault updated from another device"; the copy
/// absorbed, the prompt gone with no red line.
#[gpui::test]
fn m13_continue_on_an_older_key_copy_merges_it_and_keeps_the_key(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, b_tag, pa, pb, enrolment) = older_key_copy(dir.path(), cx);
    let planted = copy_then_unlock(&state, &pa, &pb, cx);
    unsaved(&state, cx);
    state.update(cx, |s, cx| {
        s.toast = None;
        s.accept_key_offers(pw(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.busy.is_none(), "{:?}", s.error);
        assert_eq!(tag(s), b_tag, "the key kept");
        assert_eq!(titles(s), ["A1", "A2", "B1", "unsaved"]);
        assert!(!planted.exists(), "absorbed");
        assert!(!s.sync.offers_key() && s.sync.key_offer_error.is_none());
        assert!(!unenrolled(&bio), "Keychain item kept");
        assert!(s.settings.touch_id.contains_key(&s.vault_id.unwrap()));
        assert!(s.touch.enrolled && s.owned_policy().is_some());
        assert!(s.foreign_strip().is_none());
        assert_eq!(toast(s), VAULT_UPDATED);
    });
    assert!(kek_opens(&pb, &enrolment), "the enrolment still opens it");
    let mut fresh = SyncedVault::open(&pb, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    fresh.unlock(&pw()).unwrap();
    let on_disk = fresh.vault().unwrap();
    assert_eq!(on_disk.local_state_tag(), b_tag);
    assert!(on_disk.items().any(|i| i.title == "A2"), "saved");
}

/// Code review of the M-13 wording: a key-replacing offer that arrives while the keep-key
/// wording is up switches the prompt to the key-replacing text. Offers arise only at a
/// password step; here the keep-key copy's bytes are replaced by a key-replacing copy
/// before Continue, so the accept does not take it (its bytes are not the ones offered)
/// and offers it anew, and the prompt follows.
#[gpui::test]
fn a_key_replacing_offer_arriving_under_the_keep_key_wording_switches_it(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (pa, mut a, pb, mut b) = two_macs_at_5(dir.path());
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    later();
    add(&mut a, "A2");
    let older = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    later();
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A3");
    let newer = std::fs::read(pa.join(VAULT_FILE_NAME)).unwrap();
    drop(a);
    let (state, _bio) = app_on(b, &dir.path().join("local"), cx);
    let b_tag = state.read_with(cx, |s, _| tag(s));
    lock(&state, cx);
    let copy = plant(&pb, "vault 2.bin", &older);
    rescan_then_unlock(&state, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert!(s.sync.offers_key());
        assert_eq!(s.sync.key_offer_text(), KEY_OFFER_KEEPS_KEY);
    });
    plant(&pb, "vault 2.bin", &newer);
    state.update(cx, |s, cx| s.accept_key_offers(pw(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.locked && s.busy.is_none(), "{:?}", s.error);
        assert_eq!(tag(s), b_tag, "not taken: other bytes than offered");
        assert!(s.sync.offers_key(), "offered anew");
        assert_eq!(
            s.vault.as_ref().unwrap().key_offers_replacing_key(),
            std::slice::from_ref(&copy)
        );
        assert_eq!(s.sync.key_offer_text(), KEY_OFFER, "the wording switched");
    });
}
