//! Security review 2026-12-23 L-73 and I-47: what a step does outside the vault file (the
//! Keychain item, this Mac's entries, the anchor and the lock line) also happens when the
//! vault was locked or closed while the step ran; never for another file's entries.

use super::*;

/// Every entry of `id` in `kdf_seen` and `freshness_seen`, with its tag.
fn entry_tags(s: &AppState, id: Uuid) -> Vec<Option<[u8; 32]>> {
    let st = &s.settings;
    [
        st.kdf_seen.get(&id).map(|e| e.tag.map(|t| t.0)),
        st.freshness_seen.get(&id).map(|e| e.tag.map(|t| t.0)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Another file's Touch ID entry for `id` (a look-alike with the same vault id).
fn foreign_touch_entry(s: &mut AppState, id: Uuid) {
    let other = local::LocalSession {
        tag: LocalTag([9; 32]),
        epoch: 0,
    };
    s.settings.touch_id.insert(
        id,
        Tagged::new(
            other,
            TouchIdPolicy {
                slot_id: Uuid::new_v4(),
                ..Default::default()
            },
        ),
    );
}

fn foreign_tag(s: &AppState, id: Uuid) -> bool {
    s.settings
        .touch_id
        .get(&id)
        .is_some_and(|e| e.tag == Some(LocalTag([9; 32])))
}

/// After a vault switch: vault `pkg` opened and unlocked with `password` again; no foreign
/// strip, the session under `tag`.
fn reopened(
    state: &Entity<AppState>,
    pkg: &Path,
    password: SecretString,
    tag: [u8; 32],
    cx: &mut TestAppContext,
) {
    let p = pkg.to_owned();
    state.update(cx, |s, cx| s.open_vault(p, cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(password, cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(s.unlocked_vault().unwrap().local_state_tag(), tag);
        assert!(s.foreign_strip().is_none(), "the entries are this vault's");
    });
}

/// L-73, the key-offer accept closed by a vault switch while it ran: this Mac's Touch ID
/// setup goes (Keychain item, entry) and the entries move to the new key, so the reopened
/// vault is this Mac's. With another file's Touch ID entry for the id by then, that entry
/// and its Keychain item stay.
#[gpui::test]
fn accept_closed_during_the_step_still_cleans_up(cx: &mut TestAppContext) {
    for foreign in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, a_tag, pb, _, planted) = offered_copy(dir.path(), false, cx);
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        let work = Duration::from_secs(2);
        state.update(cx, |s, cx| {
            s.fake_work_time = work;
            s.accept_key_offers(pw(), cx);
            assert_eq!(s.busy, Some(Busy::Reverifying));
            s.switch_vault(ChooseIntent::Home, cx);
            assert_eq!(s.screen, Screen::Choose);
            s.fake_work_time = Duration::ZERO;
            if foreign {
                foreign_touch_entry(s, id);
            }
        });
        bio.with(|i| i.calls.clear());
        cx.executor().advance_clock(work);
        cx.run_until_parked();
        assert!(!planted.exists(), "the key was taken (foreign {foreign})");
        state.read_with(cx, |s, _| {
            assert!(s.vault.is_none() && s.background.is_empty());
            if foreign {
                assert!(!unenrolled(&bio), "another file's Keychain item stays");
                assert!(foreign_tag(s, id), "another file's entry stays");
            } else {
                assert!(unenrolled(&bio), "Keychain item removed");
                assert!(!s.settings.touch_id.contains_key(&id));
            }
            let tags = entry_tags(s, id);
            assert!(!tags.is_empty());
            assert!(
                tags.iter().all(|t| *t == Some(a_tag)),
                "moved to the new key"
            );
        });
        if !foreign {
            reopened(&state, &pb, pw(), a_tag, cx);
        }
    }
}

/// Mac A unlocked in the app (Touch ID set up), in a key mismatch: Mac B changed the
/// password (to [`pw2`]) and replaced the key, then replaced it again; B's later file
/// landed beside A's as a conflicted copy (which A cannot open), then B's earlier file
/// replaced A's. Returns the state, the fake Keychain, A's package, the copy and its tag.
fn mismatch_over_a_later_copy(
    dir: &Path,
    cx: &mut TestAppContext,
) -> (
    Entity<AppState>,
    Arc<FakeBiometrics>,
    PathBuf,
    PathBuf,
    [u8; 32],
) {
    let (pa, a, pb, mut b) = two_macs_at_5(dir);
    let (state, bio) = app_on(a, &dir.join("local"), cx);
    b.edit(|v| v.change_password_and_rotate(&pw(), &pw2(), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    let earlier = std::fs::read(pb.join(VAULT_FILE_NAME)).unwrap();
    later();
    b.edit(|v| v.rotate_vault_key(&pw2(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B2");
    let copy_tag = b.vault().unwrap().local_state_tag();
    let copy = pa.join("vault 2.bin");
    std::fs::copy(pb.join(VAULT_FILE_NAME), pa.join(".copy.tmp")).unwrap();
    std::fs::rename(pa.join(".copy.tmp"), &copy).unwrap();
    state.update(cx, |s, cx| {
        let v = s.vault.as_mut().unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        s.tick(0.0, cx);
    });
    let tmp = pa.join(".delivery.tmp");
    std::fs::write(&tmp, &earlier).unwrap();
    std::fs::rename(&tmp, pa.join(VAULT_FILE_NAME)).unwrap();
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    assert!(copy.exists());
    (state, bio, pa, copy, copy_tag)
}

/// The re-entry with B's password, run to its end (`run`: what happens while it runs).
fn re_enter(
    state: &Entity<AppState>,
    run: impl FnOnce(&mut AppState, &mut gpui::Context<AppState>),
    cx: &mut TestAppContext,
) {
    re_enter_with(state, pw2(), run, cx);
}

fn re_enter_with(
    state: &Entity<AppState>,
    password: SecretString,
    run: impl FnOnce(&mut AppState, &mut gpui::Context<AppState>),
    cx: &mut TestAppContext,
) {
    let work = Duration::from_secs(2);
    state.update(cx, |s, cx| {
        s.fake_work_time = work;
        s.resolve_key_mismatch(password, cx);
        assert_eq!(s.busy, Some(Busy::Reverifying));
        run(s, cx);
        s.fake_work_time = Duration::ZERO;
    });
    cx.executor().advance_clock(work);
    cx.run_until_parked();
}

/// Mac A unlocked in the app (Touch ID set up) after a key replacement of its own (key
/// epoch 1), in a key mismatch: Mac B and then Mac C replaced the key from the same file
/// too (both at epoch 1, C's the later stamp, same password); C's file landed beside A's as
/// a conflicted copy, then B's replaced A's. The re-entry takes C's key at A's own epoch.
/// Returns the state, the fake Keychain, A's package, A's tag and C's tag.
fn mismatch_over_a_same_epoch_copy(
    dir: &Path,
    cx: &mut TestAppContext,
) -> (
    Entity<AppState>,
    Arc<FakeBiometrics>,
    PathBuf,
    [u8; 32],
    [u8; 32],
) {
    let (pa, mut a, pb, mut b) = two_macs_at_5(dir);
    let shared = std::fs::read(pb.join(VAULT_FILE_NAME)).unwrap();
    let (pc, mut c) = mac(dir, "c", &shared);
    a.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut a, "A2");
    let a_tag = a.vault().unwrap().local_state_tag();
    later();
    b.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut b, "B1");
    later();
    c.edit(|v| v.rotate_vault_key(&pw(), now()))
        .unwrap()
        .unwrap();
    add(&mut c, "C1");
    let c_tag = c.vault().unwrap().local_state_tag();
    let (state, bio) = app_on(a, &dir.join("local"), cx);
    // The rollback anchor, under A's tag.
    state.update(cx, |s, _| s.raise_freshness());
    let copy = pa.join("vault 2.bin");
    std::fs::copy(pc.join(VAULT_FILE_NAME), pa.join(".copy.tmp")).unwrap();
    std::fs::rename(pa.join(".copy.tmp"), &copy).unwrap();
    state.update(cx, |s, cx| {
        let v = s.vault.as_mut().unwrap();
        v.simulate_signal_overflow_for_tests();
        while v.poll() > 0 {}
        s.tick(0.0, cx);
    });
    deliver(&pb, &pa);
    assert!(wait_for(&state, cx, |s| s.sync.key_mismatch));
    assert!(copy.exists());
    (state, bio, pa, a_tag, c_tag)
}

fn unenrolls(bio: &FakeBiometrics) -> usize {
    bio.calls()
        .iter()
        .filter(|c| matches!(c, Call::Unenroll(_)))
        .count()
}

/// L-73, the re-entry that takes a copy's key, unlocked: the cleanup at its end (as the
/// accept), the notice up, no foreign strip, and the queued event does not repeat it.
#[gpui::test]
fn re_entry_taking_a_copys_key_cleans_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _pa, copy, copy_tag) = mismatch_over_a_later_copy(dir.path(), cx);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    re_enter(&state, |_, _| {}, cx);
    assert!(!copy.exists(), "the copy was taken");
    // At the step's end, before any tick: the cleanup ran, so no Touch ID entry was left
    // to be sealed over the new header (it used to be, until the next tick's event).
    let check = |s: &AppState| {
        assert!(!s.locked && !s.sync.key_mismatch, "{:?}", s.error);
        assert_eq!(s.unlocked_vault().unwrap().local_state_tag(), copy_tag);
        assert!(unenrolled(&bio), "Keychain item removed");
        assert!(!s.settings.touch_id.contains_key(&id), "no entry to seal");
        assert!(s.foreign_strip().is_none());
        assert!(entry_tags(s, id).iter().all(|t| *t == Some(copy_tag)));
        assert!(toast(s).starts_with(KEY_FROM_COPY), "{}", toast(s));
        assert!(toast(s).contains(local::TOUCH_ID_AGAIN), "{}", toast(s));
        assert!(
            s.sync_events.as_ref().unwrap().is_empty(),
            "the step's events handled"
        );
    };
    state.read_with(cx, |s, _| check(s));
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| check(s));
    assert_eq!(toast_count(&state, cx), 1);
    assert_eq!(unenrolls(&bio), 1, "once");
}

/// How many times the key-from-copy notice is in the toast.
fn toast_count(state: &Entity<AppState>, cx: &mut TestAppContext) -> usize {
    state.read_with(cx, |s, _| toast(s).matches(KEY_FROM_COPY).count())
}

/// Code review of the L-73 fix, NOTE-1: the re-entry that takes a copy's key at the
/// session's own key epoch ends as before the fix: the copy's key is another file's by the
/// I-30 rule (a strictly later epoch is needed), so this Mac's entries keep the old tag (the
/// foreign strip shows, the anchor stays), its Touch ID setup and Keychain item stay, and
/// the notice has no Touch ID sentence. Before the tick and after it.
#[gpui::test]
fn re_entry_taking_a_same_epoch_copys_key_leaves_the_entries(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _pa, a_tag, c_tag) = mismatch_over_a_same_epoch_copy(dir.path(), cx);
    let (id, anchor) = state.read_with(cx, |s, _| {
        let id = s.vault_id.unwrap();
        (id, s.settings.freshness_seen.get(&id).cloned())
    });
    assert!(anchor.is_some());
    re_enter_with(&state, pw(), |_, _| {}, cx);
    let check = |s: &AppState| {
        assert!(!s.locked && !s.sync.key_mismatch, "{:?}", s.error);
        assert_eq!(s.unlocked_vault().unwrap().local_state_tag(), c_tag);
        assert_eq!(s.unlocked_vault().unwrap().key_epoch(), 1);
        assert!(!unenrolled(&bio), "Keychain item kept");
        assert!(foreign_tag_is(s, id, a_tag), "Touch ID entry kept");
        assert!(entry_tags(s, id).iter().all(|t| *t == Some(a_tag)));
        assert_eq!(
            s.settings.freshness_seen.get(&id),
            anchor.as_ref(),
            "anchor kept"
        );
        assert!(s.foreign_strip().is_some(), "another file's entries");
        assert!(toast(s).starts_with(KEY_FROM_COPY), "{}", toast(s));
        assert!(!toast(s).contains(local::TOUCH_ID_AGAIN), "{}", toast(s));
        assert_eq!(toast(s).matches(KEY_FROM_COPY).count(), 1);
    };
    state.read_with(cx, |s, _| check(s));
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| check(s));
}

/// The Touch ID entry for `id` carries `tag`.
fn foreign_tag_is(s: &AppState, id: Uuid, tag: [u8; 32]) -> bool {
    s.settings
        .touch_id
        .get(&id)
        .is_some_and(|e| e.tag == Some(LocalTag(tag)))
}

/// Code review NOTE-2: a re-entry locked while it ran, then an unlock before any tick: the
/// key-from-copy notice shows once, and not again at the tick after it was dismissed; the
/// Keychain item is removed once (the step's events were read before its lock, as the
/// accept does).
#[gpui::test]
fn locked_re_entry_then_an_immediate_unlock_shows_one_notice(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _pa, _copy, _tag) = mismatch_over_a_later_copy(dir.path(), cx);
    re_enter(&state, |s, cx| s.lock(cx), cx);
    state.update(cx, |s, cx| s.unlock(pw2(), cx));
    cx.run_until_parked();
    state.update(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert_eq!(
            toast(s).matches(KEY_FROM_COPY).count(),
            1,
            "the held notice"
        );
        // Dismissed (or expired) before the next tick: a key change handled again would
        // bring a second notice (a repeat into the held one is hidden by its text).
        s.toast = None;
    });
    state.update(cx, |s, cx| s.tick(0.0, cx));
    cx.run_until_parked();
    assert_eq!(
        toast_count(&state, cx),
        0,
        "{}",
        state.read_with(cx, |s, _| toast(s))
    );
    assert_eq!(unenrolls(&bio), 1);
}

/// Code review LOW-3: the accept closed by a vault switch, then the same vault reopened and
/// unlocked on the old key before the step's save lands. That session is on the old key
/// until it re-reads the file, and the entries are its own: the step's end leaves them, the
/// Touch ID setup and the Keychain item alone (no foreign strip for the open session).
/// Likewise when the Touch ID setup under the old tag is no longer the one the step began
/// with (re-enabled meanwhile): nothing is removed or moved.
#[gpui::test]
fn closed_accept_leaves_a_reopened_session_on_the_old_key_alone(cx: &mut TestAppContext) {
    for reopen in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, _a_tag, pb, _, _planted) = offered_copy(dir.path(), false, cx);
        let (id, old) = state.read_with(cx, |s, _| (s.vault_id.unwrap(), s.local_tag().unwrap()));
        let work = Duration::from_secs(2);
        state.update(cx, |s, cx| {
            s.fake_work_time = work;
            s.accept_key_offers(pw(), cx);
            s.switch_vault(ChooseIntent::Home, cx);
            s.fake_work_time = Duration::ZERO;
        });
        if reopen {
            let p = pb.clone();
            state.update(cx, |s, cx| s.open_vault(p, cx));
            cx.run_until_parked();
            state.update(cx, |s, cx| s.unlock(pw(), cx));
            cx.run_until_parked();
            state.read_with(cx, |s, _| {
                assert!(!s.locked, "{:?}", s.error);
                assert_eq!(s.local_tag(), Some(old), "on the old key");
            });
        } else {
            // Touch ID turned off and on again under the old tag (a new slot).
            state.update(cx, |s, _| {
                s.settings.touch_id.get_mut(&id).unwrap().value.slot_id = Uuid::new_v4();
            });
        }
        let before = unenrolls(&bio);
        cx.executor().advance_clock(work);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert_eq!(
                unenrolls(&bio),
                before,
                "reopen {reopen}: Keychain item kept"
            );
            assert!(
                foreign_tag_is(s, id, old.0),
                "reopen {reopen}: Touch ID entry kept"
            );
            assert!(
                entry_tags(s, id).iter().all(|t| *t == Some(old.0)),
                "reopen {reopen}: entries not moved"
            );
            if reopen {
                assert_eq!(s.local_tag(), Some(old));
                assert!(s.foreign_strip().is_none(), "the open session's entries");
            }
        });
    }
}

/// L-73, the re-entry locked while it ran: the cleanup before the lock (the Keychain item
/// goes and no seal is made over the new header with the old slot), the notice held for
/// the next unlock, which finds the vault this Mac's.
#[gpui::test]
fn re_entry_locked_during_the_step_still_cleans_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, _pa, copy, copy_tag) = mismatch_over_a_later_copy(dir.path(), cx);
    re_enter(&state, |s, cx| s.lock(cx), cx);
    state.update(cx, |s, cx| s.tick(0.0, cx));
    assert!(!copy.exists());
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert!(unenrolled(&bio), "cleaned up before the lock");
        let id = s.vault_id.unwrap();
        assert!(
            !s.settings.touch_id.contains_key(&id),
            "no entry left to seal"
        );
        assert_eq!(s.local_session().unwrap().tag.0, copy_tag);
        assert!(entry_tags(s, id).iter().all(|t| *t == Some(copy_tag)));
    });
    state.update(cx, |s, cx| s.unlock(pw2(), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.tick(0.0, cx));
    state.read_with(cx, |s, _| {
        assert!(!s.locked, "{:?}", s.error);
        assert!(s.foreign_strip().is_none());
        assert!(toast(s).starts_with(KEY_FROM_COPY), "{}", toast(s));
    });
}

/// L-73, the re-entry closed by a vault switch while it ran: the cleanup for the captured
/// vault id and session all the same; the reopened vault is this Mac's.
#[gpui::test]
fn re_entry_closed_during_the_step_still_cleans_up(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, bio, pa, copy, copy_tag) = mismatch_over_a_later_copy(dir.path(), cx);
    let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
    re_enter(&state, |s, cx| s.switch_vault(ChooseIntent::Home, cx), cx);
    assert!(!copy.exists());
    state.read_with(cx, |s, _| {
        assert!(s.vault.is_none() && s.background.is_empty());
        assert!(unenrolled(&bio), "Keychain item removed");
        assert!(!s.settings.touch_id.contains_key(&id));
        let tags = entry_tags(s, id);
        assert!(!tags.is_empty());
        assert!(
            tags.iter().all(|t| *t == Some(copy_tag)),
            "moved to the new key"
        );
    });
    reopened(&state, &pa, pw2(), copy_tag, cx);
}

/// I-47 (a): Disable Touch ID closed by a vault switch while it ran: the task removed the
/// Keychain item, so its policy entry goes too (the next unlock offers no Touch ID). Another
/// file's entry for the id by then stays.
#[gpui::test]
fn disable_closed_during_the_step_removes_the_entry(cx: &mut TestAppContext) {
    for foreign in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a, _pb, _b) = two_macs_at_5(dir.path());
        let (state, bio) = app_on(a, &dir.path().join("local"), cx);
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        let work = Duration::from_secs(2);
        state.update(cx, |s, cx| {
            s.fake_work_time = work;
            s.disable_touch_id(pw(), cx);
            assert_eq!(s.busy, Some(Busy::DisablingTouchId));
            s.switch_vault(ChooseIntent::Home, cx);
            s.fake_work_time = Duration::ZERO;
            if foreign {
                foreign_touch_entry(s, id);
            }
        });
        cx.executor().advance_clock(work);
        cx.run_until_parked();
        assert!(unenrolled(&bio), "the task removed the Keychain item");
        state.read_with(cx, |s, _| {
            assert!(s.background.is_empty());
            if foreign {
                assert!(foreign_tag(s, id), "another file's entry stays");
            } else {
                assert!(!s.settings.touch_id.contains_key(&id), "entry removed");
            }
        });
        if !foreign {
            let p = pa.clone();
            state.update(cx, |s, cx| s.open_vault(p, cx));
            cx.run_until_parked();
            state.read_with(cx, |s, _| {
                assert_eq!(s.screen, Screen::Unlock);
                assert!(!s.touch_enabled(), "no Touch ID offered");
            });
        }
    }
}

/// I-47 (b): a restore that replaced the file and ended locked does what the unlocked one
/// does for the restored file before the lock: the lock line goes, the entries are judged
/// against its key (an unclaimed one is adopted), the anchor is reset to it and the stale
/// flag cleared.
#[gpui::test]
fn replaced_restore_ending_locked_does_its_bookkeeping(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (_pa, a, _pb, _b) = two_macs_at_5(dir.path());
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    state.update(cx, |s, cx| {
        let id = s.vault_id.unwrap();
        let tag = s.local_tag();
        s.set_lock_notice(Some(LockNotice::KeptCopy));
        s.set_stale_flag(true);
        assert!(s.settings.stale_vaults.contains_key(&id));
        s.settings
            .password_changed
            .insert(id, Tagged::unclaimed(local::PasswordChangedMark {}));
        let vault = s.take_vault().expect("the task takes the vault");
        let file = vault.on_disk_freshness().expect("the file's freshness");
        s.lock(cx);
        assert!(s.locked);
        s.restore_ended_locked(vault, Ok(vault_sync::RestoreOutcome::Replaced));
        assert!(
            s.vault.as_ref().is_some_and(|v| v.vault().is_none()),
            "locked"
        );
        assert_eq!(toast(s), RESTORE_REPLACED);
        assert_eq!(s.sync.lock_notice, None);
        assert!(
            !s.settings.lock_notices.contains_key(&id),
            "lock line removed"
        );
        assert!(
            !s.settings.stale_vaults.contains_key(&id),
            "stale flag cleared"
        );
        assert_eq!(
            s.settings.password_changed.get(&id).and_then(|e| e.tag),
            tag,
            "judged against the restored file's key"
        );
        let anchor = local::owned(&s.settings.freshness_seen, id, tag).copied();
        assert_eq!(
            anchor.map(|a| a.max_item_modified_at),
            Some(file.max_item_modified_at.unwrap_or(0)),
            "the anchor is the restored file"
        );
    });
}

/// Code review NOTE-3 and the routing of I-47 (b) through the real restore task: a restore
/// from Settings during a key mismatch (the state layer allows it), locked while it ran,
/// that replaced the file (a test hook: such a restore cannot easily be made otherwise). Its
/// locked end does the bookkeeping of a replaced file, and the lock it ends with shows no
/// key-mismatch line about the replaced file (the vault had unsaved edits, which the lock
/// keeps as an Unsaved copy).
#[gpui::test]
fn replaced_restore_during_a_key_mismatch_ending_locked_shows_no_lock_line(
    cx: &mut TestAppContext,
) {
    let dir = tempfile::tempdir().unwrap();
    let (_pa, a, _pb, _b) = two_macs_at_5(dir.path());
    let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
    let work = Duration::from_secs(2);
    let id = state.update(cx, |s, cx| {
        let id = s.vault_id.unwrap();
        s.set_stale_flag(true);
        let t = now();
        let v = s.vault.as_mut().unwrap();
        v.edit(|v| v.insert(Item::new("unsaved", Uuid::nil(), t), t))
            .unwrap();
        s.sync.key_mismatch = true;
        s.sync.restore = Some(RestorePrompt {
            backup: dir.path().join("some.vault.bin"),
            asking_password: true,
            error: None,
        });
        super::backups::test_hooks::replace_next_restore();
        s.fake_work_time = work;
        s.restore_backup(pw(), cx);
        assert_eq!(s.busy, Some(Busy::Restoring));
        s.lock(cx);
        assert!(
            s.sync.locked_in_mismatch,
            "the lock began during the mismatch"
        );
        s.fake_work_time = Duration::ZERO;
        id
    });
    cx.executor().advance_clock(work);
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert!(s.vault.as_ref().is_some_and(|v| v.vault().is_none()));
        assert_eq!(s.sync.lock_notice, None, "no line about the replaced file");
        assert!(!s.sync.locked_in_mismatch);
        assert!(!s.settings.lock_notices.contains_key(&id));
        assert!(
            !s.settings.stale_vaults.contains_key(&id),
            "stale flag cleared"
        );
        // What the lock did with the unsaved edit is said last (as before).
        assert!(toast(s).ends_with(LOCK_KEPT), "{}", toast(s));
    });
}
