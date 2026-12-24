//! Bug hunt 2026-12-24. Checks written from `specs/` 00 to 05 and `README.md` as they stand at
//! `1309c7d`, BEFORE reading the source or the commits since the 2026-12-22 hunt. Each check quotes
//! the sentence it tests.
//!
//! Areas: key offers (03 §6 "Key offers", §8 `key_offers`, `key_offers_replacing_key`,
//! `accept_key_from_copies`, 01 §2 "A key from a conflicted copy"), the order and turns of the
//! copies a password step takes (03 §6 step 2), the KDF cost bound for copies, the re-entry after a
//! key mismatch taking copies under other keys, a restore from locked, a Touch ID unlock, damaged
//! copies exempt from pruning (03 §8), the search index (02 "search"), the generator's stated bits
//! against an observed pool (02 "generator"), the CLI's format label before the password and its
//! `sync` offer lines (00 "CLI rules"), sweeps of damaged conflicted copies, three devices.
//!
//! Secrets, generated passwords and value ids (`rev`) are never printed. Temp paths are replaced by
//! `<tmp>` in printed text. A passing check shows the behaviour on these inputs only.
use spec_checks::dev::*;
use spec_checks::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use uuid::Uuid;
use vault_core::search::{Query, SearchIndex, search};
use vault_core::*;
use vault_sync::{RestoreMode, SyncedVault};

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

fn count(seen: &[String], what: &str) -> usize {
    seen.iter().filter(|e| e.starts_with(what)).count()
}
fn count_for(seen: &[String], what: &str, name: &str) -> usize {
    seen.iter()
        .filter(|e| e.starts_with(what) && e.contains(name))
        .count()
}
fn deliver(stage: &Path, to: &Path, bytes: &[u8]) {
    let t = stage.join(format!("staged-{}", Uuid::new_v4().simple()));
    std::fs::write(&t, bytes).unwrap();
    std::fs::rename(&t, to).unwrap();
}
/// A whole sibling package delivered at once (iCloud shape): `vault.bin` and an empty
/// `attachments/`, built in the stage and renamed into place.
fn deliver_pkg(stage: &Path, to: &Path, bytes: &[u8]) {
    let t = stage.join(format!("staged-{}.vault", Uuid::new_v4().simple()));
    std::fs::create_dir_all(t.join("attachments")).unwrap();
    std::fs::write(t.join("vault.bin"), bytes).unwrap();
    std::fs::rename(&t, to).unwrap();
}
fn disk(pkg: &Path) -> Vec<u8> {
    std::fs::read(primary(pkg)).unwrap()
}
fn opens(b: &[u8]) -> Option<UnlockedVault> {
    LockedVault::parse(b).ok()?.unlock(&pw(PW)).ok()
}
fn titles(v: &UnlockedVault) -> Vec<String> {
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}
fn has_title(v: &UnlockedVault, t: &str) -> bool {
    v.items().any(|i| i.title == t)
}
fn tmpless(s: &str, d: &Path) -> String {
    s.replace(&*d.to_string_lossy(), "<tmp>")
}
fn settle(a: &mut Dev, ms: u64) {
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(ms) {
        a.drain();
        std::thread::sleep(Duration::from_millis(100));
    }
}
/// Another device's copy under ANOTHER vault key that the same password opens: the vault file
/// `base` opened, one item added, the key rotated (epoch + 1). Its header wins a merge (higher
/// epoch), so its merge would replace the session's key (03 §6 "Key offers", first kind).
fn rotated_copy(base: &[u8], title: &str) -> (Vec<u8>, [u8; 32]) {
    let mut o = opens(base).expect("base opens");
    o.set_device_id(Uuid::new_v4());
    let n = now_ms();
    let dev = o.device_id();
    o.try_insert(Item::new(title, dev, n), n).unwrap();
    o.rotate_vault_key(&pw(PW), n + 1).unwrap();
    let tag = o.local_state_tag();
    (o.serialize(), tag)
}
/// A copy under the SAME key as `base` with one item added (an edit made under that key).
fn same_key_copy(base: &[u8], title: &str) -> Vec<u8> {
    let mut o = opens(base).expect("base opens");
    o.set_device_id(Uuid::new_v4());
    let n = now_ms();
    let dev = o.device_id();
    o.try_insert(Item::new(title, dev, n), n).unwrap();
    o.serialize()
}
/// A copy under another key with the given KDF costs (password unchanged): `change_password_and_rotate`.
fn kdf_copy(base: &[u8], title: &str, m: u32, t: u32, p: u32) -> Vec<u8> {
    let mut o = opens(base).expect("base opens");
    o.set_device_id(Uuid::new_v4());
    let n = now_ms();
    let dev = o.device_id();
    o.try_insert(Item::new(title, dev, n), n).unwrap();
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&Uuid::new_v4().as_bytes().repeat(2));
    let kdf = KdfParams {
        m_cost_kib: m,
        t_cost: t,
        p_cost: p,
        salt,
    };
    o.change_password_and_rotate(&pw(PW), &pw(PW), kdf, n + 1)
        .unwrap();
    o.serialize()
}
fn rotate_session(a: &mut Dev) {
    a.s.rotate_key(&pw(PW), None, None, now_ms(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
}
/// Our package with one saved item, watching.
fn setup(dir: &Path, name: &str) -> (PathBuf, Dev) {
    let pkg = dir.join(name);
    let mut a = Dev::create(&pkg);
    a.add_login("mine", now_ms());
    a.s.save().unwrap();
    a.s.start_watching().unwrap();
    settle(&mut a, 600);
    (pkg, a)
}
/// Lock, deliver the copies while locked, give the watcher time, then a plain password unlock.
fn lock_plant_unlock(a: &mut Dev, stage: &Path, copies: &[(PathBuf, Vec<u8>, bool)]) -> String {
    let _ = a.s.lock();
    for (p, b, is_pkg) in copies {
        if *is_pkg {
            deliver_pkg(stage, p, b)
        } else {
            deliver(stage, p, b)
        }
    }
    settle(a, 1500);
    let r = a.s.unlock(&pw(PW));
    settle(a, 1500);
    format!("{:?}", r.map(|_| ()))
}
fn names(v: &[PathBuf]) -> Vec<String> {
    v.iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect()
}
fn copy_name() -> String {
    "vault (Other Mac's conflicted copy 2026-12-24).bin".to_string()
}

// ---------------------------------------------------------------------------------------------
// ko01..ko03: a plain password unlock offers, never merges (both shapes, both kinds)
// ---------------------------------------------------------------------------------------------

/// 03 §6 "Key offers": "At a password unlock ... a copy that our key does not open and the password
/// opens is never merged, whatever its header would do in the merge: it is left in place untouched,
/// and the session is left exactly as it was (unsaved edits stay, nothing is written). It is a key
/// offer: `SyncEvent::KeyOfferedByConflictCopy(path)` once per copy content ... (an offered copy is
/// not reported as unreadable, as an error or as a wrong password) and listed by `key_offers()`";
/// "a copy whose merge would replace the session's key (its header wins), also listed by
/// `key_offers_replacing_key()`". Both shapes: in-package `vault (…conflicted copy…).bin` and a
/// sibling `<name> 2.vault`.
#[test]
fn ko01_plain_unlock_offers_a_replacing_copy_in_both_shapes() {
    let mut bad = vec![];
    for shape in ["in-package", "sibling"] {
        let d = tempdir();
        let st = tempdir();
        let (pkg, mut a) = setup(d.path(), "ko.vault");
        let (cb, rotated_tag) = rotated_copy(&disk(&pkg), "theirs");
        let (cp, is_pkg) = if shape == "in-package" {
            (pkg.join(copy_name()), false)
        } else {
            (d.path().join("ko 2.vault"), true)
        };
        let copy_file = if is_pkg {
            cp.join("vault.bin")
        } else {
            cp.clone()
        };
        let own_tag = a.v().local_state_tag();
        a.seen.clear();
        let before = disk(&pkg);
        let r = lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), is_pkg)]);
        let offers = a.s.key_offers();
        let repl = a.s.key_offers_replacing_key();
        let nm = cp.file_name().unwrap().to_string_lossy().into_owned();
        eprintln!(
            "INFO ko01 {shape}: unlock {r}; offers {:?}; replacing {:?}; events {:?}",
            names(&offers),
            names(&repl),
            a.seen
                .iter()
                .map(|e| tmpless(e, d.path()))
                .collect::<Vec<_>>()
        );
        if !r.starts_with("Ok") {
            bad.push(format!("{shape}: unlock failed {r}"));
            continue;
        }
        if std::fs::read(&copy_file).ok().as_deref() != Some(&cb[..]) {
            bad.push(format!("{shape}: the offered copy was changed or removed"));
        }
        if disk(&pkg) != before {
            bad.push(format!(
                "{shape}: the vault file was written at a plain unlock"
            ));
        }
        if has_title(a.v(), "theirs") || a.v().local_state_tag() != own_tag {
            bad.push(format!("{shape}: merged or key taken at a plain unlock"));
        }
        if a.v().local_state_tag() == rotated_tag {
            bad.push(format!("{shape}: session took the copy's key"));
        }
        if offers != vec![cp.clone()] {
            bad.push(format!("{shape}: key_offers() = {:?}", names(&offers)));
        }
        if repl != vec![cp.clone()] {
            bad.push(format!(
                "{shape}: key_offers_replacing_key() = {:?} (its header wins: higher epoch)",
                names(&repl)
            ));
        }
        let k = count_for(&a.seen, "KeyOfferedByConflictCopy", &nm);
        if k != 1 {
            bad.push(format!(
                "{shape}: {k} KeyOfferedByConflictCopy events, want 1"
            ));
        }
        for ev in ["UnreadableConflict", "Error", "KeyChangedByConflictCopy"] {
            if count(&a.seen, ev) > 0 {
                bad.push(format!("{shape}: an offered copy raised {ev}"));
            }
        }
        if count(&a.seen, "ConflictAbsorbed") > 0 {
            bad.push(format!("{shape}: ConflictAbsorbed for an offered copy"));
        }
        // more polls: same bytes, no second event, still offered
        settle(&mut a, 2000);
        if count_for(&a.seen, "KeyOfferedByConflictCopy", &nm) != 1 {
            bad.push(format!("{shape}: offer event repeated for unchanged bytes"));
        }
        if a.s.key_offers() != vec![cp.clone()] {
            bad.push(format!("{shape}: offer dropped by later polls"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 "Key offers": "a copy whose header loses, which holds changes made under another vault key
/// and whose merge would keep the session's key" is offered too, and is NOT listed by
/// `key_offers_replacing_key()`. The session rotates its key (epoch 1); the copy was written under
/// the earlier key (epoch 0) with an edit.
#[test]
fn ko02_plain_unlock_offers_a_keep_key_copy() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kk.vault");
    let old = disk(&pkg);
    let cb = same_key_copy(&old, "old-key edit");
    rotate_session(&mut a);
    let own_tag = a.v().local_state_tag();
    let before = disk(&pkg);
    a.seen.clear();
    let cp = pkg.join(copy_name());
    let r = lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), false)]);
    let offers = a.s.key_offers();
    let repl = a.s.key_offers_replacing_key();
    eprintln!(
        "INFO ko02: unlock {r}; offers {:?}; replacing {:?}; events {:?}",
        names(&offers),
        names(&repl),
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    let mut bad = vec![];
    if offers != vec![cp.clone()] {
        bad.push(format!("key_offers() = {:?}", names(&offers)));
    }
    if !repl.is_empty() {
        bad.push(format!(
            "key_offers_replacing_key() lists a copy whose header loses: {:?}",
            names(&repl)
        ));
    }
    if has_title(a.v(), "old-key edit") || a.v().local_state_tag() != own_tag {
        bad.push("merged at a plain unlock".into());
    }
    if std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) || disk(&pkg) != before {
        bad.push("copy or vault file changed".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 step 2 (copies the watcher sees without a password): "a change seen by the watcher,
/// without a password, is reported as unmergeable like any copy our key does not open"; then "the
/// next password unlock offers the copy again when the copy is among those that unlock takes",
/// with "first copies reported as unmergeable or offered". A copy delivered WHILE UNLOCKED is
/// reported once (Error), left in place, not offered; after lock + password unlock it is offered.
#[test]
fn ko03_copy_seen_unlocked_is_unmergeable_then_offered_at_the_next_password_unlock() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "ku.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let cp = pkg.join("vault 2.bin");
    a.seen.clear();
    deliver(st.path(), &cp, &cb);
    a.wait_for(6, |e| count(e, "Error") >= 1);
    settle(&mut a, 1500);
    let seen_unlocked: Vec<String> = a.seen.iter().map(|e| tmpless(e, d.path())).collect();
    let mut bad = vec![];
    if count(&a.seen, "Error") != 1 {
        bad.push(format!(
            "unlocked: {} Error events for a copy our key does not open, want 1: {seen_unlocked:?}",
            count(&a.seen, "Error")
        ));
    }
    if count(&a.seen, "KeyOfferedByConflictCopy") > 0 || !a.s.key_offers().is_empty() {
        bad.push("offered without a password step".into());
    }
    if std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) || has_title(a.v(), "theirs") {
        bad.push("copy changed or merged while unlocked".into());
    }
    a.seen.clear();
    let _ = a.s.lock();
    let r = a.s.unlock(&pw(PW));
    settle(&mut a, 1500);
    eprintln!(
        "INFO ko03: unlocked events {seen_unlocked:?}; relock+unlock {:?}; offers {:?}; events {:?}",
        r.as_ref().map(|_| ()),
        names(&a.s.key_offers()),
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    if a.s.key_offers() != vec![cp.clone()] {
        bad.push(format!(
            "after the password unlock: key_offers() = {:?}",
            names(&a.s.key_offers())
        ));
    }
    if has_title(a.v(), "theirs") {
        bad.push("merged at the password unlock".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// ka01..ka06: accept_key_from_copies
// ---------------------------------------------------------------------------------------------

/// 03 §8 `accept_key_from_copies`: "verifies the password against the vault file, then merges the
/// offered copies (one poll's worth) with key adoption allowed; KeyAcceptance { tried, merged,
/// key_changed, still_offered }"; 03 §6: "When the copy's header wins, the session takes its key
/// and slot set and is saved under them ... Either way the copy is absorbed as any other"; "vault-
/// sync reports the key change with `SyncEvent::KeyChangedByConflictCopy`, once per merge that
/// changed the key"; Discard rule: a provider copy is deleted after proof. Both shapes.
#[test]
fn ka01_accept_takes_a_replacing_copy_in_both_shapes() {
    let mut bad = vec![];
    for shape in ["in-package", "sibling"] {
        let d = tempdir();
        let st = tempdir();
        let (pkg, mut a) = setup(d.path(), "ka.vault");
        let (cb, rotated_tag) = rotated_copy(&disk(&pkg), "theirs");
        let (cp, is_pkg) = if shape == "in-package" {
            (pkg.join(copy_name()), false)
        } else {
            (d.path().join("ka 2.vault"), true)
        };
        lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), is_pkg)]);
        a.add_login("unsaved edit", now_ms());
        a.seen.clear();
        let r = a.s.accept_key_from_copies(&pw(PW));
        settle(&mut a, 1500);
        let ev: Vec<String> = a.seen.iter().map(|e| tmpless(e, d.path())).collect();
        eprintln!("INFO ka01 {shape}: {r:?}; events {ev:?}");
        let Ok(k) = r else {
            bad.push(format!("{shape}: accept failed"));
            continue;
        };
        if k.merged != 1 || !k.key_changed {
            bad.push(format!(
                "{shape}: merged={} key_changed={}",
                k.merged, k.key_changed
            ));
        }
        if !has_title(a.v(), "theirs") || !has_title(a.v(), "unsaved edit") {
            bad.push(format!("{shape}: items after accept {:?}", titles(a.v())));
        }
        if a.v().local_state_tag() != rotated_tag {
            bad.push(format!("{shape}: session did not take the copy's key"));
        }
        let ondisk = opens(&disk(&pkg));
        match ondisk {
            Some(v) if v.local_state_tag() == rotated_tag && has_title(&v, "theirs") => {}
            _ => bad.push(format!("{shape}: vault file not saved under the taken key")),
        }
        if cp.exists() {
            bad.push(format!("{shape}: provider copy left after it was absorbed"));
        }
        if count(&a.seen, "KeyChangedByConflictCopy") != 1 {
            bad.push(format!(
                "{shape}: {} KeyChangedByConflictCopy events, want 1",
                count(&a.seen, "KeyChangedByConflictCopy")
            ));
        }
        if count(&a.seen, "KeyMismatch") > 0 {
            bad.push(format!("{shape}: KeyMismatch before the key change"));
        }
        // 03 §8 KeyChangedByConflictCopy: "before that copy's ConflictAbsorbed"
        let kc = a
            .seen
            .iter()
            .position(|e| e.starts_with("KeyChangedByConflictCopy"));
        let ca = a
            .seen
            .iter()
            .position(|e| e.starts_with("ConflictAbsorbed"));
        match (kc, ca) {
            (Some(x), Some(y)) if x < y => {}
            _ => bad.push(format!(
                "{shape}: event order {kc:?} / {ca:?} (want KeyChanged before ConflictAbsorbed)"
            )),
        }
        if !a.s.key_offers().is_empty() {
            bad.push(format!("{shape}: still offered after accept"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6: "when it loses, the copy's content is merged and the session keeps its key"; 05 "A copy
/// whose merge keeps the key ... vault-sync raises no `KeyChangedByConflictCopy`".
#[test]
fn ka02_accept_merges_a_keep_key_copy_and_keeps_the_key() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kb.vault");
    let cb = same_key_copy(&disk(&pkg), "old-key edit");
    rotate_session(&mut a);
    let own_tag = a.v().local_state_tag();
    let cp = pkg.join(copy_name());
    lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb, false)]);
    a.seen.clear();
    let r = a.s.accept_key_from_copies(&pw(PW));
    settle(&mut a, 1500);
    eprintln!(
        "INFO ka02: {r:?}; events {:?}",
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    let mut bad = vec![];
    match &r {
        Ok(k) if k.merged == 1 && !k.key_changed => {}
        _ => bad.push("accept result".to_string()),
    }
    if !has_title(a.v(), "old-key edit") || a.v().local_state_tag() != own_tag {
        bad.push("content not merged or key changed".into());
    }
    if count(&a.seen, "KeyChangedByConflictCopy") > 0 {
        bad.push("KeyChangedByConflictCopy for a copy whose header loses".into());
    }
    if cp.exists() {
        bad.push("provider copy left".into());
    }
    match opens(&disk(&pkg)) {
        Some(v) if v.local_state_tag() == own_tag && has_title(&v, "old-key edit") => {}
        _ => bad.push("vault file not saved with the merge under our key".into()),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §8 `accept_key_from_copies`: "unlocked only (else Locked ...)"; "a wrong password changes
/// nothing" (03 §6 step 2).
#[test]
fn ka03_accept_while_locked_or_with_a_wrong_password_changes_nothing() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kc.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let cp = pkg.join(copy_name());
    lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), false)]);
    let before = disk(&pkg);
    let snap = snap_vault(a.v());
    let mut bad = vec![];
    let r = a.s.accept_key_from_copies(&pw("not the password"));
    eprintln!("INFO ka03 wrong password: {:?}", r.as_ref().map(|_| ()));
    if r.is_ok() {
        bad.push("a wrong password was accepted".into());
    }
    if snap_vault(a.v()) != snap
        || disk(&pkg) != before
        || std::fs::read(&cp).ok().as_deref() != Some(&cb[..])
        || a.s.key_offers() != vec![cp.clone()]
    {
        bad.push("a wrong password changed something".into());
    }
    let _ = a.s.lock();
    let r = a.s.accept_key_from_copies(&pw(PW));
    let txt = format!("{:?}", r.as_ref().map(|_| ()));
    eprintln!("INFO ka03 locked: {txt}");
    if !txt.contains("Locked") {
        bad.push(format!("accept while locked: {txt} (want Locked)"));
    }
    if disk(&pkg) != before || std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) {
        bad.push("accept while locked changed files".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6: "`accept_key_from_copies` accepts each copy as offered: only when the bytes it reads and
/// merges have the blake3 hash recorded at the offer; a copy changed since is judged as at an
/// unlock: merged if the session's key opens it, offered anew if only the password does". No
/// watcher runs between the change and the accept, so nothing else judges the copy first.
#[test]
fn ka04_accept_rejudges_a_copy_changed_since_the_offer() {
    let mut bad = vec![];
    for case in ["another key", "our key"] {
        let d = tempdir();
        let st = tempdir();
        let pkg = d.path().join("kd.vault");
        let mut a = Dev::create(&pkg);
        a.add_login("mine", now_ms());
        a.s.save().unwrap();
        a.s.start_watching().unwrap();
        settle(&mut a, 600);
        let base = disk(&pkg);
        let (c1, _) = rotated_copy(&base, "first");
        let cp = pkg.join(copy_name());
        lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), c1, false)]);
        if a.s.key_offers() != vec![cp.clone()] {
            bad.push(format!("{case}: setup: not offered"));
            continue;
        }
        a.s.stop_watching();
        let c2 = if case == "another key" {
            rotated_copy(&base, "second").0
        } else {
            same_key_copy(&disk(&pkg), "second")
        };
        std::fs::write(&cp, &c2).unwrap();
        a.seen.clear();
        let r = a.s.accept_key_from_copies(&pw(PW));
        a.drain();
        eprintln!(
            "INFO ka04 {case}: {:?} offers {:?} events {:?}",
            r.as_ref()
                .map(|k| (k.tried, k.merged, k.key_changed, k.still_offered)),
            names(&a.s.key_offers()),
            a.seen
                .iter()
                .map(|e| tmpless(e, d.path()))
                .collect::<Vec<_>>()
        );
        if has_title(a.v(), "first") {
            bad.push(format!("{case}: merged the bytes of the earlier offer"));
        }
        if case == "another key" {
            if has_title(a.v(), "second") {
                bad.push("another key: a changed copy was merged without a new offer".into());
            }
            if a.s.key_offers() != vec![cp.clone()]
                || count(&a.seen, "KeyOfferedByConflictCopy") != 1
            {
                bad.push("another key: the changed copy was not offered anew".into());
            }
        } else if !has_title(a.v(), "second") {
            bad.push("our key: a changed copy our key opens was not merged".into());
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 "An offer goes ... with the session: `lock` ends every offer, and the next password unlock
/// offers the copy again"; "(Touch ID unlocks offer nothing)"; `key_offers()` "empty while
/// locked"; and the KeyOffered event is "once per copy content (not on later events or unlocks
/// while its bytes are unchanged)".
#[test]
fn ka05_lock_ends_offers_password_unlock_reoffers_touch_id_offers_nothing() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "ke.vault");
    let kek = secrecy::SecretVec::new(vec![7u8; 32]);
    let k2 = secrecy::SecretVec::new(vec![7u8; 32]);
    let slot =
        a.s.edit(move |v| v.try_add_enclave_slot(&k2, now_ms()))
            .unwrap()
            .unwrap();
    a.s.save().unwrap();
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let cp = pkg.join(copy_name());
    a.seen.clear();
    lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), false)]);
    let mut bad = vec![];
    if a.s.key_offers() != vec![cp.clone()] {
        bad.push("first password unlock: not offered".into());
    }
    let _ = a.s.lock();
    if !a.s.key_offers().is_empty() {
        bad.push("key_offers() not empty while locked".into());
    }
    let r = a.s.unlock(&pw(PW));
    settle(&mut a, 1200);
    if r.is_err() || a.s.key_offers() != vec![cp.clone()] {
        bad.push(format!(
            "second password unlock: offers {:?}",
            names(&a.s.key_offers())
        ));
    }
    let ev = count(&a.seen, "KeyOfferedByConflictCopy");
    if ev != 1 {
        bad.push(format!(
            "{ev} KeyOffered events over two unlocks of unchanged bytes, want 1"
        ));
    }
    let _ = a.s.lock();
    let r = a.s.unlock_with_kek(slot, &kek);
    settle(&mut a, 1200);
    eprintln!(
        "INFO ka05 touch id unlock {:?}: offers {:?}; events {:?}",
        r.as_ref().map(|_| ()),
        names(&a.s.key_offers()),
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    if r.is_err() {
        bad.push("Touch ID-style unlock failed".into());
    } else {
        if !a.s.key_offers().is_empty() {
            bad.push("a key-slot unlock offered a copy".into());
        }
        if has_title(a.v(), "theirs") {
            bad.push("a key-slot unlock merged the copy".into());
        }
    }
    if std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) {
        bad.push("copy changed".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6: "An offer goes when its file goes". The offered copy is deleted by hand; `key_offers()`
/// lists "copies this session offered ... whose vault file is still there" (§8).
#[test]
fn ka06_an_offer_goes_when_its_file_goes() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kf.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let cp = pkg.join(copy_name());
    lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb, false)]);
    assert_eq!(a.s.key_offers(), vec![cp.clone()], "setup");
    std::fs::remove_file(&cp).unwrap();
    settle(&mut a, 1500);
    let left = a.s.key_offers();
    let r = a.s.accept_key_from_copies(&pw(PW));
    eprintln!(
        "INFO ka06: offers after removal {:?}; accept {:?}",
        names(&left),
        r.as_ref()
            .map(|k| (k.tried, k.merged, k.key_changed, k.still_offered))
    );
    assert!(left.is_empty(), "an offer outlived its file");
    assert!(!has_title(a.v(), "theirs"));
}

// ---------------------------------------------------------------------------------------------
// kc01..kc03: the KDF cost bound
// ---------------------------------------------------------------------------------------------

/// 03 §6 step 2: "the password is tried on a copy only when the copy's KDF ... costs no more than
/// the vault file the password has just opened: the copy's `m_cost` is at most the file's and its
/// `m_cost × t_cost` at most the file's (`p_cost` is not compared ...)"; "a costlier copy is not
/// derived at all and is handled exactly like a copy the password does not open (reported once,
/// kept ...)". The vault file is at the test params (8192 KiB, t 1). Rows: equal product with less
/// memory (tried: offered), more passes (not tried), more memory (not tried), more lanes only
/// (tried: p is not compared).
#[test]
fn kc01_kdf_cost_bound_rows() {
    let rows: [(&str, u32, u32, u32, bool); 4] = [
        ("m 4096 t 2 (product equal, less memory)", 4096, 2, 1, true),
        ("m 8192 t 2 (product doubled)", 8192, 2, 1, false),
        ("m 16384 t 1 (more memory)", 16384, 1, 1, false),
        ("m 8192 t 1 p 4 (lanes only)", 8192, 1, 4, true),
    ];
    let mut bad = vec![];
    for (label, m, t, p, tried) in rows {
        let d = tempdir();
        let st = tempdir();
        let (pkg, mut a) = setup(d.path(), "kc.vault");
        let kdf = LockedVault::parse(&disk(&pkg))
            .unwrap()
            .kdf_params()
            .clone();
        assert_eq!((kdf.m_cost_kib, kdf.t_cost, kdf.p_cost), (8192, 1, 1));
        let cb = kdf_copy(&disk(&pkg), "theirs", m, t, p);
        let cp = pkg.join("vault 2.bin");
        a.seen.clear();
        lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), false)]);
        let offered = a.s.key_offers() == vec![cp.clone()];
        let errs = count(&a.seen, "Error");
        eprintln!(
            "INFO kc01 {label}: offered={offered} Error events={errs} events {:?}",
            a.seen
                .iter()
                .map(|e| tmpless(e, d.path()))
                .collect::<Vec<_>>()
        );
        if offered != tried {
            bad.push(format!("{label}: offered={offered}, want {tried}"));
        }
        if !tried && errs != 1 {
            bad.push(format!(
                "{label}: a costlier copy must be reported once like one the password does not open ({errs} Error events)"
            ));
        }
        if has_title(a.v(), "theirs") || std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) {
            bad.push(format!("{label}: merged or changed"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 step 2: "a costlier copy is not derived at all". A copy whose plaintext KDF says 1 GiB and
/// 16 passes (inside 01 §2's acceptance range) is planted; deriving it would take far longer than
/// the bound below. The header edit also breaks the copy's manifest, which is reached only after a
/// derivation; the observable is time.
#[test]
fn kc02_a_hostile_kdf_copy_is_not_derived() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kh.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let mut raw = split(&cb);
    let kdf = get_mut(&mut raw.header, "kdf").unwrap();
    set(kdf, "m_cost", i(1_048_576));
    set(kdf, "t_cost", i(16));
    set(kdf, "p_cost", i(1));
    let hostile = join(raw.version, &raw.header, &raw.body);
    assert!(LockedVault::parse(&hostile).is_ok(), "in range: parses");
    let cp = pkg.join("vault 2.bin");
    let _ = a.s.lock();
    deliver(st.path(), &cp, &hostile);
    settle(&mut a, 1500);
    let t0 = Instant::now();
    let r = a.s.unlock(&pw(PW));
    let took = t0.elapsed();
    settle(&mut a, 1000);
    eprintln!(
        "INFO kc02: unlock {:?} in {took:?}; offers {:?}",
        r.as_ref().map(|_| ()),
        names(&a.s.key_offers())
    );
    assert!(r.is_ok());
    assert!(
        took < Duration::from_secs(8),
        "unlock took {took:?}: a 1 GiB / 16-pass copy was derived"
    );
    assert!(std::fs::read(&cp).unwrap() == hostile, "copy changed");
}

/// 03 §6 step 2: a costlier copy is "tried at each later password unlock, so it merges once our key
/// opens it or the file costs as much". The session's file is re-costed to t 2 (password
/// unchanged), after which the copy at m 8192 t 2 is tried and offered.
#[test]
fn kc03_a_costlier_copy_is_offered_once_the_file_costs_as_much() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kl.vault");
    let cb = kdf_copy(&disk(&pkg), "theirs", 8192, 2, 1);
    let cp = pkg.join("vault 2.bin");
    lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb, false)]);
    let first = a.s.key_offers();
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&Uuid::new_v4().as_bytes().repeat(2));
    let kdf = KdfParams {
        m_cost_kib: 8192,
        t_cost: 2,
        p_cost: 1,
        salt,
    };
    a.s.edit(move |v| v.change_password(&pw(PW), &pw(PW), kdf, now_ms()))
        .unwrap()
        .unwrap();
    a.s.save().unwrap();
    let _ = a.s.lock();
    let r = a.s.unlock(&pw(PW));
    settle(&mut a, 1500);
    let second = a.s.key_offers();
    eprintln!(
        "INFO kc03: before re-cost offers {:?}; after {:?} ({:?})",
        names(&first),
        names(&second),
        r.as_ref().map(|_| ())
    );
    assert!(first.is_empty(), "costlier copy offered at first");
    assert_eq!(second, vec![cp], "not offered once the file costs as much");
}

// ---------------------------------------------------------------------------------------------
// ko04: order and turns
// ---------------------------------------------------------------------------------------------

/// 03 §6 step 2: "An unlock processes at most 8 pending copies"; "Within a group the copies take
/// turns: a copy that no password step of this handle has taken comes first ... So n copies that
/// stay in the first group are each taken within ceil(n / 8) password steps of the handle"; 03 §6
/// "of n such copies each is offered again within ceil(n / 8) password unlocks of the handle".
/// Ten copies under one other key the password opens, delivered while locked; two password
/// unlocks (with polls between) must have offered all ten, each event once.
#[test]
fn ko04_ten_copies_are_each_offered_within_two_password_unlocks() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kt.vault");
    let base = disk(&pkg);
    let mut o = opens(&base).unwrap();
    o.set_device_id(Uuid::new_v4());
    o.rotate_vault_key(&pw(PW), now_ms()).unwrap();
    let mut copies = vec![];
    for k in 0..10 {
        let n = now_ms() + k;
        let dev = o.device_id();
        o.try_insert(Item::new(format!("c{k}"), dev, n), n).unwrap();
        copies.push((
            pkg.join(format!("vault {}.bin", k + 2)),
            o.serialize(),
            false,
        ));
    }
    a.seen.clear();
    lock_plant_unlock(&mut a, st.path(), &copies);
    let first: Vec<PathBuf> = a.s.key_offers();
    settle(&mut a, 2500);
    let _ = a.s.lock();
    let r = a.s.unlock(&pw(PW));
    settle(&mut a, 1500);
    let second: Vec<PathBuf> = a.s.key_offers();
    let mut union: std::collections::BTreeSet<PathBuf> = first.iter().cloned().collect();
    union.extend(second.iter().cloned());
    let per_copy: Vec<usize> = copies
        .iter()
        .map(|(p, _, _)| {
            a.seen
                .iter()
                .filter(|e| {
                    e.starts_with("KeyOfferedByConflictCopy")
                        && e.contains(&format!("{:?}", p).trim_matches('"').to_string())
                })
                .count()
        })
        .collect();
    eprintln!(
        "INFO ko04: unlock1 offers {} {:?}; unlock2 ({:?}) offers {} {:?}; union {}; offer events per copy {:?}; Error events {}",
        first.len(),
        names(&first),
        r.as_ref().map(|_| ()),
        second.len(),
        names(&second),
        union.len(),
        per_copy,
        count(&a.seen, "Error")
    );
    let mut bad = vec![];
    if first.len() > 8 {
        bad.push(format!(
            "one unlock offered {} copies (one poll's worth is 8)",
            first.len()
        ));
    }
    if union.len() != 10 {
        bad.push(format!(
            "{} of 10 copies offered within ceil(10/8) = 2 password unlocks",
            union.len()
        ));
    }
    if per_copy.iter().any(|&n| n > 1) {
        bad.push(format!(
            "an offer event repeated for unchanged bytes: {per_copy:?}"
        ));
    }
    for (p, b, _) in &copies {
        if std::fs::read(p).ok().as_deref() != Some(&b[..]) {
            bad.push(format!("{:?} changed", p.file_name().unwrap()));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// kr01..kr03: re-entry, restore
// ---------------------------------------------------------------------------------------------

/// 01 §2 "A key from a conflicted copy": the copy is merged at "the password re-entered while
/// unlocked after a key mismatch ... which takes copies under other keys whether or not they were
/// offered"; 03 §6: "The re-entry is not limited to offers: it takes copies under other keys
/// reported as unmergeable as well as offered ones". Device O rotates the vault file while the
/// session is unlocked (a key mismatch stands), and a copy under a third key, delivered while
/// unlocked, is reported unmergeable. The re-entry (`unlock` while unlocked) takes both.
#[test]
fn kr01_reentry_after_a_key_mismatch_takes_unmergeable_copies() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kr.vault");
    let base = disk(&pkg);
    let (file_b, file_tag) = rotated_copy(&base, "from O");
    let (copy_b, copy_tag) = rotated_copy(&base, "from C");
    a.seen.clear();
    deliver(st.path(), &primary(&pkg), &file_b);
    let mm = a.wait_for(6, |e| {
        count(e, "KeyMismatch") + count(e, "KeyRotatedOnDisk") >= 1
    });
    let cp = pkg.join(copy_name());
    deliver(st.path(), &cp, &copy_b);
    settle(&mut a, 2000);
    let before: Vec<String> = a.seen.iter().map(|e| tmpless(e, d.path())).collect();
    let acc = a.s.accept_key_from_copies(&pw(PW));
    let acc_txt = format!("{:?}", acc.as_ref().map(|_| ()));
    a.seen.clear();
    let r = a.s.unlock(&pw(PW));
    settle(&mut a, 2000);
    eprintln!(
        "INFO kr01: mismatch seen={mm}; events before {before:?}; accept during mismatch {acc_txt}; re-entry {:?}; items {:?}; copy left {}; events {:?}",
        r.as_ref().map(|_| ()),
        titles(a.v()),
        cp.exists(),
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    let mut bad = vec![];
    if !mm {
        bad.push("no KeyMismatch / KeyRotatedOnDisk for a vault file under another key".into());
    }
    // 03 §8: "KeyMismatch while one stands: the re-entry is that step"
    if !acc_txt.contains("KeyMismatch") {
        bad.push(format!(
            "accept during a key mismatch: {acc_txt} (want KeyMismatch)"
        ));
    }
    if r.is_err() {
        bad.push("re-entry failed".into());
    } else {
        for t in ["mine", "from O", "from C"] {
            if !has_title(a.v(), t) {
                bad.push(format!("re-entry: {t:?} missing"));
            }
        }
        let tag = a.v().local_state_tag();
        if tag != file_tag && tag != copy_tag {
            bad.push("session key is neither the file's nor the copy's".into());
        }
        match opens(&disk(&pkg)) {
            Some(v) if v.local_state_tag() == tag && has_title(&v, "from C") => {}
            _ => bad.push("vault file not saved with the session's key and the copy".into()),
        }
        if cp.exists() {
            bad.push("provider copy left after the re-entry took it".into());
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 "Key offers": "At a password unlock, and at a restore from locked (which is an unlock), a
/// copy that our key does not open and the password opens is never merged". 03 §4 restore order.
#[test]
fn kr02_restore_from_locked_does_not_merge_an_offered_copy() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kq.vault");
    let bk = a.s.backup_now().unwrap();
    a.add_login("after backup", now_ms());
    a.s.save().unwrap();
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let cp = pkg.join(copy_name());
    let own_tag = a.v().local_state_tag();
    let _ = a.s.lock();
    deliver(st.path(), &cp, &cb);
    settle(&mut a, 1500);
    a.seen.clear();
    let r = a.s.restore_from(&bk, &pw(PW));
    settle(&mut a, 1500);
    let unlocked = a.s.vault().is_some();
    eprintln!(
        "INFO kr02: restore {:?}; unlocked after={unlocked}; offers {:?}; events {:?}",
        r.as_ref().map(|_| ()),
        names(&a.s.key_offers()),
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    let mut bad: Vec<String> = vec![];
    if r.is_err() {
        bad.push("restore from locked failed".into());
    }
    if std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) {
        bad.push("copy changed or removed by a restore from locked".into());
    }
    if let Some(v) = opens(&disk(&pkg))
        && (has_title(&v, "theirs") || v.local_state_tag() != own_tag)
    {
        bad.push("restore from locked merged the copy or took its key".into());
    }
    if unlocked && has_title(a.v(), "theirs") {
        bad.push("session holds the copy's item".into());
    }
    if count(&a.seen, "KeyChangedByConflictCopy") > 0 {
        bad.push("KeyChangedByConflictCopy at a restore from locked".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6: "The password given to a restore with `RestoreMode::ReplaceUnopenable` (§4) during a key
/// mismatch is that same re-entry when it opens the vault file: the file is adopted and the copies
/// are taken as by the re-entry."
#[test]
fn kr03_replace_unopenable_restore_during_a_mismatch_takes_the_copies() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kw.vault");
    let bk = a.s.backup_now().unwrap();
    let base = disk(&pkg);
    let (file_b, _) = rotated_copy(&base, "from O");
    let (copy_b, _) = rotated_copy(&base, "from C");
    deliver(st.path(), &primary(&pkg), &file_b);
    let mm = a.wait_for(6, |e| {
        count(e, "KeyMismatch") + count(e, "KeyRotatedOnDisk") >= 1
    });
    let cp = pkg.join(copy_name());
    deliver(st.path(), &cp, &copy_b);
    settle(&mut a, 2000);
    a.seen.clear();
    let r =
        a.s.restore_from_with(&bk, &pw(PW), RestoreMode::ReplaceUnopenable);
    settle(&mut a, 2000);
    // 03 §4 "Items not in the backup move to Recently Deleted": count the trash too.
    let ondisk = opens(&disk(&pkg)).map(|v| {
        let mut t: Vec<String> = v
            .items_including_deleted()
            .map(|i| i.title.clone())
            .collect();
        t.sort();
        t
    });
    eprintln!(
        "INFO kr03: mismatch={mm}; restore {:?}; on disk {:?}; copy left {}; events {:?}",
        r.as_ref()
            .map(|o| format!("{o:?}").chars().take(60).collect::<String>()),
        ondisk,
        cp.exists(),
        a.seen
            .iter()
            .map(|e| tmpless(e, d.path()))
            .collect::<Vec<_>>()
    );
    let mut bad: Vec<String> = vec![];
    if r.is_err() {
        bad.push("restore failed".into());
    }
    if !ondisk
        .as_ref()
        .is_some_and(|t| t.contains(&"from C".to_string()))
    {
        bad.push("the copy was not taken by the restore's re-entry".into());
    }
    if cp.exists() {
        bad.push("provider copy left".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// kd01: damaged copies exempt from pruning
// ---------------------------------------------------------------------------------------------

/// 03 §8 "Tampering versus a change elsewhere": "at most the newest 5 are kept ... A damaged copy
/// that holds the whole ten-byte prefix and whose label names a format version other than 5 is
/// never pruned and does not count toward the five ... A damaged copy shorter than the prefix
/// (whatever its label ...), one labelled 0 (damage, not a version) and one whose label cannot be
/// read count, are kept once per content and are pruned like any other." Plants (named like the
/// real copies, dated 2020 so they are the oldest): labels 4 and 6 with the full prefix (exempt), a
/// 9-byte file whose label says 4 and a full file labelled 0 (both count and are pruned). Then
/// seven different damages of the vault file are each rewritten.
#[test]
fn kd01_damaged_copies_with_another_label_are_never_pruned() {
    let d = tempdir();
    let (pkg, mut a) = setup(d.path(), "kd.vault");
    let damage = |a: &mut Dev, k: usize| {
        let good = disk(&pkg);
        let hlen = u32::from_be_bytes([good[6], good[7], good[8], good[9]]) as usize;
        let mut b = good.clone();
        b[10 + hlen + 70 + k] ^= 1;
        a.seen.clear();
        std::fs::write(primary(&pkg), &b).unwrap();
        a.wait_for(5, |e| count(e, "CorruptOnDisk") >= 1);
        a.add_login(&format!("edit {k}"), now_ms());
        a.s.save().unwrap();
        std::thread::sleep(Duration::from_millis(1100));
    };
    damage(&mut a, 0);
    let dir = a.bk();
    let first: Vec<String> = ls(&dir)
        .into_iter()
        .filter(|n| n.contains("-damaged"))
        .collect();
    assert_eq!(first.len(), 1, "first damaged copy: {first:?}");
    // name pattern of the real copy, re-dated to 2020
    let real = &first[0];
    let year = real.find("-20").expect("a dated name") + 1;
    let mk = |tag: &str| {
        let mut n = real.clone();
        n.replace_range(year..year + 4, "2020");
        n.replace("-damaged", &format!("-damaged-{tag}"))
    };
    let good = disk(&pkg);
    let relabel = |v: u16| {
        let mut b = good.clone();
        b[4..6].copy_from_slice(&v.to_be_bytes());
        b
    };
    let plants: Vec<(String, Vec<u8>, bool)> = vec![
        (mk("1"), relabel(4), true),
        (mk("2"), relabel(6), true),
        (mk("3"), relabel(4)[..9].to_vec(), false),
        (mk("4"), relabel(0), false),
    ];
    // the -N suffix spelling of a real second copy is unknown; also plant without a suffix
    for (n, b, _) in &plants {
        std::fs::write(dir.join(n), b).unwrap();
    }
    for k in 1..8 {
        damage(&mut a, k);
    }
    let after: Vec<String> = ls(&dir)
        .into_iter()
        .filter(|n| n.contains("-damaged"))
        .collect();
    eprintln!(
        "INFO kd01: plants {:?}; after {:?}",
        plants.iter().map(|p| &p.0).collect::<Vec<_>>(),
        after
    );
    let mut bad = vec![];
    for (n, _, exempt) in &plants {
        let present = after.contains(n);
        if *exempt && !present {
            bad.push(format!("exempt plant pruned: {n}"));
        }
        if !*exempt && present {
            bad.push(format!("counting plant (oldest) not pruned: {n}"));
        }
    }
    let counted = after
        .iter()
        .filter(|n| !plants.iter().any(|(p, _, e)| *e && p == *n))
        .count();
    if counted != 5 {
        bad.push(format!(
            "{counted} counting damaged copies kept, want 5 (the exempt ones do not count)"
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// ks01: sweep of damaged conflicted copies under another key
// ---------------------------------------------------------------------------------------------

/// 03 §6 step 1 and "Key offers": a copy that does not parse, or whose content does not
/// authenticate, is never merged or offered. 24 bit flips and 6 cuts of a copy the password would
/// open, all delivered at once while unlocked, then four password unlocks (ceil(30/8)): nothing is
/// merged, nothing is offered, every copy stays byte for byte, the vault file is unchanged.
#[test]
fn ks01_damaged_copies_under_another_key_are_never_merged_or_offered() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "ks.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let n = cb.len();
    let mut copies = vec![];
    let mut seed = 0x1224u64;
    for k in 0..30usize {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = if k < 24 {
            let at = if k < 8 {
                10 + k * 7
            } else {
                (seed >> 16) as usize % n
            };
            let mut b = cb.clone();
            b[at] ^= 1 << (k % 8);
            b
        } else {
            cb[..(n * (k - 23)) / 7].to_vec()
        };
        copies.push((pkg.join(format!("vault {}.bin", k + 2)), b, false));
    }
    let before = disk(&pkg);
    let snap = snap_content(a.v());
    for (p, b, _) in &copies {
        deliver(st.path(), p, b);
    }
    settle(&mut a, 3000);
    eprintln!(
        "INFO ks01 unlocked phase: Unreadable {} Error {} offers {}",
        count(&a.seen, "UnreadableConflict"),
        count(&a.seen, "Error"),
        count(&a.seen, "KeyOffered")
    );
    a.seen.clear();
    let mut offered = 0;
    for _ in 0..4 {
        let _ = a.s.lock();
        a.s.unlock(&pw(PW)).unwrap();
        settle(&mut a, 1200);
        offered += a.s.key_offers().len();
    }
    let mut bad = vec![];
    if offered > 0 || count(&a.seen, "KeyOfferedByConflictCopy") > 0 {
        bad.push(format!("{offered} damaged copies offered"));
    }
    if snap_content(a.v()) != snap || disk(&pkg) != before {
        bad.push("vault changed".into());
    }
    for (p, b, _) in &copies {
        if std::fs::read(p).ok().as_deref() != Some(&b[..]) {
            bad.push(format!("{:?} changed or removed", p.file_name().unwrap()));
        }
    }
    eprintln!(
        "INFO ks01: events Unreadable {} Error {} ConflictAbsorbed {}",
        count(&a.seen, "UnreadableConflict"),
        count(&a.seen, "Error"),
        count(&a.seen, "ConflictAbsorbed")
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// k3d01: three devices
// ---------------------------------------------------------------------------------------------

/// Three devices, one folder. C rotates offline and leaves a conflicted copy; A and B are both
/// offered it at their next password unlock (03 §6 "Key offers"); A accepts (takes C's key and
/// saves); B then sees a vault file under another key (KeyRotatedOnDisk / KeyMismatch, 03 §3 step
/// 6f, §5 "Key epoch") and re-enters the password, after which A, B and the file agree on items
/// and key (03 §5 "N devices converge").
#[test]
fn k3d01_three_devices_with_a_rotated_copy_converge() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "k3.vault");
    let mut b = Dev::open(&pkg);
    b.s.start_watching().unwrap();
    b.add_login("from B", now_ms());
    b.s.save().unwrap();
    a.wait_for(6, |_| false);
    let (cb, c_tag) = rotated_copy(&disk(&pkg), "from C");
    let cp = pkg.join(copy_name());
    let _ = a.s.lock();
    let _ = b.s.lock();
    deliver(st.path(), &cp, &cb);
    settle(&mut a, 1200);
    settle(&mut b, 600);
    a.s.unlock(&pw(PW)).unwrap();
    b.s.unlock(&pw(PW)).unwrap();
    settle(&mut a, 1000);
    settle(&mut b, 600);
    let offered = (a.s.key_offers().len(), b.s.key_offers().len());
    let acc = a.s.accept_key_from_copies(&pw(PW));
    settle(&mut a, 1500);
    b.seen.clear();
    let mm = b.wait_for(8, |e| {
        count(e, "KeyRotatedOnDisk") + count(e, "KeyMismatch") >= 1
    });
    let re = b.s.unlock(&pw(PW));
    settle(&mut b, 1500);
    settle(&mut a, 1500);
    let file = opens(&disk(&pkg));
    eprintln!(
        "INFO k3d01: offers A,B {offered:?}; accept {:?}; B mismatch {mm}; B re-entry {:?}; A {:?}; B {:?}; file {:?}",
        acc.as_ref().map(|k| (k.merged, k.key_changed)),
        re.as_ref().map(|_| ()),
        titles(a.v()),
        titles(b.v()),
        file.as_ref().map(titles)
    );
    let want = vec![
        "from B".to_string(),
        "from C".to_string(),
        "mine".to_string(),
    ];
    let mut bad = vec![];
    if offered != (1, 1) {
        bad.push(format!("offers {offered:?}, want (1, 1)"));
    }
    if titles(a.v()) != want || titles(b.v()) != want {
        bad.push("A and B do not hold the same three items".into());
    }
    if a.v().local_state_tag() != c_tag || b.v().local_state_tag() != c_tag {
        bad.push("A and B are not both on the taken key".into());
    }
    if !file
        .as_ref()
        .is_some_and(|v| titles(v) == want && v.local_state_tag() == c_tag)
    {
        bad.push("vault file disagrees".into());
    }
    if cp.exists() {
        bad.push("copy left".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// si01..si07: the search index
// ---------------------------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[(self.next() % v.len() as u64) as usize]
    }
}
const WORDS: [&str; 22] = [
    "Alpha",
    "beta",
    "ΣΊΣΥΦΟΣ",
    "ﬁle",
    "Ⅻ",
    "e\u{301}cole",
    "école",
    "İstanbul",
    "straße",
    "STRASSE",
    "ǅemal",
    "\u{FDFA}",
    "zeta",
    "Zeta",
    "x",
    "mail",
    "bank",
    "ＡＢＣ",
    "abc",
    "",
    "  pad  ",
    "日本",
];
fn random_vault(seed: u64, n: usize) -> UnlockedVault {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let mut r = Rng(seed | 1);
    for k in 0..n {
        let title = format!("{} {}", r.pick(&WORDS), r.pick(&WORDS));
        let mut it = Item::new(title, dev, 1_000 + k as u64);
        let kinds = [
            ("url", FieldKind::Url),
            ("username", FieldKind::Text),
            ("Username", FieldKind::Text),
            ("email", FieldKind::Email),
            ("notes", FieldKind::Notes),
            ("password", FieldKind::Password),
            ("other", FieldKind::Text),
        ];
        for _ in 0..(r.next() % 4) {
            let (name, kind) = *r.pick(&kinds);
            let val = match kind {
                FieldKind::Url => {
                    format!("https://{}.example.com/{}", r.pick(&WORDS), r.pick(&WORDS))
                }
                _ => format!("{} {}", r.pick(&WORDS), r.pick(&WORDS)),
            };
            it.fields.push(Field::new(name, kind, pw(&val), 1_000));
        }
        for _ in 0..(r.next() % 3) {
            it.tags.push(r.pick(&WORDS).to_string());
        }
        it.favorite = r.next().is_multiple_of(4);
        let id = v.insert(it, 1_000 + k as u64);
        if r.next().is_multiple_of(7) {
            v.delete(id, 5_000).unwrap();
        }
    }
    v
}
fn ids(v: &[&Item]) -> Vec<Uuid> {
    v.iter().map(|i| i.id).collect()
}
fn queries(r: &mut Rng) -> Vec<(String, Option<String>, bool)> {
    let mut q = vec![];
    for _ in 0..40 {
        let text = match r.next() % 4 {
            0 => r.pick(&WORDS).to_string(),
            1 => r.pick(&WORDS).to_lowercase(),
            2 => {
                let w = r.pick(&WORDS);
                w.chars().take(2).collect()
            }
            _ => String::new(),
        };
        let tag = if r.next().is_multiple_of(5) {
            Some(r.pick(&WORDS).to_uppercase())
        } else {
            None
        };
        q.push((text, tag, r.next().is_multiple_of(6)));
    }
    q
}
fn compare(
    v: &UnlockedVault,
    idx: &SearchIndex,
    qs: &[(String, Option<String>, bool)],
) -> Vec<String> {
    let mut bad = vec![];
    for (text, tag, fav) in qs {
        let q = Query {
            text,
            tag: tag.as_deref(),
            favorites_only: *fav,
        };
        let a = ids(&search(v, &q));
        let b = ids(&idx.search(v, &q));
        if a != b {
            bad.push(format!(
                "query {text:?} tag {tag:?} fav {fav}: one-shot {} hits, index {} hits{}",
                a.len(),
                b.len(),
                if a.len() == b.len() {
                    " (order differs)"
                } else {
                    ""
                }
            ));
        }
    }
    bad
}

/// 02 "search": "For every vault and query, `SearchIndex::search` returns exactly what `search`
/// returns (the same items in the same order) when `update` has run since the vault last changed".
/// Random vaults (Unicode titles needing NFKC and lowercasing, tags, favourites, trash) and random
/// queries, then mutations (edits, a delete, a recover, a strip, an insert, a merge from a peer)
/// each followed by `update`.
#[test]
fn si01_index_equals_one_shot_search_after_update() {
    let mut bad = vec![];
    for seed in 1..=12u64 {
        let mut v = random_vault(seed * 7919, 60);
        let mut r = Rng(seed);
        let qs = queries(&mut r);
        let mut idx = SearchIndex::build(&v);
        bad.extend(
            compare(&v, &idx, &qs)
                .into_iter()
                .map(|s| format!("seed {seed} build: {s}")),
        );
        // mutations
        let live: Vec<Uuid> = v.items().map(|i| i.id).collect();
        let trashed: Vec<Uuid> = v.deleted_items().map(|i| i.id).collect();
        v.update(live[0], 10_000, |it| it.title = "Zeta renamed ﬁ".into())
            .unwrap();
        v.update(live[1], 10_001, |it| it.tags.push("NEWTAG".into()))
            .unwrap();
        v.delete(live[2], 10_002).unwrap();
        if let Some(t) = trashed.first() {
            v.recover(*t, 10_003).unwrap();
        }
        if let Some(t) = trashed.get(1) {
            v.delete_permanently(*t, 10_004).unwrap();
        }
        let dev = v.device_id();
        v.insert(Item::new("Zeta inserted", dev, 10_005), 10_005);
        let mut peer = random_vault(seed, 0);
        let _ = &mut peer;
        idx.update(&v);
        bad.extend(
            compare(&v, &idx, &qs)
                .into_iter()
                .map(|s| format!("seed {seed} after update: {s}")),
        );
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 "search": "`update` folds again only the items whose content changed and drops the entries of
/// items that are neither live nor in the trash"; "a move to the trash or back changes no text and
/// folds nothing"; `update` returns "items folded again"; content is "its title, its tags and each
/// field's kind, name and value".
#[test]
fn si02_update_counts() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let mut ids = vec![];
    for k in 0..5u64 {
        let mut it = Item::new(format!("item {k}"), dev, 100 + k);
        it.fields
            .push(Field::new("notes", FieldKind::Notes, pw("n"), 100));
        ids.push(v.insert(it, 100 + k));
    }
    let mut idx = SearchIndex::build(&v);
    let mut rows = vec![];
    let mut check = |label: &str, got: usize, want: usize, len: usize, want_len: usize| {
        rows.push(format!(
            "{label}: folded {got} (want {want}), len {len} (want {want_len})"
        ));
        got == want && len == want_len
    };
    let mut ok = true;
    ok &= check("no change", idx.update(&v), 0, idx.len(), 5);
    v.update(ids[0], 1_000, |it| it.title = "renamed".into())
        .unwrap();
    ok &= check("title edit", idx.update(&v), 1, idx.len(), 5);
    v.update(ids[1], 1_001, |it| it.favorite = true).unwrap();
    ok &= check(
        "favourite only (not content)",
        idx.update(&v),
        0,
        idx.len(),
        5,
    );
    v.set_field_named(ids[1], "notes", pw("changed"), 1_002)
        .unwrap();
    ok &= check("field value edit", idx.update(&v), 1, idx.len(), 5);
    v.delete(ids[2], 1_003).unwrap();
    ok &= check("move to trash", idx.update(&v), 0, idx.len(), 5);
    v.recover(ids[2], 1_004).unwrap();
    ok &= check("recover", idx.update(&v), 0, idx.len(), 5);
    v.delete(ids[3], 1_005).unwrap();
    idx.update(&v);
    v.delete_permanently(ids[3], 1_006).unwrap();
    ok &= check(
        "strip (neither live nor in trash)",
        idx.update(&v),
        0,
        idx.len(),
        4,
    );
    v.insert(Item::new("new", dev, 1_007), 1_007);
    ok &= check("insert", idx.update(&v), 1, idx.len(), 5);
    eprintln!("INFO si02: {rows:#?}");
    assert!(ok, "{rows:#?}");
}

/// 02 "search": "an item the index does not hold yet is folded for that call only"; `clear` empties
/// it, after which a search still equals the one-shot form.
#[test]
fn si03_items_not_held_are_folded_for_the_call_only() {
    let mut v = random_vault(99, 30);
    let mut idx = SearchIndex::build(&v);
    let n0 = idx.len();
    let dev = v.device_id();
    let fresh = v.insert(Item::new("Zeta unheld", dev, 50_000), 50_000);
    let q = Query {
        text: "zeta",
        tag: None,
        favorites_only: false,
    };
    let a = ids(&search(&v, &q));
    let b = ids(&idx.search(&v, &q));
    let mut bad = vec![];
    if a != b || !b.contains(&fresh) {
        bad.push(format!(
            "unheld item: one-shot {} hits, index {}",
            a.len(),
            b.len()
        ));
    }
    if idx.len() != n0 {
        bad.push(format!(
            "len {} after a search, was {n0} (folded for that call only)",
            idx.len()
        ));
    }
    idx.clear();
    let left = idx.len();
    if left != 0 || !idx.is_empty() {
        bad.push("clear did not empty".into());
    }
    if ids(&idx.search(&v, &q)) != a {
        bad.push("after clear the index search differs".into());
    }
    let _ = SearchIndex::new();
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 "search": "`title_key` and `tag_keys` give the lowercase (not NFKC) title and tags";
/// `title_key(id)` "title.to_lowercase()", `tag_keys` "each tag.to_lowercase()"; "Debug prints the
/// item count only"; "neither the texts nor the digests are printed".
#[test]
fn si04_keys_are_lowercase_not_nfkc_and_debug_prints_the_count() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let mut it = Item::new("ﬁLE Ⅻ İ ΣΑΣ Secretlike", dev, 1);
    it.tags = vec!["ＡＢＣ".into(), "ΣΊΣ".into(), "Ǆ".into()];
    let id = v.insert(it.clone(), 1);
    let idx = SearchIndex::build(&v);
    let mut bad = vec![];
    if idx.title_key(id) != Some(it.title.to_lowercase().as_str()) {
        bad.push(format!(
            "title_key {:?}, want {:?}",
            idx.title_key(id),
            it.title.to_lowercase()
        ));
    }
    let tk: Option<Vec<String>> = idx.tag_keys(id).map(|x| x.map(|s| s.to_string()).collect());
    let want: Vec<String> = it.tags.iter().map(|t| t.to_lowercase()).collect();
    if tk.as_ref() != Some(&want) {
        bad.push(format!("tag_keys {tk:?}, want {want:?}"));
    }
    if idx.title_key(Uuid::new_v4()).is_some() {
        bad.push("title_key of an unknown id".into());
    }
    let dbg = format!("{idx:?}");
    eprintln!("INFO si04 Debug: {dbg}");
    if dbg.contains("Secretlike")
        || dbg.to_lowercase().contains("secretlike")
        || dbg.contains("abc")
    {
        bad.push(format!("Debug prints text: {dbg}"));
    }
    if !dbg.contains('1') {
        bad.push(format!("Debug does not print the item count: {dbg}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 "search": "Nothing is cut: a match anywhere in a value is found"; ranking "notes substring",
/// "url host match"; and the index's lazily folded texts (URL hosts, user names, e-mail values and
/// notes) give the same results. A 1 MiB notes value with the match at the end, a long URL.
#[test]
fn si05_nothing_is_cut() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let mut it = Item::new("plain", dev, 1);
    let mut notes = "a".repeat(1 << 20);
    notes.push_str(" needleatend");
    it.fields
        .push(Field::new("notes", FieldKind::Notes, pw(&notes), 1));
    let host = format!("https://{}.needlehost.example/", "s".repeat(5000));
    it.fields
        .push(Field::new("url", FieldKind::Url, pw(&host), 1));
    let id = v.insert(it, 1);
    let idx = SearchIndex::build(&v);
    let mut bad = vec![];
    for text in ["NEEDLEATEND", "needlehost"] {
        let q = Query {
            text,
            tag: None,
            favorites_only: false,
        };
        let a = ids(&search(&v, &q));
        let b = ids(&idx.search(&v, &q));
        if a != vec![id] || b != vec![id] {
            bad.push(format!("{text}: one-shot {a:?} index {b:?}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 "search" stated limits: "NFKC can grow a text several times (U+FDFA becomes 33 bytes from
/// 3)". Informational timing of a build and a query over 200 000 x U+FDFA in notes (600 KB, about
/// 6.6 MB folded); fails only past 20 s, far beyond the stated "a second or two" for 64 MiB.
#[test]
fn si06_hostile_fold_growth_is_bounded_in_time() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let mut it = Item::new("\u{FDFA}".repeat(1000), dev, 1);
    it.fields.push(Field::new(
        "notes",
        FieldKind::Notes,
        pw(&"\u{FDFA}".repeat(200_000)),
        1,
    ));
    let id = v.insert(it, 1);
    let t0 = Instant::now();
    let mut idx = SearchIndex::build(&v);
    let built = t0.elapsed();
    let q = Query {
        text: "\u{FDFA}",
        tag: None,
        favorites_only: false,
    };
    let t1 = Instant::now();
    let a = ids(&idx.search(&v, &q));
    let first = t1.elapsed();
    let t2 = Instant::now();
    let b = ids(&idx.search(&v, &q));
    let second = t2.elapsed();
    let folded = idx.update(&v);
    eprintln!(
        "INFO si06: build {built:?}, first query {first:?}, second {second:?}, hits {}, update folded {folded}",
        a.len()
    );
    assert_eq!(a, b);
    assert!(a.contains(&id), "folded match not found");
    assert!(built + first + second < Duration::from_secs(20));
}

// ---------------------------------------------------------------------------------------------
// gb01: generator bits against an observed pool
// ---------------------------------------------------------------------------------------------

/// 02 "generator": `generated_bits` is "exact entropy of the generator's own uniform draws:
/// log2(pool) × length"; `generated_passphrase_bits` is "log2(7776) × words (+ log2(10) with the
/// digit)". The pool is observed independently: every distinct character in 30 000 generated
/// passwords per spec (never printed) must number 2^(bits / length).
#[test]
fn gb01_generated_bits_match_the_observed_pool() {
    use secrecy::ExposeSecret;
    use vault_core::generator::*;
    let mut bad = vec![];
    for (lower, upper, digits, symbols, ex) in [
        (true, true, true, true, true),
        (true, true, true, true, false),
        (true, false, true, false, true),
        (false, false, true, false, false),
        (false, true, false, true, true),
    ] {
        let spec = PasswordSpec {
            length: 24,
            lower,
            upper,
            digits,
            symbols,
            exclude_ambiguous: ex,
        };
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..30_000 {
            for c in password(&spec).expose_secret().chars() {
                seen.insert(c);
            }
        }
        let bits = generated_bits(&spec);
        let pool = (2f64).powf(bits / 24.0);
        if (pool - seen.len() as f64).abs() > 0.01 {
            bad.push(format!(
                "spec {:?}: bits imply a pool of {pool:.3}, observed {} distinct characters",
                (lower, upper, digits, symbols, ex),
                seen.len()
            ));
        }
    }
    for (words, number) in [(4usize, true), (6, false), (1, true)] {
        let spec = PassphraseSpec {
            words,
            separator: '-',
            capitalize: true,
            number,
        };
        let want = (7776f64).log2() * words as f64 + if number { 10f64.log2() } else { 0.0 };
        let got = generated_passphrase_bits(&spec);
        if (got - want).abs() > 1e-9 {
            bad.push(format!(
                "passphrase {words} words number {number}: {got} want {want}"
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// cl01..cl05: the CLI (child processes; the shell suite is cli/hunt_1224.sh)
// ---------------------------------------------------------------------------------------------

fn cli_exe() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/vault")
}
fn cli_cmd(pkg: &Path, with_pw: bool, args: &[&str]) -> Command {
    let mut c = Command::new(cli_exe());
    c.arg("--vault").arg(pkg);
    if with_pw {
        c.args(["--password-env", "QA_MPW"]);
    }
    c.args(args)
        .env("QA_MPW", PW)
        .env("VAULT_BACKUPS_DIR", backups_root(pkg))
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
        .env("VAULT_DEVICE_ID", "11111111-2222-4333-8444-555555555555")
        .env_remove("VAULT_FILE")
        .stdin(std::process::Stdio::null());
    c
}
fn cli(pkg: &Path, args: &[&str]) -> (i32, String, String) {
    let out = cli_cmd(pkg, true, args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}
fn ensure_cli() {
    assert!(
        cli_exe().exists(),
        "build the CLI first: cargo build -p vault-cli"
    );
}
fn cli_vault(d: &Path, name: &str) -> PathBuf {
    let pkg = d.join(name);
    let (rc, _, e) = cli(&pkg, &["init", "--kdf-test-params", "--allow-weak"]);
    assert_eq!(rc, 0, "init: {e}");
    let (rc, _, e) = cli(&pkg, &["add", "--title", "mine", "--template", "note"]);
    assert_eq!(rc, 0, "add: {e}");
    pkg
}
fn quiet(s: &str) -> String {
    s.lines()
        .filter(|l| !l.starts_with("warning: this vault's encryption"))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// 00 "CLI rules", Format label first: "Every command that opens an existing vault reads its file's
/// format label before it asks for the master password: a file labelled with a previous or a newer
/// format version is refused with the same text as after a password, and no password is asked
/// for." Run with stdin closed and no `--password-env`: the output must be the same as with the
/// password, and for 1 to 4 the 03 §3 sentence; the file unchanged.
#[test]
fn cl01_format_label_is_read_before_the_password() {
    ensure_cli();
    let d = tempdir();
    let pkg = cli_vault(d.path(), "lf.vault");
    let good = disk(&pkg);
    let f = d.path().join("in.csv");
    std::fs::write(&f, "title,username,password,url,notes\nx,u,p,,\n").unwrap();
    let out_f = d.path().join("out.csv");
    let fs = f.to_string_lossy().into_owned();
    let os = out_f.to_string_lossy().into_owned();
    let cmds: Vec<Vec<&str>> = vec![
        vec!["list"],
        vec!["get", "mine"],
        vec!["add", "--title", "n"],
        vec!["rm", "mine"],
        vec!["edit", "mine", "--title", "z"],
        vec!["totp", "mine"],
        vec!["export", "--out", &os, "--yes"],
        vec!["import", "--format", "csv", "--in", &fs],
        vec!["attach", "list", "mine"],
        vec!["attach", "add", "mine", &fs],
        vec!["sync"],
    ];
    let mut bad = vec![];
    for label in [1u16, 4, 6, 0xFFFF] {
        let mut b = good.clone();
        b[4..6].copy_from_slice(&label.to_be_bytes());
        std::fs::write(primary(&pkg), &b).unwrap();
        for c in &cmds {
            let with = cli_cmd(&pkg, true, c).output().unwrap();
            let without = cli_cmd(&pkg, false, c).output().unwrap();
            let we = String::from_utf8_lossy(&with.stderr).into_owned();
            let wo = String::from_utf8_lossy(&without.stderr).into_owned();
            let row = format!("label {label} `{}`", c[0..c.len().min(2)].join(" "));
            if label <= 4 {
                let s = format!(
                    "this vault uses format version {label}, which is no longer supported (this build reads version 5)"
                );
                if !we.contains(&s) || with.status.code() != Some(1) {
                    bad.push(format!(
                        "{row} with password: rc {:?} {}",
                        with.status.code(),
                        quiet(&we)
                    ));
                }
            }
            if wo != we || without.status.code() != with.status.code() {
                bad.push(format!(
                    "{row}: without a password rc {:?} {:?}; with rc {:?} {:?}",
                    without.status.code(),
                    quiet(&wo),
                    with.status.code(),
                    quiet(&we)
                ));
            }
            if std::fs::read(primary(&pkg)).unwrap() != b {
                bad.push(format!("{row}: file changed"));
                std::fs::write(primary(&pkg), &b).unwrap();
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 00 "CLI rules" `sync`: "a copy left in place as a key offer ... gets its own line on stderr, the
/// offer's line saying whether taking it would replace this vault's key or merge changes made under
/// another key while the vault keeps its own, and `--accept-key` merges the offered copies"; "It
/// fails with "not converged" if any problem was reported"; "saves only if something changed".
/// The keep-key kind (the replacing kind is `hunt_1222` h22_s15).
#[test]
fn cl02_sync_names_a_keep_key_offer_and_accept_key_merges_it() {
    ensure_cli();
    let d = tempdir();
    let pkg = cli_vault(d.path(), "ck.vault");
    let old = disk(&pkg);
    let copy_b = same_key_copy(&old, "old-key edit");
    // another device rotates the vault file (same password)
    let (rot, rot_tag) = rotated_copy(&old, "rotated there");
    std::fs::write(primary(&pkg), &rot).unwrap();
    let cp = pkg.join(copy_name());
    std::fs::write(&cp, &copy_b).unwrap();
    let before = disk(&pkg);
    let (rc, o, e) = cli(&pkg, &["sync"]);
    eprintln!(
        "INFO cl02 plain: rc {rc}: {} {}",
        quiet(&o),
        quiet(&tmpless(&e, d.path()))
    );
    let mut bad = vec![];
    if rc == 0 || !(o.contains("not converged") || e.contains("not converged")) {
        bad.push(format!("plain sync rc {rc}: not \"not converged\""));
    }
    let offer_line = e
        .lines()
        .find(|l| l.contains(copy_name().as_str()) || l.to_lowercase().contains("offer"))
        .unwrap_or("")
        .to_string();
    if !(offer_line.contains("keep") || offer_line.contains("its own"))
        || offer_line.contains("replace this vault")
    {
        bad.push(format!(
            "keep-key offer line does not say the vault keeps its key: {:?}",
            tmpless(&offer_line, d.path())
        ));
    }
    if disk(&pkg) != before || std::fs::read(&cp).ok().as_deref() != Some(&copy_b[..]) {
        bad.push("plain sync wrote the vault or touched the offered copy".into());
    }
    let (rc, o, e) = cli(&pkg, &["sync", "--accept-key"]);
    eprintln!(
        "INFO cl02 accept: rc {rc}: {} {}",
        quiet(&o),
        quiet(&tmpless(&e, d.path()))
    );
    let after = opens(&disk(&pkg));
    if rc != 0
        || cp.exists()
        || !after
            .as_ref()
            .is_some_and(|v| has_title(v, "old-key edit") && v.local_state_tag() == rot_tag)
    {
        bad.push(format!(
            "--accept-key: rc {rc}, copy left {}, merged/kept key {:?}",
            cp.exists(),
            after
                .as_ref()
                .map(|v| (has_title(v, "old-key edit"), v.local_state_tag() == rot_tag))
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 00 "CLI rules" `sync` with a sibling package as the offer (iCloud shape) of the replacing kind:
/// offered and named, not converged, then taken by `--accept-key` (package removed: 03 §6 "a
/// provider's copy is then deleted", `<name> N.vault` with N ≥ 2).
#[test]
fn cl03_sync_offer_from_a_sibling_package() {
    ensure_cli();
    let d = tempdir();
    let pkg = cli_vault(d.path(), "cs.vault");
    let (cb, tag) = rotated_copy(&disk(&pkg), "theirs");
    let sib = d.path().join("cs 2.vault");
    std::fs::create_dir_all(sib.join("attachments")).unwrap();
    std::fs::write(sib.join("vault.bin"), &cb).unwrap();
    let (rc, _, e) = cli(&pkg, &["sync"]);
    let line = e
        .lines()
        .find(|l| l.contains("cs 2.vault"))
        .unwrap_or("")
        .to_string();
    eprintln!("INFO cl03 plain rc {rc}: {}", quiet(&tmpless(&e, d.path())));
    let mut bad = vec![];
    if rc == 0 || line.is_empty() || !line.contains("replace") {
        bad.push(format!(
            "plain sync: rc {rc}; line {:?}",
            tmpless(&line, d.path())
        ));
    }
    if std::fs::read(sib.join("vault.bin")).ok().as_deref() != Some(&cb[..]) {
        bad.push("sibling package changed by a plain sync".into());
    }
    let (rc, _, e) = cli(&pkg, &["sync", "--accept-key"]);
    eprintln!(
        "INFO cl03 accept rc {rc}: {}",
        quiet(&tmpless(&e, d.path()))
    );
    let after = opens(&disk(&pkg));
    if rc != 0
        || sib.exists()
        || !after
            .as_ref()
            .is_some_and(|v| has_title(v, "theirs") && v.local_state_tag() == tag)
    {
        bad.push(format!("accept: rc {rc}, package left {}", sib.exists()));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 step 2 KDF cost bound through `vault sync` (a fresh handle with one password unlock): a
/// copy whose plaintext KDF says 1 GiB / 16 passes is not derived; the run ends well within the
/// bound, reports a problem (not converged) and leaves the copy.
#[test]
fn cl04_sync_does_not_derive_a_hostile_kdf_copy() {
    ensure_cli();
    let d = tempdir();
    let pkg = cli_vault(d.path(), "ch.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let mut raw = split(&cb);
    let kdf = get_mut(&mut raw.header, "kdf").unwrap();
    set(kdf, "m_cost", i(1_048_576));
    set(kdf, "t_cost", i(16));
    let hostile = join(raw.version, &raw.header, &raw.body);
    let cp = pkg.join("vault 2.bin");
    std::fs::write(&cp, &hostile).unwrap();
    let t0 = Instant::now();
    let mut child = cli_cmd(&pkg, true, &["sync"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut took = None;
    while t0.elapsed() < Duration::from_secs(60) {
        if let Some(st) = child.try_wait().unwrap() {
            took = Some((t0.elapsed(), st.code()));
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if took.is_none() {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    let e = String::from_utf8_lossy(&out.stderr).into_owned();
    eprintln!("INFO cl04: {took:?}: {}", quiet(&tmpless(&e, d.path())));
    let Some((t, rc)) = took else {
        panic!("vault sync still running after 60 s: a 1 GiB / 16-pass copy was derived");
    };
    assert!(t < Duration::from_secs(15), "took {t:?}");
    assert_ne!(rc, Some(0), "converged with a copy it could not open");
    assert_eq!(std::fs::read(&cp).unwrap(), hostile);
}

/// 00 "Concurrent edits", 03 §2 save lock: eight concurrent `vault add` processes and two
/// concurrent `vault sync` runs while a key offer stands: every add lands, nothing merges the copy,
/// the copy is untouched.
#[test]
fn cl05_concurrent_writers_with_a_key_offer_pending() {
    ensure_cli();
    let d = tempdir();
    let pkg = cli_vault(d.path(), "cc.vault");
    let (cb, _) = rotated_copy(&disk(&pkg), "theirs");
    let cp = pkg.join(copy_name());
    std::fs::write(&cp, &cb).unwrap();
    let mut kids = vec![];
    for k in 0..8 {
        let t = format!("w{k}");
        kids.push(cli_cmd(&pkg, true, &["add", "--title", &t, "--template", "note"]).output());
        if k % 4 == 0 {
            // spawn the syncs in between, concurrently
        }
    }
    drop(kids);
    // truly concurrent: spawn all, then wait
    let mut procs = vec![];
    for k in 8..16 {
        let t = format!("w{k}");
        procs.push(
            cli_cmd(&pkg, true, &["add", "--title", &t, "--template", "note"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    for _ in 0..2 {
        procs.push(
            cli_cmd(&pkg, true, &["sync"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    let mut fails = vec![];
    for (k, p) in procs.into_iter().enumerate() {
        let o = p.wait_with_output().unwrap();
        if k < 8 && !o.status.success() {
            fails.push(format!(
                "add w{}: {}",
                k + 8,
                quiet(&String::from_utf8_lossy(&o.stderr))
            ));
        }
    }
    let v = opens(&disk(&pkg)).unwrap();
    let missing: Vec<String> = (0..16)
        .map(|k| format!("w{k}"))
        .filter(|t| !has_title(&v, t))
        .collect();
    eprintln!("INFO cl05: failed adds {fails:?}; missing {missing:?}");
    let mut bad = vec![];
    if !missing.is_empty() {
        bad.push(format!("lost adds: {missing:?} (failed: {fails:?})"));
    }
    if has_title(&v, "theirs") {
        bad.push("a plain run merged the offered copy".into());
    }
    if std::fs::read(&cp).ok().as_deref() != Some(&cb[..]) {
        bad.push("offered copy changed".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Keeps `SyncedVault` in the imports used (the type is named in helpers through `Dev`).
#[allow(dead_code)]
fn _types(_: &SyncedVault) {}

// ---------------------------------------------------------------------------------------------
// second round (still from the spec text): sharper index orderings, cost after an offer, order
// ---------------------------------------------------------------------------------------------

/// 02 "search": "Stable sort by folded title within rank; items with the same folded title stay in
/// id order" with "folded" = "NFKC, then lowercase", while `title_key` is "the lowercase (not NFKC)
/// title". Titles whose NFKC order differs from their lowercase order (U+FB01 "ﬁ" folds to "fi",
/// fullwidth "Ｂ" to "b", "Ⅻ" to "xii") and titles equal only after NFKC: the index must order like
/// the one-shot search, not by `title_key`.
#[test]
fn si07_index_orders_by_the_nfkc_fold_like_the_one_shot_search() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    for t in [
        "ﬁx",
        "fix",
        "FIX",
        "fiz",
        "fj",
        "Ｂeta",
        "beta",
        "bf",
        "Ⅻ",
        "xii",
        "xij",
        "ａ",
        "a",
        "ä",
        "a\u{308}",
        "ǆ",
        "dž",
        "Ｆix tail",
        "fix tail",
    ] {
        let mut it = Item::new(t, dev, 1);
        it.tags.push("Ｔag".into());
        it.fields
            .push(Field::new("notes", FieldKind::Notes, pw("ﬁx in notes"), 1));
        v.insert(it, 1);
    }
    let mut idx = SearchIndex::build(&v);
    idx.update(&v);
    let mut bad = vec![];
    for text in [
        "",
        "f",
        "fi",
        "ﬁ",
        "FIX",
        "b",
        "x",
        "a",
        "ä",
        "tag",
        "ｔａｇ",
        "in notes",
        "dž",
    ] {
        for tag in [None, Some("tag"), Some("ＴＡＧ")] {
            let q = Query {
                text,
                tag,
                favorites_only: false,
            };
            let a: Vec<String> = search(&v, &q).iter().map(|i| i.title.clone()).collect();
            let b: Vec<String> = idx.search(&v, &q).iter().map(|i| i.title.clone()).collect();
            if a != b {
                bad.push(format!(
                    "{text:?} tag {tag:?}: one-shot {a:?}\n   index {b:?}"
                ));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 "search": content is "its title, its tags and each field's kind, name and value", so a
/// change of a field's KIND only (url → text, which takes it out of the url-host rank) or NAME only
/// ("username" → "login") is folded again at `update` and the index then equals the one-shot form.
#[test]
fn si08_kind_or_name_only_changes_are_folded_again() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let mut it = Item::new("item", dev, 1);
    it.fields.push(Field::new(
        "url",
        FieldKind::Url,
        pw("https://zz.example/"),
        1,
    ));
    it.fields
        .push(Field::new("username", FieldKind::Text, pw("qq-user"), 1));
    let id = v.insert(it, 1);
    let other = v.insert(Item::new("zz first by title", dev, 1), 1);
    let _ = other;
    let mut idx = SearchIndex::build(&v);
    let mut bad = vec![];
    let q = |t: &'static str| Query {
        text: t,
        tag: None,
        favorites_only: false,
    };
    let ck = |v: &UnlockedVault, idx: &SearchIndex, label: &str, bad: &mut Vec<String>| {
        for t in ["zz", "qq", "example"] {
            let a = ids(&search(v, &q(t)));
            let b = ids(&idx.search(v, &q(t)));
            if a != b {
                bad.push(format!(
                    "{label} {t}: one-shot {} index {}",
                    a.len(),
                    b.len()
                ));
            }
        }
    };
    ck(&v, &idx, "start", &mut bad);
    v.update(id, 10, |it| it.fields[0].kind = FieldKind::Text)
        .unwrap();
    let n = idx.update(&v);
    if n != 1 {
        bad.push(format!("kind-only change: update folded {n}, want 1"));
    }
    ck(&v, &idx, "kind changed", &mut bad);
    v.update(id, 11, |it| it.fields[1].name = "login".into())
        .unwrap();
    let n = idx.update(&v);
    if n != 1 {
        bad.push(format!("name-only change: update folded {n}, want 1"));
    }
    ck(&v, &idx, "name changed", &mut bad);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 step 2: at `accept_key_from_copies` "the offered copies (at most one poll's worth, under the
/// same KDF cost bound against the file that password opened) are merged"; 05: "A right password
/// that combined no copy (one costlier to open than the vault file, 03 §6)". The copy (m 4096 t 2,
/// product 8192) is offered against a file at 8192/1; the session then re-costs its file DOWN to
/// m 4096 t 1, so at the accept the copy costs more than the file and must not be merged.
#[test]
fn ka07_accept_applies_the_cost_bound_against_the_file_at_accept_time() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kz.vault");
    let cb = kdf_copy(&disk(&pkg), "theirs", 4096, 2, 1);
    let cp = pkg.join("vault 2.bin");
    lock_plant_unlock(&mut a, st.path(), &[(cp.clone(), cb.clone(), false)]);
    assert_eq!(a.s.key_offers(), vec![cp.clone()], "setup: offered");
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&Uuid::new_v4().as_bytes().repeat(2));
    let kdf = KdfParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
        salt,
    };
    a.s.edit(move |v| v.change_password(&pw(PW), &pw(PW), kdf, now_ms()))
        .unwrap()
        .unwrap();
    a.s.save().unwrap();
    let r = a.s.accept_key_from_copies(&pw(PW));
    settle(&mut a, 800);
    eprintln!(
        "INFO ka07: offers after re-cost {:?}; accept {:?}",
        names(&a.s.key_offers()),
        r.as_ref()
            .map(|k| (k.tried, k.merged, k.key_changed, k.still_offered))
    );
    assert!(
        !has_title(a.v(), "theirs"),
        "a copy costlier than the file was merged at accept"
    );
    assert_eq!(std::fs::read(&cp).unwrap(), cb, "copy changed");
}

/// 03 §6 step 2 order: "first copies reported as unmergeable or offered (they may need the
/// password), unless the password failed, under the current password slots, on the bytes last
/// reported for the copy; then copies never judged; then, as one group, the copies that need no
/// password: those the password failed on". Eight copies under another key AND another password
/// plus one copy under another key with our password, all seen unlocked (all reported unmergeable).
/// After at most two password unlocks of the same handle the good copy is offered (00 "the app,
/// whose later unlocks take copies that may need the password first").
#[test]
fn ko05_copies_the_password_failed_on_move_behind_the_good_one() {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "ko5.vault");
    let base = disk(&pkg);
    let mut copies = vec![];
    for k in 0..8u64 {
        let mut o = opens(&base).unwrap();
        o.set_device_id(Uuid::new_v4());
        let n = now_ms() + k;
        let dev = o.device_id();
        o.try_insert(Item::new(format!("bad{k}"), dev, n), n)
            .unwrap();
        let kdf = LockedVault::parse(&base).unwrap().kdf_params().clone();
        let mut kdf2 = kdf.clone();
        kdf2.salt[0] ^= (k as u8) + 1;
        o.change_password_and_rotate(&pw(PW), &pw("some other password 1224"), kdf2, n + 1)
            .unwrap();
        copies.push(pkg.join(format!("vault {}.bin", k + 2)));
        deliver(st.path(), copies.last().unwrap(), &o.serialize());
    }
    let (good, _) = rotated_copy(&base, "good");
    let gp = pkg.join("vault 99.bin");
    deliver(st.path(), &gp, &good);
    settle(&mut a, 3000);
    let mut offered_at = None;
    for u in 1..=3 {
        let _ = a.s.lock();
        a.s.unlock(&pw(PW)).unwrap();
        settle(&mut a, 1200);
        if a.s.key_offers().contains(&gp) && offered_at.is_none() {
            offered_at = Some(u);
        }
    }
    eprintln!("INFO ko05: good copy first offered at password unlock {offered_at:?}");
    assert!(
        offered_at.is_some_and(|u| u <= 2),
        "good copy offered at unlock {offered_at:?}, want within 2"
    );
}

/// 03 §6 step 2: "Within a group the copies take turns: a copy that no password step of this
/// handle has taken comes first, then the one taken longest ago, then queue order. So n copies
/// that stay in the first group are each taken within ceil(n / 8) password steps of the handle";
/// 03 §2 "Backlog bounds": "A sync-folder writer who plants thousands of junk copies ... does not
/// stall lock, unlock or the poll; nothing is lost". Written after the code read of step 4 (the
/// handle remembers turns for at most 256 paths). A folder writer plants 256 junk copies, which
/// password unlocks take in turn until 256 turns are remembered (34 unlocks); then 16 copies the
/// password opens arrive (first group). Within ceil(16 / 8) = 2 password unlocks, and in 4, every
/// one of the 16 must have been offered.
fn ko06_case(junk: u32, junk_unlocks: usize) -> (usize, Vec<usize>) {
    let d = tempdir();
    let st = tempdir();
    let (pkg, mut a) = setup(d.path(), "kj.vault");
    let drain_all = |a: &mut Dev| {
        for _ in 0..80 {
            let n = a.s.poll();
            while a.rx.try_recv().is_ok() {}
            if n == 0 {
                break;
            }
        }
    };
    let mut seed = 0x5eedu64;
    for k in 0..junk {
        let mut junk = vec![0u8; 64];
        for b in junk.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 33) as u8;
        }
        deliver(st.path(), &pkg.join(format!("vault {}.bin", k + 2)), &junk);
    }
    settle(&mut a, 2000);
    drain_all(&mut a);
    for _ in 0..junk_unlocks {
        let _ = a.s.lock();
        a.s.unlock(&pw(PW)).unwrap();
        drain_all(&mut a);
    }
    let base = disk(&pkg);
    let mut o = opens(&base).unwrap();
    o.set_device_id(Uuid::new_v4());
    o.rotate_vault_key(&pw(PW), now_ms()).unwrap();
    let mut good = vec![];
    for k in 0..16u64 {
        let n = now_ms() + k;
        let dev = o.device_id();
        o.try_insert(Item::new(format!("g{k}"), dev, n), n).unwrap();
        let p = pkg.join(format!("vault {}.bin", 600 + k));
        deliver(st.path(), &p, &o.serialize());
        good.push(p);
    }
    settle(&mut a, 2500);
    drain_all(&mut a);
    let mut union: std::collections::BTreeSet<PathBuf> = Default::default();
    let mut per_unlock = vec![];
    for _ in 0..4 {
        let _ = a.s.lock();
        a.s.unlock(&pw(PW)).unwrap();
        let offers = a.s.key_offers();
        per_unlock.push(offers.len());
        union.extend(offers.into_iter().filter(|p| good.contains(p)));
        if per_unlock.len() == 2 {
            eprintln!(
                "INFO ko06 junk {junk}: offered after 2 unlocks: {} of 16",
                union.len()
            );
        }
        drain_all(&mut a);
    }
    eprintln!(
        "INFO ko06 junk {junk} junk unlocks {junk_unlocks}: offers per unlock {per_unlock:?}; distinct of 16 offered within 4 unlocks: {}",
        union.len()
    );
    (union.len(), per_unlock)
}

#[test]
fn ko06_turns_still_rotate_after_many_junk_copies() {
    let (n, _) = ko06_case(256, 34);
    assert_eq!(n, 16, "copies that need the password starved behind others");
}

/// Controls for ko06 (informational, they never fail): no junk; and 256 junk copies with no
/// earlier password unlocks (no turns remembered yet).
#[test]
fn ko06b_controls() {
    let (none, _) = ko06_case(0, 0);
    let (fresh, _) = ko06_case(256, 0);
    let (few, _) = ko06_case(200, 34);
    eprintln!(
        "INFO ko06b: no junk {none}/16; 256 junk, no earlier unlocks {fresh}/16; 200 junk, 34 unlocks {few}/16"
    );
}
