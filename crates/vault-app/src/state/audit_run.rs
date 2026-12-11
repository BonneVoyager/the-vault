//! The open vault's password audit off the main thread (security scan 2026-12-05 finding
//! 11; owner decision: badges and notices appear when the scoring finishes, no progress).
//!
//! `vault_changed` makes one pass over the vault on the main thread with no scoring
//! ([`audit::plan`]): every Password value is reduced to a keyed hash ([`audit::ValueKey`]),
//! reuse is counted from those keys and shown at once, and a value's weak notice comes from
//! the per-session score cache ([`audit::Scores`]). Values the cache lacks are queued; the next
//! [`AppState::kick_audit`] (after an unlock, an autosave schedule, or the once-a-second tick)
//! moves their scored prefixes, never the vault, to the background executor in chunks. Each
//! chunk's results come back to the main thread, enter the cache if their value is still in
//! the vault, and the issues are rebuilt from the plan (no hashing, no scoring).
//!
//! Generations: a run is tied to the session (`AuditRun::session`). Lock, close and switch
//! (`clear_session`) cancel it (the worker checks the flag before every value), wipe the cache
//! and its key, and drop every later result. A vault change while a run is in flight does not
//! cancel it: values it is scoring are not queued again, results for values the vault no longer
//! holds are dropped, and what is new is queued for the next run.

use std::collections::{HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui::Context;
use vault_sync::SyncedVault;

use super::AppState;
use crate::audit::{self, Issues, Plan, Scores, Unscored, ValueKey, WEAK_BELOW_BITS};

/// Values per background task: the worker checks the cancel flag before each value anyway;
/// this bounds how long the main thread waits for results to show (about 64 x 14 ms).
const CHUNK: usize = 64;

/// The audit's per-session state on [`AppState`].
#[derive(Debug, Default)]
pub struct AuditRun {
    scores: Scores,
    plan: Plan,
    /// Values the last plan found unscored, waiting for [`AppState::kick_audit`].
    pending: Vec<Unscored>,
    /// Values a running worker was given and has not answered yet.
    in_flight: HashSet<ValueKey>,
    /// Set to stop the session's workers.
    cancel: Arc<AtomicBool>,
    session: u64,
    /// Weak scores arrived that the shown issues lack (shown at the run's end or the next
    /// tick, once the view is not frozen).
    rebuild: bool,
    /// Scores arrived that the open editor's waiting rows may want: a redraw (no rebuild)
    /// at the run's end or the next tick; the editor's refresh then costs one lookup per
    /// waiting row (05 §2.3, M-09 follow-up).
    editor_due: bool,
}

impl AppState {
    /// One pass over the open vault (no scoring): the issues as far as the cache knows, with
    /// every reuse notice, and the unscored values queued. Called by `vault_changed`.
    pub(super) fn audit_issues(&mut self) -> Issues {
        let vault = if self.locked {
            None
        } else {
            self.vault.as_ref().and_then(SyncedVault::vault)
        };
        let run = &mut self.audit;
        let Some(vault) = vault else {
            run.plan = Plan::default();
            run.pending.clear();
            return Issues::new();
        };
        let (plan, unscored) = audit::plan(vault, &run.scores, &run.in_flight);
        run.scores.retain(&plan);
        run.pending = unscored;
        run.plan = plan;
        run.rebuild = false;
        audit::issues(&run.plan, &run.scores)
    }

    /// Starts scoring the queued values on the background executor, if any (and rebuilds
    /// issues held back while frozen). Called after an unlock, from `schedule_autosave` and
    /// from the tick; tests that change the vault through `vault_changed` alone call it, then
    /// park, to see weak notices.
    pub fn kick_audit(&mut self, cx: &mut Context<Self>) {
        if self.audit.rebuild && !self.is_frozen() {
            self.audit.rebuild = false;
            self.audit.editor_due = false;
            self.show_audit(cx);
        }
        if self.audit.editor_due && !self.is_frozen() {
            self.audit.editor_due = false;
            cx.notify();
        }
        if self.locked || self.audit.pending.is_empty() {
            return;
        }
        // A deque (from the Vec without copying), so each chunk leaves the front alone.
        let mut values: VecDeque<Unscored> = std::mem::take(&mut self.audit.pending).into();
        self.audit
            .in_flight
            .extend(values.iter().map(|(key, _)| *key));
        let (session, cancel) = (self.audit.session, self.audit.cancel.clone());
        cx.spawn(async move |this, cx| {
            while !values.is_empty() && !cancel.load(Ordering::Acquire) {
                let chunk = next_chunk(&mut values);
                let flag = cancel.clone();
                let scored = cx
                    .background_executor()
                    .spawn(async move { audit::score(chunk, &flag) })
                    .await;
                let last = values.is_empty();
                if this
                    .update(cx, |s, cx| s.audit_scored(session, scored, last, cx))
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    /// Lock, vault close, switch: stops the session's workers, wipes the cache (a new key
    /// for the next session) and drops every later result.
    pub(super) fn reset_audit(&mut self) {
        self.audit.cancel.store(true, Ordering::Release);
        let session = self.audit.session.wrapping_add(1);
        self.audit = AuditRun {
            session,
            ..AuditRun::default()
        };
    }

    /// A chunk's results: kept for values the vault still holds, in this session only. New
    /// weak notices are shown after the run's last chunk, or by the tick's
    /// [`Self::kick_audit`] meanwhile (at most once a second: rebuilding the issues and the
    /// listing per chunk would cost the main thread a pass over the vault every ~64 values).
    fn audit_scored(
        &mut self,
        session: u64,
        scored: Vec<(ValueKey, f64)>,
        last: bool,
        cx: &mut Context<Self>,
    ) {
        if session != self.audit.session || self.locked {
            return;
        }
        let editing = self.edit_buffer().is_some();
        let run = &mut self.audit;
        let mut weak = false;
        for (key, bits) in scored {
            run.in_flight.remove(&key);
            if run.plan.holds(&key) {
                run.scores.insert(key, bits);
                weak |= bits < WEAK_BELOW_BITS;
                // The editor shows a strong score too (its meter).
                run.editor_due |= editing;
            }
        }
        // A strong score changes nothing the list shows.
        self.audit.rebuild |= weak;
        if last && !self.is_frozen() {
            if self.audit.rebuild {
                self.audit.rebuild = false;
                self.show_audit(cx);
            } else if self.audit.editor_due {
                cx.notify();
            }
            self.audit.editor_due = false;
        }
    }

    fn show_audit(&mut self, cx: &mut Context<Self>) {
        self.listing.issues = Rc::new(audit::issues(&self.audit.plan, &self.audit.scores));
        self.refresh();
        cx.notify();
    }

    /// The session's cached strength of `value` (a saved password's score from a finished
    /// background run), if any. A keyed hash and a lookup: never zxcvbn. Tests only (the
    /// editor uses [`Self::audit_lookup`]).
    #[cfg(test)]
    pub fn cached_strength(&self, value: &str) -> Option<f64> {
        let scores = &self.audit.scores;
        scores.get(&scores.key_of(value))
    }

    /// The editor's view of a password value (05 §2.3: saved values' strength comes from the
    /// cache): its key under the session cache, its cached score, and how many live items
    /// hold it (0: not a saved value; one the vault holds is scored by the background run,
    /// never inline), for the reuse count. A keyed hash and two lookups.
    pub fn audit_lookup(&self, value: &str) -> (ValueKey, Option<f64>, usize) {
        let key = self.audit.scores.key_of(value);
        (
            key,
            self.audit.scores.get(&key),
            self.audit.plan.users(&key),
        )
    }

    /// The session cache's score of `key`, if a run has delivered it.
    pub fn audit_score(&self, key: &ValueKey) -> Option<f64> {
        self.audit.scores.get(key)
    }

    /// Tests: the score cache's size and keys.
    #[cfg(test)]
    pub(crate) fn audit_scores(&self) -> &Scores {
        &self.audit.scores
    }
}

/// The next [`CHUNK`] values from the front of `queue`, in order. Moves only the chunk's own
/// elements (security review 2026-12-11 M-09 follow-up: `Vec::split_off` copied the whole
/// remaining queue per chunk, quadratic on the main thread). A move carries each prefix's
/// `Zeroizing<String>` handle (pointer, length, capacity); its heap bytes are not copied, so
/// no unwiped copy of a value is left behind.
fn next_chunk(queue: &mut VecDeque<Unscored>) -> Vec<Unscored> {
    let n = queue.len().min(CHUNK);
    queue.drain(..n).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{ExposeSecret as _, Field, FieldKind, Item, KdfParams, SecretString, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;
    use crate::audit::{Issue, audit_within, scored_for_tests};

    /// M-09 follow-up (security review 2026-12-11): taking a chunk moves only the chunk. The
    /// values still queued stay where they are (the last one's address never changes, so
    /// nothing behind the chunk is shifted or copied: O(n) moves for n values), the chunks
    /// come out in queue order, and each prefix keeps its heap buffer (moved, not copied).
    #[test]
    fn chunks_move_only_themselves() {
        let scores = Scores::default();
        let n = 10_000;
        let pending: Vec<Unscored> = (0..n)
            .map(|i| {
                let value = format!("value-{i}");
                (scores.key_of(&value), zeroize::Zeroizing::new(value))
            })
            .collect();
        let buffers: Vec<*const u8> = pending.iter().map(|(_, p)| p.as_ptr()).collect();
        let mut queue: VecDeque<Unscored> = pending.into();
        let last: *const Unscored = queue.back().unwrap();
        let mut taken = 0;
        while !queue.is_empty() {
            let chunk = next_chunk(&mut queue);
            assert_eq!(chunk.len(), CHUNK.min(n - taken));
            for (i, (key, prefix)) in chunk.iter().enumerate() {
                let value = format!("value-{}", taken + i);
                assert_eq!(prefix.as_str(), value);
                assert_eq!(*key, scores.key_of(&value));
                assert_eq!(prefix.as_ptr(), buffers[taken + i], "moved, not copied");
            }
            taken += chunk.len();
            if let Some(back) = queue.back() {
                assert!(
                    std::ptr::eq(back, last),
                    "the rest of the queue did not move"
                );
            }
        }
        assert_eq!(taken, n);
    }

    const STRONG: &str = "correct-Horse-battery-staple-42";

    fn secret(s: &str) -> SecretString {
        SecretString::new(s.to_owned())
    }

    /// A saved vault at `path` with one item per entry of `passwords` (its Password fields).
    fn vault_with(path: &std::path::Path, passwords: &[&[&str]]) -> SyncedVault {
        let mut vault = SyncedVault::create(
            path,
            &secret("pw"),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        vault
            .edit(|v| {
                for (n, values) in passwords.iter().enumerate() {
                    let mut item = Item::new(format!("item {n}"), Uuid::nil(), 10);
                    item.fields = values
                        .iter()
                        .map(|p| Field::new("password", FieldKind::Password, secret(p), 10))
                        .collect();
                    v.insert(item, 10);
                }
            })
            .unwrap();
        vault.save().unwrap();
        vault
    }

    /// Unlocked the way an unlock finishes (`unlocked_cx`), without parking: background work
    /// has not run yet.
    fn unlocked(vault: SyncedVault, cx: &mut TestAppContext) -> Entity<AppState> {
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, cx| {
            s.install(vault, false);
            s.unlocked_cx(cx);
        });
        state
    }

    fn issues(state: &Entity<AppState>, cx: &mut TestAppContext) -> crate::audit::Issues {
        state.read_with(cx, |s, _| (*s.listing.issues).clone())
    }

    /// The synchronous audit of the open vault, with every value scored: the oracle.
    fn oracle(state: &Entity<AppState>, cx: &mut TestAppContext) -> crate::audit::Issues {
        state.read_with(cx, |s, _| audit_within(s.unlocked_vault().unwrap(), None))
    }

    fn has(issues: &crate::audit::Issues, weak: bool) -> bool {
        issues.values().flatten().any(|f| match f.issue {
            Issue::Weak { .. } => weak,
            Issue::Reused { .. } => !weak,
        })
    }

    /// After an unlock nothing was scored on the main thread; reuse shows at once, weak
    /// notices once the background run completed, equal to the synchronous audit.
    #[gpui::test]
    fn unlock_scores_nothing_on_the_main_thread_and_weak_badges_follow(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let vault = vault_with(
            &dir.path().join("t.vault"),
            &[&["123456"], &[STRONG], &[STRONG], &["password1"]],
        );
        let before = scored_for_tests();
        let state = unlocked(vault, cx);
        assert_eq!(
            scored_for_tests(),
            before,
            "nothing scored on the main thread"
        );
        let shown = issues(&state, cx);
        assert!(has(&shown, false), "reuse at once");
        assert!(!has(&shown, true), "no weak notice before scoring");
        cx.run_until_parked();
        assert_eq!(scored_for_tests() - before, 3, "three distinct values");
        assert_eq!(issues(&state, cx), oracle(&state, cx));
        assert!(has(&issues(&state, cx), true));
    }

    /// An edit re-scores only the new value; an edit that changes no password, nothing.
    #[gpui::test]
    fn edits_score_only_new_values(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let vault = vault_with(&dir.path().join("t.vault"), &[&["123456"], &[STRONG]]);
        let state = unlocked(vault, cx);
        cx.run_until_parked();
        let id = state.read_with(cx, |s, _| {
            s.unlocked_vault()
                .unwrap()
                .items()
                .find(|i| i.title == "item 0")
                .unwrap()
                .id
        });
        let edit =
            |f: Box<dyn FnOnce(&mut Item)>, state: &Entity<AppState>, cx: &mut TestAppContext| {
                state.update(cx, |s, cx| {
                    s.vault
                        .as_mut()
                        .unwrap()
                        .edit(|v| v.update(id, 20, f))
                        .unwrap()
                        .unwrap();
                    s.vault_changed();
                    s.schedule_autosave(cx);
                });
                let before = scored_for_tests();
                cx.run_until_parked();
                scored_for_tests() - before
            };
        let n = edit(Box::new(|i| i.title = "renamed".into()), &state, cx);
        assert_eq!(n, 0, "no password changed");
        let n = edit(
            Box::new(|i| i.fields[0].value = secret("qwerty-new-1")),
            &state,
            cx,
        );
        assert_eq!(n, 1, "only the new value");
        assert_eq!(issues(&state, cx), oracle(&state, cx));
    }

    /// 50 items arriving at once (a merge) are scored once each; another change scores none.
    #[gpui::test]
    fn fifty_new_items_are_scored_once(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let vault = vault_with(&dir.path().join("t.vault"), &[&[STRONG]]);
        let state = unlocked(vault, cx);
        cx.run_until_parked();
        let before = scored_for_tests();
        state.update(cx, |s, cx| {
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| {
                    for n in 0..50 {
                        let mut item = Item::new(format!("merged {n}"), Uuid::nil(), 30);
                        item.fields = vec![Field::new(
                            "password",
                            FieldKind::Password,
                            secret(&format!("merged-value-{n}")),
                            30,
                        )];
                        v.insert(item, 30);
                    }
                })
                .unwrap();
            // As after a merge: the change, then the tick's kick.
            s.vault_changed();
            s.kick_audit(cx);
            s.vault_changed();
            s.kick_audit(cx);
        });
        cx.run_until_parked();
        assert_eq!(scored_for_tests() - before, 50);
        assert_eq!(issues(&state, cx), oracle(&state, cx));
    }

    /// A lock while values are queued for scoring: the worker scores nothing more, the cache
    /// is empty, and after the next unlock everything shown comes from the new run.
    #[gpui::test]
    fn lock_stops_the_run_and_wipes_the_cache(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let values: Vec<String> = (0..200).map(|n| format!("hostile-value-{n}")).collect();
        let rows: Vec<Vec<&str>> = values.iter().map(|v| vec![v.as_str()]).collect();
        let rows: Vec<&[&str]> = rows.iter().map(Vec::as_slice).collect();
        let vault = vault_with(&dir.path().join("t.vault"), &rows);
        let state = unlocked(vault, cx);
        let before = scored_for_tests();
        state.update(cx, |s, cx| s.lock(cx));
        cx.run_until_parked();
        assert_eq!(
            scored_for_tests(),
            before,
            "the cancelled worker scored nothing"
        );
        state.read_with(cx, |s, _| {
            assert_eq!(s.audit_scores().len(), 0);
            assert!(s.listing.issues.is_empty());
        });
        state.update(cx, |s, cx| s.unlock(secret("pw"), cx));
        cx.run_until_parked();
        assert_eq!(
            scored_for_tests() - before,
            200,
            "scored again under the new session"
        );
        assert_eq!(issues(&state, cx), oracle(&state, cx));
    }

    /// A vault switch during a run: nothing of vault A shows on vault B, and a value both
    /// hold is keyed afresh under the new session.
    #[gpui::test]
    fn switch_drops_the_old_run(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let a = vault_with(
            &dir.path().join("a.vault"),
            &[&["123456"], &["shared-Value-9"]],
        );
        let b = vault_with(&dir.path().join("b.vault"), &[&["shared-Value-9"]]);
        let state = unlocked(a, cx);
        let key_a = state.read_with(cx, |s, _| s.audit.scores.key_of("shared-Value-9"));
        state.update(cx, |s, cx| {
            s.close_vault(cx);
            s.install(b, false);
            s.unlocked_cx(cx);
        });
        let key_b = state.read_with(cx, |s, _| s.audit.scores.key_of("shared-Value-9"));
        assert_ne!(key_a, key_b, "a new key per session");
        cx.run_until_parked();
        let ids: Vec<Uuid> = state.read_with(cx, |s, _| {
            s.unlocked_vault().unwrap().items().map(|i| i.id).collect()
        });
        let shown = issues(&state, cx);
        assert!(shown.keys().all(|id| ids.contains(id)));
        assert_eq!(shown, oracle(&state, cx));
        state.read_with(cx, |s, _| assert_eq!(s.audit_scores().len(), 1));
    }

    /// A randomised vault: the background result equals the synchronous audit (same issues,
    /// same order: weak before reused, fields in item order).
    #[gpui::test]
    fn equals_the_synchronous_audit(cx: &mut TestAppContext) {
        use rand::Rng as _;
        let pool = [
            "123456",
            "password",
            "letmein",
            STRONG,
            "Tr0ub4dor&3-much-longer-x",
            "qwerty",
            "zzzzzzzz",
            "A-very-long-unique-passphrase-77",
            "",
        ];
        let mut rng = rand::rngs::OsRng;
        let mut rows: Vec<Vec<&str>> = Vec::new();
        for _ in 0..40 {
            let n = rng.gen_range(0..4);
            rows.push((0..n).map(|_| pool[rng.gen_range(0..pool.len())]).collect());
        }
        let rows: Vec<&[&str]> = rows.iter().map(Vec::as_slice).collect();
        let dir = tempfile::tempdir().unwrap();
        let vault = vault_with(&dir.path().join("t.vault"), &rows);
        let state = unlocked(vault, cx);
        cx.run_until_parked();
        assert_eq!(issues(&state, cx), oracle(&state, cx));
    }

    /// The cache holds keyed hashes only: no value among its keys, nothing in its Debug.
    #[gpui::test]
    fn the_cache_holds_no_plaintext(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let value = "Unmistakable-Secret-Value-123";
        let vault = vault_with(&dir.path().join("t.vault"), &[&[value]]);
        let state = unlocked(vault, cx);
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            let scores = s.audit_scores();
            assert_eq!(scores.len(), 1);
            let debug = format!("{:?} {:?}", scores, s.audit);
            assert!(!debug.contains(value), "{debug}");
            for key in scores.keys() {
                let shown = format!("{key:?}");
                assert_eq!(shown, "ValueKey(..)");
                assert_eq!(*key, scores.key_of(value), "the keyed hash of the value");
            }
            let stored = s.unlocked_vault().unwrap().items().next().unwrap().fields[0]
                .value
                .expose_secret()
                .to_owned();
            assert_eq!(stored, value);
        });
    }

    /// A lock landing in the middle of a scoring chunk (the worker already scoring): the
    /// worker stops within one value (it checks the cancel flag before each), its partial
    /// results are dropped, and nothing stays queued, in flight or cached.
    #[gpui::test]
    fn a_lock_mid_chunk_stops_within_one_value(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let weak: Vec<String> = (0..10).map(|n| format!("weak{n}")).collect();
        let items: Vec<[&str; 1]> = weak.iter().map(|w| [w.as_str()]).collect();
        let lists: Vec<&[&str]> = items.iter().map(|i| &i[..]).collect();
        let vault = vault_with(&dir.path().join("t.vault"), &lists);
        let state = unlocked(vault, cx);
        let (cancel, queued) =
            state.read_with(cx, |s, _| (s.audit.cancel.clone(), s.audit.in_flight.len()));
        assert_eq!(queued, 10, "one chunk in flight");
        // The lock's flag, set while the worker is on its third value.
        let seen = std::rc::Rc::new(std::cell::Cell::new(0));
        let counter = seen.clone();
        crate::audit::AFTER_SCORE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                counter.set(counter.get() + 1);
                if counter.get() == 3 {
                    cancel.store(true, Ordering::Release);
                }
            }));
        });
        let before = scored_for_tests();
        let session = state.read_with(cx, |s, _| s.audit.session);
        // The worker runs (this park); the hook raises the flag on its third value.
        cx.run_until_parked();
        crate::audit::AFTER_SCORE.with(|hook| hook.borrow_mut().take());
        assert_eq!(
            scored_for_tests() - before,
            3,
            "stopped within one value of the flag"
        );
        state.update(cx, |s, cx| {
            s.lock(cx);
            // A chunk's results arriving after the lock (the old session's) are dropped.
            let key = s.audit.scores.key_of("weak0");
            s.audit_scored(session, vec![(key, 1.0)], true, cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            assert!(s.audit.pending.is_empty(), "nothing queued");
            assert!(s.audit.in_flight.is_empty(), "nothing in flight");
            assert_eq!(s.audit.scores.len(), 0, "no partial result kept");
            assert!(s.listing.issues.is_empty());
        });
    }
}
