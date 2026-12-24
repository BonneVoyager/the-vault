//! Background work that quit finishes (specs/05-ui.md §3; security review 2026-12-23 L-71,
//! L-72, and its code review).
//!
//! Every `run_bg` task stays listed in `AppState::background` until its completion has run,
//! and every lock's background save in `AppState::lock_tasks` (`locking.rs`). A vault switch
//! leaves both lists as they are, so the work of a vault closed meanwhile is still listed.
//! Quit goes through both lists before the process ends ([`AppState::quit_wait_for`] decides
//! for each task, and is what the tests read):
//! - Waited for without a limit: a lock's save, a task that holds an unlocked vault that had
//!   unsaved edits when it began (its save inside the task may wait 30 s for an iCloud
//!   download and 10 s for the package lock, after the password derivation; giving up would
//!   drop the edits, L-72), and a key replacement in its final phase. Work of such a task
//!   that the executor has not started runs on the quit thread.
//! - Every other task is waited for at most [`BACKGROUND_QUIT_WAIT`] in all, counted from
//!   the first such wait (after the unlimited ones). Work of such a task that has not
//!   started is given up at once and never runs on the quit thread (a Touch ID unlock would
//!   prompt there; an attachment add could take any time): the work is dropped with
//!   everything it holds (a vault handle is dropped without its key, which is zeroized), and
//!   the task's busy state and frozen view go. Quit's own lock follows.
//!
//! A task whose result arrives has its completion run, as when it returns by itself (a
//! closed vault's handle is locked there, which keeps edits its save did not write as an
//! Unsaved copy). A completion may start more work: quit finishes it in the next round, up
//! to [`QUIT_ROUNDS`]; what is still listed after that is logged and left.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use crossbeam_channel::{Receiver, Sender};
use gpui::{BackgroundExecutor, Context};

use super::lifecycle::BACKGROUND_QUIT_WAIT;
use super::rotation::QuitWait;
use super::{AppState, Busy};

/// Rounds of "finish what is listed" at quit: a completion may start one more lock save (a
/// restore that replaced the file locks) or task, which is finished in the next round.
pub(super) const QUIT_ROUNDS: usize = 4;

type Work<R> = Box<dyn FnOnce() -> R + Send>;

/// [`Pending::finish`].
type FinishHere =
    Box<dyn FnOnce(&mut AppState, QuitWait, &mut QuitDeadline, &mut Context<AppState>)>;

/// The shared limit of quit's limited waits: [`BACKGROUND_QUIT_WAIT`] from the first of
/// them, on the executor's clock (the test clock in tests).
pub(super) struct QuitDeadline {
    at: Option<Instant>,
    clock: BackgroundExecutor,
}

impl QuitDeadline {
    pub(super) fn new(clock: BackgroundExecutor) -> Self {
        Self { at: None, clock }
    }

    /// The executor's clock now; in tests plus the time the work quit ran so far took
    /// (`quit_log::elapsed`: the test clock cannot move inside an entity update).
    pub(super) fn now(&self) -> Instant {
        #[cfg(test)]
        return self.clock.now() + quit_log::elapsed();
        #[cfg(not(test))]
        self.clock.now()
    }

    /// The deadline, started now if no limited wait started it yet.
    fn get(&mut self) -> Instant {
        let now = self.now();
        *self.at.get_or_insert(now + BACKGROUND_QUIT_WAIT)
    }
}

/// One task's work, run once by whichever comes first: the executor ([`Runner`]) or quit
/// ([`Job::finish_here`]). The result goes to whoever ran it.
pub(super) struct Job<R> {
    work: Arc<Mutex<Option<Work<R>>>>,
    done: Receiver<R>,
    /// Tests: a result handed over by [`Job::start_for_tests`] (the work ran, the completion
    /// has not).
    #[cfg(test)]
    ready: Arc<Mutex<Option<R>>>,
    /// Tests: how long the work takes on the test clock (`fake_work_time`); run on the quit
    /// thread, it counts towards quit's clock ([`QuitDeadline::now`]).
    #[cfg(test)]
    pub(super) test_time: std::time::Duration,
}

impl<R> Clone for Job<R> {
    fn clone(&self) -> Self {
        Self {
            work: self.work.clone(),
            done: self.done.clone(),
            #[cfg(test)]
            ready: self.ready.clone(),
            #[cfg(test)]
            test_time: self.test_time,
        }
    }
}

/// The executor's half of a [`Job`].
pub(super) struct Runner<R> {
    work: Arc<Mutex<Option<Work<R>>>>,
    tx: Sender<R>,
}

/// A job for `work` and the runner that runs it on the executor.
pub(super) fn job<R: Send + 'static>(
    work: impl FnOnce() -> R + Send + 'static,
) -> (Runner<R>, Job<R>) {
    let work: Arc<Mutex<Option<Work<R>>>> = Arc::new(Mutex::new(Some(Box::new(work))));
    let (tx, done) = crossbeam_channel::bounded(1);
    (
        Runner {
            work: work.clone(),
            tx,
        },
        Job {
            work,
            done,
            #[cfg(test)]
            ready: Arc::default(),
            #[cfg(test)]
            test_time: std::time::Duration::ZERO,
        },
    )
}

impl<R> Runner<R> {
    /// Runs the work unless quit took it, and hands the result over. Dropping the runner
    /// afterwards tells a waiting quit that no result is coming.
    pub(super) fn run(self) {
        let work = self
            .work
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(work) = work {
            let _ = self.tx.send(work());
        }
    }
}

impl<R> Job<R> {
    /// The result the executor handed over, if it is there. `None` once quit ran the work
    /// (or took the result, or gave it up), and when the work panicked (gpui's test
    /// dispatcher only).
    pub(super) fn try_result(&self) -> Option<R> {
        #[cfg(test)]
        if let Some(r) = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            return Some(r);
        }
        self.done.try_recv().ok()
    }

    /// Quit, for a task `wait` says how to wait for. Work the executor has not started runs
    /// here when the wait is unlimited, and is given up (dropped, with everything it holds)
    /// otherwise. Started work is waited for, without a limit or until `deadline`. `None`
    /// when no result comes.
    pub(super) fn finish_here(&self, wait: QuitWait, deadline: &mut QuitDeadline) -> Option<R> {
        let work = self
            .work
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(work) = work {
            if wait != QuitWait::Unbounded {
                drop(work);
                return None;
            }
            #[cfg(test)]
            quit_log::add_elapsed(self.test_time);
            return Some(work());
        }
        #[cfg(test)]
        if let Some(r) = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            return Some(r);
        }
        match wait {
            QuitWait::Unbounded => self.done.recv().ok(),
            _ => self.done.recv_deadline(deadline.get()).ok(),
        }
    }

    /// Tests: whether the executor (or quit) has taken the work.
    #[cfg(test)]
    pub(super) fn started(&self) -> bool {
        self.work
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    /// Tests: the executor's part now, the completion left for later (a task whose work is
    /// running or done when quit comes).
    #[cfg(test)]
    pub(super) fn start_for_tests(&self) {
        let work = self
            .work
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(work) = work {
            *self.ready.lock().unwrap_or_else(PoisonError::into_inner) = Some(work());
        }
    }
}

/// A `run_bg` task until its completion has run.
pub(super) struct Pending {
    pub(super) id: u64,
    pub(super) busy: Busy,
    /// It holds an unlocked vault that had unsaved edits when it began (L-72).
    pub(super) unsaved: bool,
    /// Tests: whether its work has been taken by the executor (or quit), for the log.
    #[cfg(test)]
    pub(super) started: Box<dyn Fn() -> bool>,
    /// Finishes the task here (quit), as [`Job::finish_here`] says, then its completion with
    /// the outcome it would have had; a task given up drops its busy state and frozen view.
    pub(super) finish: FinishHere,
    /// Tests: [`Job::start_for_tests`].
    #[cfg(test)]
    pub(super) start: Box<dyn Fn()>,
}

impl AppState {
    /// A fresh id for a listed task.
    pub(super) fn next_task_id(&mut self) -> u64 {
        self.task_ids = self.task_ids.wrapping_add(1);
        self.task_ids
    }

    /// How quit waits for `task` (the one decision quit runs, per task): without a limit
    /// when it holds unsaved edits or is a key replacement past its last Cancel point
    /// (`switching`), else within the shared [`BACKGROUND_QUIT_WAIT`].
    pub(super) fn quit_wait_for(task: &Pending, switching: bool) -> QuitWait {
        if task.unsaved || (switching && task.busy == Busy::RotatingKey) {
            QuitWait::Unbounded
        } else {
            QuitWait::Bounded(BACKGROUND_QUIT_WAIT)
        }
    }

    /// Tests: quit's wait over everything listed now, from [`Self::quit_wait_for`] (and a
    /// lock save, always unlimited). Cancels a key replacement that can still be cancelled,
    /// as quit does.
    #[cfg(test)]
    pub(super) fn quit_wait(&self) -> QuitWait {
        let switching = self.cancel_replacement_for_lock();
        let waits = self
            .background
            .iter()
            .map(|t| Self::quit_wait_for(t, switching));
        if !self.lock_tasks.is_empty() || waits.clone().any(|w| w == QuitWait::Unbounded) {
            QuitWait::Unbounded
        } else if waits.count() == 0 {
            QuitWait::Nothing
        } else {
            QuitWait::Bounded(BACKGROUND_QUIT_WAIT)
        }
    }

    /// Tests: every listed task's work runs now, its completion left for later.
    #[cfg(test)]
    pub(super) fn start_background_for_tests(&self) {
        for task in &self.background {
            (task.start)();
        }
    }

    /// Quit hook: finishes every listed lock save and task, the closed vaults' included, as
    /// the module comment says, so their writes (and the Unsaved copies of what they could
    /// not write) reach the disk before the process exits. gpui gives async quit handlers
    /// only 200 ms, less than Argon2, so this blocks the main thread.
    pub(super) fn finish_background_for_quit(&mut self, cx: &mut Context<Self>) {
        // A key replacement past its last Cancel point must not be cut short mid-switch:
        // waited for however long its save takes. Earlier, it cancels at its next blob.
        let switching = self.cancel_replacement_for_lock();
        #[cfg(test)]
        quit_log::reset_elapsed();
        let mut deadline = QuitDeadline::new(cx.background_executor().clone());
        for _ in 0..QUIT_ROUNDS {
            self.finish_lock_tasks(cx);
            let mut tasks = std::mem::take(&mut self.background);
            if tasks.is_empty() {
                return;
            }
            // The unlimited waits first: the shared limit starts after them.
            tasks.sort_by_key(|t| Self::quit_wait_for(t, switching) != QuitWait::Unbounded);
            for task in tasks {
                let wait = Self::quit_wait_for(&task, switching);
                #[cfg(test)]
                quit_log::push(match (wait, (task.started)()) {
                    (QuitWait::Unbounded, false) => quit_log::Entry::RanHere(task.busy),
                    (_, false) => quit_log::Entry::GaveUp(task.busy),
                    (QuitWait::Unbounded, true) => quit_log::Entry::Waited(task.busy, None),
                    (_, true) => quit_log::Entry::Waited(task.busy, Some(deadline.get())),
                });
                (task.finish)(self, wait, &mut deadline, cx);
            }
        }
        self.finish_lock_tasks(cx);
        for task in std::mem::take(&mut self.background) {
            log::warn!(
                "quit: a background task ({:?}) was still listed after {QUIT_ROUNDS} rounds and was left",
                task.busy
            );
            #[cfg(test)]
            quit_log::push(quit_log::Entry::Left(task.busy));
        }
    }
}

/// Tests: what quit did with each listed task, in order (the test executor runs everything
/// on the test thread).
#[cfg(test)]
pub(super) mod quit_log {
    use std::cell::RefCell;
    use std::time::Instant;

    use super::Busy;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Entry {
        /// A lock's save finished, at this time on the test clock.
        LockSave(Instant),
        /// A task's work ran on the quit thread.
        RanHere(Busy),
        /// A started task was waited for until this deadline (`None`: no limit).
        Waited(Busy, Option<Instant>),
        /// A task that had not started was given up.
        GaveUp(Busy),
        /// Still listed after the last round, left.
        Left(Busy),
    }

    thread_local! {
        static LOG: RefCell<Vec<Entry>> = const { RefCell::new(Vec::new()) };
        static ELAPSED: std::cell::Cell<std::time::Duration> =
            const { std::cell::Cell::new(std::time::Duration::ZERO) };
    }

    /// The test time taken by work quit ran on its thread, since the quit began.
    pub fn elapsed() -> std::time::Duration {
        ELAPSED.with(std::cell::Cell::get)
    }

    pub(super) fn add_elapsed(d: std::time::Duration) {
        ELAPSED.with(|e| e.set(e.get() + d));
    }

    pub(super) fn reset_elapsed() {
        ELAPSED.with(|e| e.set(std::time::Duration::ZERO));
    }

    pub fn push(e: Entry) {
        LOG.with(|l| l.borrow_mut().push(e));
    }

    /// The entries so far, emptied.
    pub fn take() -> Vec<Entry> {
        LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }
}
