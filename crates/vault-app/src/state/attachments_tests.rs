use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use gpui::{AppContext as _, Entity, TestAppContext};
use vault_core::{KdfParams, SecretString};
use vault_sync::NoopHooks;

use super::fake::FakeStore;
use super::*;
use crate::state::{LocalSession, LocalTag, Screen};

const PW: &str = "pw";

/// An unlocked vault on disk with two notes, the fake store, and the first note selected.
fn setup(
    dir: &Path,
    store: Arc<dyn AttachmentStore>,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, [Uuid; 2]) {
    let mut vault = SyncedVault::create(
        &dir.join("t.vault"),
        &SecretString::new(PW.into()),
        KdfParams::for_tests(),
        Uuid::new_v4(),
        Arc::new(NoopHooks),
    )
    .unwrap();
    let ids = vault
        .edit(|v| {
            let d = v.device_id();
            [
                v.insert(Item::new("Alpha", d, 1), 1),
                v.insert(Item::new("Beta", d, 1), 1),
            ]
        })
        .unwrap();
    vault.save().unwrap();
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    state.update(cx, |s, cx| {
        s.set_attachment_store(store);
        s.install_unlocked_for_tests(vault);
        s.select(ids[0], cx);
    });
    (state, ids)
}

fn file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The item's references, sorted by name: core orders them by `(added_at, id)`, so files
/// added in one call (one millisecond) come back in random-id order.
fn refs(state: &Entity<AppState>, item: Uuid, cx: &mut TestAppContext) -> Vec<(Uuid, String)> {
    let mut refs: Vec<(Uuid, String)> = state.read_with(cx, |s, _| {
        s.unlocked_vault()
            .and_then(|v| v.get(item))
            .map(|i| {
                i.attachments
                    .iter()
                    .map(|a| (a.id, a.name.clone()))
                    .collect()
            })
            .unwrap_or_default()
    });
    refs.sort_by(|a, b| a.1.cmp(&b.1));
    refs
}

/// The id of the reference called `name`.
fn ref_named(state: &Entity<AppState>, item: Uuid, name: &str, cx: &mut TestAppContext) -> Uuid {
    refs(state, item, cx)
        .into_iter()
        .find(|(_, n)| n == name)
        .unwrap_or_else(|| panic!("no {name}"))
        .0
}

fn add(state: &Entity<AppState>, paths: Vec<PathBuf>, cx: &mut TestAppContext) {
    state.update(cx, |s, cx| s.add_attachment_files(paths, cx));
    cx.run_until_parked();
}

#[test]
fn preview_only_for_listed_kinds() {
    let img = |f| Some(PreviewKind::Image(f));
    assert_eq!(preview_kind("a.png", 10), img(gpui::ImageFormat::Png));
    assert_eq!(preview_kind("A.JPG", 10), img(gpui::ImageFormat::Jpeg));
    assert_eq!(preview_kind("a.jpeg", 10), img(gpui::ImageFormat::Jpeg));
    assert_eq!(preview_kind("a.gif", 10), img(gpui::ImageFormat::Gif));
    assert_eq!(preview_kind("a.png", IMAGE_PREVIEW_MAX + 1), None);
    assert_eq!(preview_kind("notes.txt", 999_999), Some(PreviewKind::Text));
    assert_eq!(preview_kind("README", 10), Some(PreviewKind::Text));
    assert_eq!(
        preview_kind("notes.txt", TEXT_PREVIEW_MAX),
        None,
        "under 1 MB only"
    );
    for other in ["scan.heic", "a.pdf", "a.zip", "a.svg", "a.docx", "a.webp"] {
        assert_eq!(preview_kind(other, 10), None, "{other}");
    }
}

#[test]
fn text_preview_lines() {
    let t = TextPreview::new(Zeroizing::new("one\r\ntwo\n\nfour".to_owned()));
    assert_eq!(t.line_count(), 4);
    assert_eq!(
        [t.line(0), t.line(1), t.line(2), t.line(3)],
        ["one", "two", "", "four"]
    );
    let long = "é".repeat(PREVIEW_LINE_MAX);
    let t = TextPreview::new(Zeroizing::new(long));
    assert!(t.line(0).len() <= PREVIEW_LINE_MAX);
    assert_eq!(
        TextPreview::new(Zeroizing::new(String::new())).line_count(),
        1
    );
}

#[gpui::test]
fn add_files_then_remove_one(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    let a = file(dir.path(), "a.txt", b"hello");
    let b = file(dir.path(), "b.bin", &[1, 2, 3]);
    state.update(cx, |s, cx| {
        s.add_attachment_files(vec![a, b], cx);
        assert_eq!(s.busy, Some(Busy::Attaching));
        assert_eq!(s.attachments.pending.len(), 2, "rows with spinners");
        assert_eq!(
            s.shown_item().map(|i| i.id),
            Some(ids[0]),
            "held while sealing"
        );
    });
    cx.run_until_parked();
    let added = refs(&state, ids[0], cx);
    assert_eq!(
        added.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>(),
        ["a.txt", "b.bin"]
    );
    state.read_with(cx, |s, _| {
        assert!(s.busy.is_none() && s.attachments.pending.is_empty());
        assert!(!s.vault.as_ref().unwrap().is_dirty(), "the add saves");
        assert!(s.toast.is_none());
    });

    let gone = added[0].0;
    state.update(cx, |s, cx| {
        // Read mode: Remove is refused.
        s.request_remove_attachment(gone, cx);
        assert!(s.attachments.remove_confirm.is_none());
        s.confirm_remove_attachment(gone, cx);
        assert!(
            !s.vault.as_ref().unwrap().is_dirty(),
            "nothing removed in read mode"
        );
        s.begin_edit(cx);
        s.request_remove_attachment(gone, cx);
        assert_eq!(s.attachments.remove_confirm, Some(gone));
        s.confirm_remove_attachment(gone, cx);
        assert!(s.attachments.remove_confirm.is_none());
        assert!(s.vault.as_ref().unwrap().is_dirty(), "autosave pending");
    });
    assert_eq!(refs(&state, ids[0], cx), vec![added[1].clone()]);
    // Leaving edit mode drops a pending confirm.
    state.update(cx, |s, cx| {
        s.request_remove_attachment(added[1].0, cx);
        s.cancel_edit(cx);
        s.follow_attachment_selection(cx);
        assert!(s.attachments.remove_confirm.is_none());
    });
}

#[gpui::test]
fn add_over_cap_refused_with_toast(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    let big = dir.path().join("big.iso");
    // Sparse: no 100 MB actually written.
    std::fs::File::create(&big)
        .unwrap()
        .set_len(MAX_ATTACHMENT_SIZE + 1)
        .unwrap();
    let ok = file(dir.path(), "ok.txt", b"x");
    add(&state, vec![big.clone()], cx);
    state.read_with(cx, |s, _| {
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.as_ref()),
            Some(TOO_LARGE)
        );
        assert!(s.busy.is_none());
    });
    assert!(refs(&state, ids[0], cx).is_empty());
    // Mixed: the big one is skipped, the other is added.
    add(&state, vec![big, ok], cx);
    assert_eq!(refs(&state, ids[0], cx).len(), 1);
}

/// Findings 18/26: a FIFO and a symlink count as "not a file" (no task starts), a missing
/// file too. A regular file swapped for a FIFO after the check is refused by the task's
/// non-blocking open, promptly and with the same counting, while the other file is added.
#[gpui::test]
fn add_refuses_fifos_and_links_promptly(cx: &mut TestAppContext) {
    use crate::bounded_read::test_fifo::Fifo;
    let limit = std::time::Duration::from_secs(20);
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    let fifo = Fifo::new(dir.path(), "pipe.txt", limit);
    let real = file(dir.path(), "real.txt", b"linked");
    let link = dir.path().join("link.txt");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    state.update(cx, |s, cx| {
        s.add_attachment_files(vec![fifo.path.clone(), link.clone()], cx);
        assert!(s.busy.is_none(), "nothing to seal: no task took the vault");
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.as_ref()),
            Some("Only files can be attached (2 items are not files)")
        );
    });
    fifo.assert_prompt();

    let a = file(dir.path(), "a.txt", b"kept");
    let b = file(dir.path(), "b.txt", b"swapped away");
    state.update(cx, |s, cx| {
        s.add_attachment_files(vec![a.clone(), b.clone(), dir.path().join("gone.txt")], cx);
        assert_eq!(s.busy, Some(Busy::Attaching));
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.as_ref()),
            Some("Only files can be attached")
        );
    });
    std::fs::remove_file(&b).unwrap();
    let swapped = Fifo::new(dir.path(), "b.txt", limit);
    cx.run_until_parked();
    swapped.assert_prompt();
    state.read_with(cx, |s, _| {
        assert!(s.busy.is_none());
        assert_eq!(
            s.toast.as_ref().map(|t| t.message.as_ref()),
            Some("Only files can be attached")
        );
    });
    let names: Vec<_> = refs(&state, ids[0], cx)
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    assert_eq!(names, ["a.txt"]);
}

/// A1: the task opens one source at a time, just before sealing it: a drop of many
/// files never holds a descriptor per file (the GUI soft limit is 256).
#[gpui::test]
fn add_holds_one_source_handle_at_a_time(cx: &mut TestAppContext) {
    /// Records the process's open descriptors at each add.
    struct Counting(Arc<FakeStore>, std::sync::Mutex<Vec<usize>>);
    impl AttachmentStore for Counting {
        fn add(
            &self,
            vault: &mut SyncedVault,
            item: Uuid,
            name: &str,
            data: &mut dyn Read,
            size: u64,
            now: Millis,
        ) -> Result<Uuid, SyncError> {
            let open = std::fs::read_dir("/dev/fd").unwrap().count();
            self.1.lock().unwrap().push(open);
            self.0.add(vault, item, name, data, size, now)
        }
        fn open(
            &self,
            v: &SyncedVault,
            item: Uuid,
            id: Uuid,
        ) -> Result<Box<dyn Read + Send>, SyncError> {
            self.0.open(v, item, id)
        }
        fn state(&self, v: &SyncedVault, id: Uuid) -> AttachmentState {
            self.0.state(v, id)
        }
        fn remove(
            &self,
            v: &mut SyncedVault,
            item: Uuid,
            id: Uuid,
            now: Millis,
        ) -> Result<(), SyncError> {
            self.0.remove(v, item, id, now)
        }
    }
    const FILES: usize = 400;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Counting(FakeStore::new(), Default::default()));
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    let paths: Vec<_> = (0..FILES)
        .map(|i| file(dir.path(), &format!("f{i:03}.txt"), b"x"))
        .collect();
    let before = std::fs::read_dir("/dev/fd").unwrap().count();
    add(&state, paths, cx);
    assert_eq!(refs(&state, ids[0], cx).len(), FILES);
    let max = *store.1.lock().unwrap().iter().max().unwrap();
    // A handle per file held for the whole task would add ~400; other tests' descriptors
    // come and go meanwhile.
    assert!(
        max < before + FILES / 4,
        "descriptors grew from {before} to {max}"
    );
}

#[gpui::test]
fn lock_mid_add_discards_the_result(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    let a = file(dir.path(), "a.txt", b"hello");
    state.update(cx, |s, cx| {
        s.add_attachment_files(vec![a], cx);
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.busy.is_none());
        assert_eq!(s.screen, Screen::Unlock);
        assert!(s.toast.is_none(), "discarded silently");
        assert!(s.attachments.pending.is_empty());
        assert!(
            s.vault.as_ref().is_some_and(|v| v.vault().is_none()),
            "relocked"
        );
    });
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    assert!(!state.read_with(cx, |s, _| s.locked));
    assert!(
        refs(&state, ids[0], cx).is_empty(),
        "the reference was taken out again"
    );
}

#[gpui::test]
fn text_preview_is_wiped_on_selection_change_and_lock(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(
        &state,
        vec![file(dir.path(), "notes.txt", b"line one\nline two")],
        cx,
    );
    let id = refs(&state, ids[0], cx)[0].0;
    let preview = |state: &Entity<AppState>, cx: &mut TestAppContext| {
        state.update(cx, |s, cx| s.toggle_attachment_preview(id, cx));
        cx.run_until_parked();
    };
    preview(&state, cx);
    state.read_with(cx, |s, _| {
        let p = s.attachments.preview.as_ref().expect("preview");
        let PreviewContent::Text(t) = &p.content else {
            panic!("not text")
        };
        assert_eq!((t.line(0), t.line(1)), ("line one", "line two"));
    });
    state.update(cx, |s, cx| {
        s.select(ids[1], cx);
        s.follow_attachment_selection(cx);
        assert!(s.attachments.preview.is_none(), "selection change wipes it");
        s.select(ids[0], cx);
    });
    preview(&state, cx);
    assert!(state.read_with(cx, |s, _| s.attachments.preview.is_some()));
    state.update(cx, |s, cx| s.lock(cx));
    assert!(state.read_with(cx, |s, _| s.attachments.preview.is_none()));
}

#[gpui::test]
fn binary_named_txt_is_not_previewed(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(
        &state,
        vec![file(dir.path(), "x.txt", &[0xff, 0xfe, 0, 1])],
        cx,
    );
    let id = refs(&state, ids[0], cx)[0].0;
    state.update(cx, |s, cx| s.toggle_attachment_preview(id, cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let p = s.attachments.preview.as_ref().unwrap();
        assert!(matches!(p.content, PreviewContent::Unavailable(_)));
    });
}

#[gpui::test]
fn missing_blob_refuses_preview(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    add(&state, vec![file(dir.path(), "a.txt", b"hi")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    store.blobs.lock().unwrap().clear();
    state.update(cx, |s, cx| {
        assert_eq!(s.attachment_state(id), AttachmentState::Missing);
        s.toggle_attachment_preview(id, cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.attachments.preview.is_none());
        assert_eq!(s.toast.as_ref().map(|t| t.message.as_ref()), Some(MISSING));
    });
}

/// The callback of the save panel that is "up" in [`held_save_panel`].
type HeldSave = std::rc::Rc<std::cell::RefCell<Option<Box<dyn FnOnce(Option<PathBuf>)>>>>;

/// A fake save panel that stays up until the test answers, recording what it was asked
/// to show, plus a counter of `cancel_chooser` calls (a cancel answers `None`).
#[allow(clippy::type_complexity)]
fn held_save_panel(
    state: &Entity<AppState>,
    cx: &mut TestAppContext,
) -> (
    HeldSave,
    std::rc::Rc<std::cell::RefCell<Vec<(String, Option<PathBuf>, String)>>>,
    std::rc::Rc<std::cell::Cell<usize>>,
) {
    let held: HeldSave = std::rc::Rc::default();
    let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let cancels = std::rc::Rc::new(std::cell::Cell::new(0));
    let (h, h2, a, c) = (held.clone(), held.clone(), asked.clone(), cancels.clone());
    state.update(cx, |s, _| {
        s.icon_images.save_chooser =
            std::rc::Rc::new(move |name: &str, dir: Option<&Path>, prompt: &str, done| {
                if h.borrow().is_some() {
                    return false;
                }
                a.borrow_mut()
                    .push((name.to_owned(), dir.map(Path::to_owned), prompt.to_owned()));
                *h.borrow_mut() = Some(done);
                true
            });
        s.icon_images.cancel_chooser = std::rc::Rc::new(move || {
            c.set(c.get() + 1);
            let done = h2.borrow_mut().take();
            if let Some(done) = done {
                done(None);
            }
        });
    });
    (held, asked, cancels)
}

/// Finding 54: "Save decrypted copy…" uses the save panel a lock closes. The answer goes
/// through the confirm and `plain_temps` as before; lock cancels a panel that is up, and a
/// path that arrives after a lock writes nothing.
#[gpui::test]
fn save_copy_panel_closes_on_lock_and_drops_a_late_path(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(
        &state,
        vec![file(dir.path(), "a\u{202e}txt.exe", b"secret notes")],
        cx,
    );
    let id = refs(&state, ids[0], cx)[0].0;
    let out = dir.path().join("copy.txt");
    let (held, asked, cancels) = held_save_panel(&state, cx);

    // The normal path: suggested leaf without the override, "Save", then the confirm.
    state.update(cx, |s, cx| s.save_attachment_copy(id, cx));
    let (name, start, prompt) = asked.borrow()[0].clone();
    assert_eq!(name, "atxt.exe");
    assert_eq!(prompt, "Save");
    assert!(start.is_some(), "the Downloads (or home) folder");
    // A second click while it is up: no second panel, nothing else.
    state.update(cx, |s, cx| s.save_attachment_copy(id, cx));
    assert_eq!(asked.borrow().len(), 1);
    let done = held.borrow_mut().take().expect("panel up");
    done(Some(out.clone()));
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.attachments.save_confirm.is_some()));
    state.update(cx, |s, cx| s.confirm_save_copy(cx));
    cx.run_until_parked();
    assert_eq!(std::fs::read(&out).unwrap(), b"secret notes");

    // Lock while the panel is up: cancelled, nothing pending.
    let late = dir.path().join("late.txt");
    state.update(cx, |s, cx| s.save_attachment_copy(id, cx));
    assert!(held.borrow().is_some());
    state.update(cx, |s, cx| s.lock(cx));
    assert_eq!(cancels.get(), 1, "lock cancels the panel");
    assert!(held.borrow().is_none(), "the cancel answered");
    cx.run_until_parked();

    // A path that arrives after a lock (the cancel raced a click on Save).
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        s.icon_images.cancel_chooser = std::rc::Rc::new(|| {});
        s.select(ids[0], cx);
        s.save_attachment_copy(id, cx);
    });
    let done = held.borrow_mut().take().expect("panel up");
    state.update(cx, |s, cx| {
        s.lock(cx);
        s.unlock(SecretString::new(PW.into()), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.select(ids[0], cx));
    done(Some(late.clone()));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.attachments.save_confirm.is_none()));
    state.update(cx, |s, cx| s.confirm_save_copy(cx));
    cx.run_until_parked();
    assert!(!late.exists(), "nothing written");

    // Another attachment selected meanwhile: dropped too.
    state.update(cx, |s, cx| s.save_attachment_copy(id, cx));
    let done = held.borrow_mut().take().expect("panel up");
    state.update(cx, |s, cx| s.select(ids[1], cx));
    done(Some(late.clone()));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.attachments.save_confirm.is_none()));
}

#[gpui::test]
fn save_copy_asks_first_and_writes_0600(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(&state, vec![file(dir.path(), "a.txt", b"secret notes")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    let out = dir.path().join("out").join("a copy.txt");
    std::fs::create_dir(out.parent().unwrap()).unwrap();

    state.update(cx, |s, cx| s.save_attachment_to(id, out.clone(), cx));
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| s.attachments.save_confirm.is_some()));
    assert!(!out.exists(), "nothing written before the confirm");

    state.update(cx, |s, cx| s.cancel_save_copy(cx));
    assert!(!out.exists());

    state.update(cx, |s, cx| {
        s.save_attachment_to(id, out.clone(), cx);
        s.confirm_save_copy(cx);
    });
    cx.run_until_parked();
    assert_eq!(std::fs::read(&out).unwrap(), b"secret notes");
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let names: Vec<_> = std::fs::read_dir(out.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "no temp file left: {names:?}");
    assert!(state.read_with(cx, |s, _| s.toast.is_some()));
    // I-20: the folder (not the file name) is remembered for the stale-temp sweep.
    state.read_with(cx, |s, _| {
        assert_eq!(s.settings.plain_temp_dirs, [out.parent().unwrap()])
    });
}

/// Findings 40/81 and 53/63: the decrypted copy carries no inherited ACL entry; a strip
/// failure writes nothing through the ordinary failure toast; a folder swapped between
/// the panel and the confirm, or before the rename, gets nothing and says so.
#[gpui::test]
fn save_copy_strips_acls_and_refuses_a_swapped_folder(cx: &mut TestAppContext) {
    use crate::state::transfer::tests::{acl_entries, inheriting_dir};
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(&state, vec![file(dir.path(), "a.txt", b"secret notes")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    let toast = |state: &Entity<AppState>, cx: &mut TestAppContext| {
        state.read_with(cx, |s, _| s.toast.as_ref().unwrap().message.to_string())
    };
    let save = |state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext| {
        state.update(cx, |s, cx| {
            s.save_attachment_to(id, path.to_owned(), cx);
            s.confirm_save_copy(cx);
        });
        cx.run_until_parked();
    };
    let names = |dir: &Path| -> Vec<_> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect()
    };

    let shared = inheriting_dir(dir.path());
    let out = shared.join("copy.txt");
    save(&state, &out, cx);
    assert_eq!(std::fs::read(&out).unwrap(), b"secret notes");
    assert_eq!(acl_entries(&out), 0);
    {
        let _fail = crate::plain_temps::test_hooks::fail_strip();
        save(&state, &shared.join("failed.txt"), cx);
    }
    let message = toast(&state, cx);
    assert!(
        message == "Could not save the copy: permission denied",
        "{message}"
    );
    assert!(!message.to_lowercase().contains("acl"), "{message}");
    assert_eq!(names(&shared), ["copy.txt"], "no temp, no target");

    // Swapped between the panel and the confirm.
    let picked = dir.path().join("picked");
    let moved = dir.path().join("moved");
    std::fs::create_dir(&picked).unwrap();
    state.update(cx, |s, cx| {
        s.save_attachment_to(id, picked.join("c.txt"), cx)
    });
    std::fs::rename(&picked, &moved).unwrap();
    std::fs::create_dir(&picked).unwrap();
    state.update(cx, |s, cx| s.confirm_save_copy(cx));
    cx.run_until_parked();
    assert_eq!(toast(&state, cx), SAVE_FOLDER_CHANGED);
    assert!(names(&picked).is_empty() && names(&moved).is_empty());

    // Swapped after the write, before the rename: the temp left in the moved folder is
    // empty.
    std::fs::remove_dir(&picked).unwrap();
    std::fs::rename(&moved, &picked).unwrap();
    crate::plain_temps::test_hooks::before_publish({
        let (picked, moved) = (picked.clone(), moved.clone());
        move || {
            std::fs::rename(&picked, &moved).unwrap();
            std::fs::create_dir(&picked).unwrap();
        }
    });
    save(&state, &picked.join("c.txt"), cx);
    assert_eq!(toast(&state, cx), SAVE_FOLDER_CHANGED);
    assert!(names(&picked).is_empty());
    for e in std::fs::read_dir(&moved).unwrap() {
        assert_eq!(e.unwrap().metadata().unwrap().len(), 0, "no plaintext left");
    }
}

#[gpui::test]
fn lock_cancels_a_running_save(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(&state, vec![file(dir.path(), "a.txt", b"secret")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let target = out.join("a.txt");
    state.update(cx, |s, cx| {
        s.save_attachment_to(id, target.clone(), cx);
        s.confirm_save_copy(cx);
        s.lock(cx);
    });
    cx.run_until_parked();
    assert_eq!(
        std::fs::read_dir(&out).unwrap().count(),
        0,
        "no plaintext left"
    );
    assert!(state.read_with(cx, |s, _| s.toast.is_none()));
}

/// A fresh state reading the vault from disk.
fn reopen(dir: &Path, cx: &mut TestAppContext) -> Entity<AppState> {
    let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
    let path = dir.join("t.vault");
    state.update(cx, |s, cx| s.open_vault(path, cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(SecretString::new(PW.into()), cx));
    cx.run_until_parked();
    state
}

/// Two saved attachments; the first is then removed (autosave pending, vault dirty) and
/// the second is evicted. Returns the ids `[removed, evicted]`.
fn dirty_with_evicted(
    state: &Entity<AppState>,
    store: &FakeStore,
    dir: &Path,
    item: Uuid,
    cx: &mut TestAppContext,
) -> [Uuid; 2] {
    add(
        state,
        vec![file(dir, "gone.txt", b"1"), file(dir, "cloud.txt", b"2")],
        cx,
    );
    let gone = ref_named(state, item, "gone.txt", cx);
    let cloud = ref_named(state, item, "cloud.txt", cx);
    store.set_state(cloud, AttachmentState::NotDownloaded);
    state.update(cx, |s, cx| {
        s.begin_edit(cx);
        s.confirm_remove_attachment(gone, cx);
        s.cancel_edit(cx);
        assert!(s.vault.as_ref().unwrap().is_dirty());
    });
    [gone, cloud]
}

#[gpui::test]
fn lock_during_download_saves_pending_edits(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    let [_, cloud] = dirty_with_evicted(&state, &store, dir.path(), ids[0], cx);
    state.update(cx, |s, cx| {
        s.toggle_attachment_preview(cloud, cx);
        assert_eq!(
            s.busy,
            Some(Busy::ReadingAttachment),
            "vault moved for the download"
        );
        s.lock(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.locked && s.attachments.preview.is_none());
        assert!(
            s.vault.as_ref().is_some_and(|v| !v.is_dirty()),
            "saved, then locked"
        );
    });
    let fresh = reopen(dir.path(), cx);
    let names: Vec<_> = refs(&fresh, ids[0], cx)
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    assert_eq!(names, ["cloud.txt"], "the Remove reached the file");
}

#[gpui::test]
fn autosave_resumes_after_a_download(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, ids) = setup(dir.path(), store.clone(), cx);
    let [_, cloud] = dirty_with_evicted(&state, &store, dir.path(), ids[0], cx);
    state.update(cx, |s, cx| {
        s.toggle_attachment_preview(cloud, cx);
        // What a timer firing while the vault is in the task leaves behind.
        s.autosave = None;
        s.autosave_pending = false;
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(s.attachments.preview.is_some());
        assert!(s.vault.as_ref().unwrap().is_dirty());
        assert!(s.autosave_pending, "autosave rescheduled");
    });
    cx.executor()
        .advance_clock(super::super::session::AUTOSAVE_DEBOUNCE * 2);
    cx.run_until_parked();
    assert!(state.read_with(cx, |s, _| !s.vault.as_ref().unwrap().is_dirty()));
}

#[test]
fn image_headers_give_pixel_counts() {
    use gpui::ImageFormat::{Gif, Jpeg, Png};
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&[0, 0, 0x27, 0x10, 0, 0, 0x13, 0x88]); // 10000 x 5000
    assert_eq!(image_pixels(Png, &png), Some(50_000_000));
    assert!(image_fits(Png, &png));
    png[19] = 0x11; // width 10001
    assert!(!image_fits(Png, &png));

    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0, 0];
    jpeg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 8, 0x00, 0x04, 0x00, 0x05]);
    assert_eq!(image_pixels(Jpeg, &jpeg), Some(20));

    // 2x3 canvas, no colour table, one extension, two frames.
    let mut gif = b"GIF89a".to_vec();
    gif.extend_from_slice(&[2, 0, 3, 0, 0, 0, 0]);
    gif.extend_from_slice(&[0x21, 0xF9, 4, 0, 0, 0, 0, 0]);
    for _ in 0..2 {
        gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 2, 0, 3, 0, 0, 2, 1, 0x44, 0]);
    }
    gif.push(0x3B);
    assert_eq!(image_pixels(Gif, &gif), Some(12));

    assert_eq!(image_pixels(Png, b"not a png"), None);
    assert!(!image_fits(Gif, &gif[..20]), "truncated header is refused");
}

/// Scan 2026-12-05 finding 51: a PNG preview's decoder never sees its metadata chunks, so
/// an ICC profile deflate bomb is not inflated; ordinary PNGs still preview with the same
/// pixels; a truncated PNG gets the existing refusal.
#[test]
fn png_preview_strips_metadata_before_decoding() {
    use crate::icon_image::test_images::{insert_after_ihdr, png, png_iccp_bomb};
    use gpui::ImageFormat::{Jpeg, Png};
    let svg = || SvgRenderer::new(Arc::new(()));
    let z = |b: &[u8]| Zeroizing::new(b.to_vec());
    let pixels = |r: &ReadResult| match r {
        ReadResult::Image(img) => img.as_bytes(0).unwrap().to_vec(),
        _ => panic!("no image preview"),
    };

    // 64 MB of profile in a file of a few hundred KB.
    let bomb = png_iccp_bomb(64 * 1024 * 1024);
    let input = decoder_input(Png, z(&bomb)).expect("stripped, not refused");
    assert!(input.len() < 100, "{} bytes reach the decoder", input.len());
    for kind in [b"iCCP", b"tEXt", b"zTXt", b"iTXt", b"eXIf"] {
        assert!(!input.windows(4).any(|w| w == kind));
    }
    // Header only (no pixel data): refused, after nothing was inflated.
    assert!(matches!(
        preview_image(Png, z(&bomb), svg()),
        ReadResult::Unavailable(NOT_DISPLAYED)
    ));

    // A real picture carrying the bomb previews, pixel for pixel like the plain one: the
    // decoder never applied the profile, so dropping it changes no colour.
    let plain = png(8, 8, [9, 8, 7, 255]);
    let real = insert_after_ihdr(&plain, &bomb);
    let shown = preview_image(Png, z(&real), svg());
    // Through `preview_image` itself: what reached the decoder carries no metadata chunk.
    let seen = DECODER_INPUT.with(|c| c.borrow().clone());
    assert!(
        seen.len() < real.len() / 10,
        "{} of {} bytes decoded",
        seen.len(),
        real.len()
    );
    for kind in [b"iCCP", b"tEXt", b"zTXt", b"iTXt", b"eXIf"] {
        assert!(
            !seen.windows(4).any(|w| w == kind),
            "the decoder saw the bomb"
        );
    }
    assert_eq!(
        pixels(&shown),
        pixels(&preview_image(Png, z(&plain), svg()))
    );

    // A chunk length running past the end: the existing refusal.
    let cut = &real[..real.len() - 20];
    assert!(decoder_input(Png, z(cut)).is_none());
    assert!(matches!(
        preview_image(Png, z(cut), svg()),
        ReadResult::Unavailable("This image could not be displayed.")
    ));

    // Other formats reach the decoder as they are.
    let jpeg = crate::icon_image::test_images::jpeg(4, 4);
    assert_eq!(*decoder_input(Jpeg, z(&jpeg)).unwrap(), jpeg);
}

#[test]
fn one_toast_for_skipped_drops() {
    assert_eq!(skipped_message(0, 0), None);
    assert_eq!(skipped_message(1, 0).as_deref(), Some(TOO_LARGE));
    assert_eq!(
        skipped_message(0, 1).as_deref(),
        Some("Only files can be attached")
    );
    assert_eq!(
        skipped_message(2, 3).as_deref(),
        Some("Skipped: 2 files are larger than 100 MB; 3 items are not files")
    );
}

/// Review 2026-12-23 W2: with the main file labelled 4 (the block known), adding a file is
/// refused with the strip's wording; no reference on the item, no blob in the package.
#[gpui::test]
fn no_file_added_under_an_older_vault_file(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), sync_store(), cx);
    let pkg = dir.path().join("t.vault");
    let bin = pkg.join(vault_sync::VAULT_FILE_NAME);
    let mut bytes = std::fs::read(&bin).unwrap();
    bytes[4..6].copy_from_slice(&4u16.to_be_bytes());
    std::fs::write(&bin, &bytes).unwrap();
    state.update(cx, |s, _| {
        let v = s.vault.as_mut().unwrap();
        v.edit(|u| u.insert(Item::new("edit", Uuid::nil(), 2), 2))
            .unwrap();
        assert!(v.save().is_err(), "the block is known");
    });
    let listing = || {
        let mut names: Vec<_> = std::fs::read_dir(&pkg)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        names
    };
    let before = listing();
    add(&state, vec![file(dir.path(), "a.txt", b"bytes")], cx);
    let toast = state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()));
    let want = format!(
        "Could not add \u{2018}a.txt\u{2019}: {}",
        crate::state::save_blocked::OLDER_VERSION_SAVE
    );
    assert_eq!(toast, Some(want));
    assert!(refs(&state, ids[0], cx).is_empty(), "no phantom attachment");
    assert_eq!(listing(), before);
    assert!(!pkg.join("attachments").exists(), "no blob");
    assert_eq!(std::fs::read(&bin).unwrap(), bytes);
}

/// The real vault-sync store end to end: seal, state, preview, missing blob.
#[gpui::test]
fn real_store_round_trip(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), sync_store(), cx);
    add(&state, vec![file(dir.path(), "real.txt", b"from disk")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    assert_eq!(
        state.read_with(cx, |s, _| s.attachment_state(id)),
        AttachmentState::Present
    );
    state.update(cx, |s, cx| s.toggle_attachment_preview(id, cx));
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let Some(PreviewContent::Text(t)) = s.attachments.preview.as_ref().map(|p| &p.content)
        else {
            panic!("no text preview")
        };
        assert_eq!(t.line(0), "from disk");
    });
    let blob = dir
        .path()
        .join("t.vault")
        .join("attachments")
        .join(vault_core::attachment::blob_file_name(id));
    std::fs::remove_file(blob).unwrap();
    assert_eq!(
        state.read_with(cx, |s, _| s.attachment_state(id)),
        AttachmentState::Missing
    );
}

#[test]
fn attachment_not_found_has_its_own_toast() {
    let e = SyncError::AttachmentNotFound {
        item: Uuid::new_v4(),
        id: Uuid::new_v4(),
    };
    assert_eq!(read_error(&e), NOT_FOUND);
    assert_eq!(NOT_FOUND, "Attachment not found on this item.");
}

/// A reader that "locks" (sets the cancel flag) as it reports end of file: the lock
/// lands after the last cancel check in the copy loop, before fsync and rename.
struct LockAtEof<'a> {
    data: &'a [u8],
    cancel: &'a std::sync::atomic::AtomicBool,
}

impl Read for LockAtEof<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.len().min(buf.len());
        if n == 0 {
            self.cancel.store(true, Ordering::SeqCst);
            return Ok(0);
        }
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fn chosen(path: &Path) -> crate::plain_temps::ChosenTarget {
    crate::plain_temps::ChosenTarget::capture(path).unwrap()
}

#[test]
fn lock_between_sync_and_rename_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("out.txt");
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let mut reader = LockAtEof {
        data: b"plaintext",
        cancel: &cancel,
    };
    assert!(!write_plain(&mut reader, &chosen(&path), &cancel).unwrap());
    assert!(!path.exists());
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "temp removed"
    );
}

/// I-20: the save-copy writer leaves no temp behind when cancelled mid-stream (lock) or
/// when the rename fails (the target is a folder), and publishes nothing either way.
#[test]
fn save_copy_temp_is_removed_on_cancel_and_rename_failure() {
    use std::sync::atomic::AtomicBool;
    let dir = tempfile::tempdir().unwrap();
    let own_temps = || {
        std::fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| crate::plain_temps::is_own_temp(&e.as_ref().unwrap().file_name()))
            .count()
    };
    // A reader that sets the cancel flag after its first chunk, as a lock would.
    struct CancelAfterFirst<'a>(&'a AtomicBool, bool);
    impl Read for CancelAfterFirst<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1 {
                return Ok(0);
            }
            self.1 = true;
            self.0.store(true, Ordering::SeqCst);
            buf[..4].copy_from_slice(b"plai");
            Ok(4)
        }
    }
    let cancel = AtomicBool::new(false);
    let target = dir.path().join("copy.txt");
    let done = write_plain(
        &mut CancelAfterFirst(&cancel, false),
        &chosen(&target),
        &cancel,
    )
    .unwrap();
    assert!(!done, "cancelled");
    assert!(!target.exists());
    assert_eq!(own_temps(), 0, "no temp after a cancel");

    let folder = dir.path().join("taken");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("keep"), "x").unwrap();
    let cancel = AtomicBool::new(false);
    assert!(write_plain(&mut &b"plain"[..], &chosen(&folder), &cancel).is_err());
    assert!(folder.join("keep").exists());
    assert_eq!(own_temps(), 0, "no temp after a failed rename");
}

/// Finding 64 setup: an attachment task holds the vault while another Mac changes the
/// password; `before_switch` runs on the state, then the vault is closed and, with
/// `other` set, that vault is opened in its place; then the task returns and its final
/// save adopts the change. Returns the state and the first vault's id and tag.
fn task_save_after_switch(
    before_switch: impl FnOnce(&mut AppState),
    other: Option<&Path>,
    cx: &mut TestAppContext,
) -> (Entity<AppState>, Uuid, LocalTag, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = FakeStore::new();
    let (state, _) = setup(dir.path(), store, cx);
    let path = dir.path().join("t.vault");
    let (id, tag) = state.read_with(cx, |s, _| (s.vault_id.unwrap(), s.local.unwrap().tag));
    let a = file(dir.path(), "a.txt", b"hello");
    let hold = std::time::Duration::from_secs(60);
    state.update(cx, |s, cx| {
        s.fake_work_time = hold;
        s.add_attachment_files(vec![a], cx);
        s.fake_work_time = std::time::Duration::ZERO;
    });
    // Another Mac changes the password (same data key, new wrap).
    let mut mac = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    mac.unlock(&SecretString::new(PW.into())).unwrap();
    mac.edit(|v| {
        let kdf = KdfParams {
            salt: KdfParams::recommended().salt,
            ..v.header().kdf.clone()
        };
        v.change_password(
            &SecretString::new(PW.into()),
            &SecretString::new("new".into()),
            kdf,
            crate::text::now_millis(),
        )
    })
    .unwrap()
    .unwrap();
    mac.save().unwrap();
    drop(mac);
    state.update(cx, |s, cx| {
        before_switch(s);
        s.close_vault(cx);
        if let Some(other) = other {
            s.open_vault(other.to_owned(), cx);
        }
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(!s.settings.password_changed.contains_key(&id), "not yet");
    });
    cx.executor().advance_clock(hold);
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.busy.is_none(), "the task returned"));
    (state, id, tag, dir)
}

/// Finding 64: the vault is closed while an attachment task holds it, and the task's
/// final save adopts a password change another Mac made meanwhile. Nobody listens to the
/// closed vault's events any more: the `password_changed` mark is still recorded for its
/// id and session, never under the vault opened in its place.
#[gpui::test]
fn a_task_save_after_close_records_a_password_change(cx: &mut TestAppContext) {
    let other_dir = tempfile::tempdir().unwrap();
    let other = other_dir.path().join("o.vault");
    drop(
        SyncedVault::create(
            &other,
            &SecretString::new(PW.into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    for switch in [None, Some(other.as_path())] {
        let (state, id, tag, _dir) = task_save_after_switch(|_| {}, switch, cx);
        state.read_with(cx, |s, _| {
            let mark = s.settings.password_changed.get(&id);
            assert_eq!(
                mark.and_then(|m| m.tag),
                Some(tag),
                "recorded for the closed vault"
            );
            assert_eq!(s.settings.password_changed.len(), 1, "under no other id");
            if switch.is_some() {
                let new = s.vault_id.expect("the other vault is open");
                assert_ne!(new, id);
                assert!(!s.settings.password_changed.contains_key(&new));
            }
        });
    }
}

/// A foreign session (another file's entries under this vault id, L-39): its task's save
/// records no mark, as its lock's save would not.
#[gpui::test]
fn a_foreign_task_save_records_no_password_change(cx: &mut TestAppContext) {
    let foreign = |s: &mut AppState| {
        let id = s.vault_id.unwrap();
        let other = LocalSession {
            tag: LocalTag([0x5a; 32]),
            epoch: 0,
        };
        let seen = crate::state::KdfSeen {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        };
        s.settings
            .kdf_seen
            .insert(id, crate::state::Tagged::new(other, seen));
        assert!(s.local_foreign());
    };
    let (state, id, _, _dir) = task_save_after_switch(foreign, None, cx);
    state.read_with(cx, |s, _| {
        assert!(!s.settings.password_changed.contains_key(&id));
    });
}

/// L-61 (security review 2026-12-11, owner decision): a saved decrypted copy is marked
/// quarantined once, on its temp file before the rename (the mark then travels with the
/// inode; the real call is vault-macos's, never made by tests). A failing mark, unsupported or not, still saves.
#[gpui::test]
fn saved_copy_is_quarantined_before_the_rename(cx: &mut TestAppContext) {
    use crate::plain_temps::test_hooks::{fail_mark, take_marked};
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(&state, vec![file(dir.path(), "a.txt", b"secret notes")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    let save = |state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext| {
        state.update(cx, |s, cx| {
            s.save_attachment_to(id, path.to_owned(), cx);
            s.confirm_save_copy(cx);
        });
        cx.run_until_parked();
    };
    let out = dir.path().join("copy.txt");
    take_marked();
    // At the mark: the temp is there and the final name is not yet (before the rename).
    let checked = std::rc::Rc::new(std::cell::Cell::new(0));
    crate::plain_temps::test_hooks::ON_MARK.with({
        let (out, checked) = (out.clone(), checked.clone());
        move |h| {
            *h.borrow_mut() = Some(Box::new(move |temp: &Path| {
                assert!(temp.exists(), "the temp exists at the mark");
                assert!(!out.exists(), "not yet renamed into place");
                checked.set(checked.get() + 1);
            }))
        }
    });
    save(&state, &out, cx);
    crate::plain_temps::test_hooks::ON_MARK.with(|h| h.borrow_mut().take());
    assert_eq!(checked.get(), 1);
    assert_eq!(std::fs::read(&out).unwrap(), b"secret notes");
    let marked = take_marked();
    assert_eq!(marked.len(), 1, "once per saved copy");
    assert_ne!(marked[0], out, "the temp, not the published name");
    assert_eq!(marked[0].parent(), out.parent());
    // Recorded on the temp while it existed, before the rename took it away.
    assert!(!marked[0].exists(), "renamed away");

    for kind in [
        std::io::ErrorKind::Unsupported,
        std::io::ErrorKind::PermissionDenied,
    ] {
        let _fail = fail_mark(kind);
        let out = dir.path().join(format!("{kind:?}.txt"));
        save(&state, &out, cx);
        assert_eq!(std::fs::read(&out).unwrap(), b"secret notes", "{kind:?}");
        assert_eq!(take_marked().len(), 1);
        let toast = state.read_with(cx, |s, _| s.toast.as_ref().unwrap().message.to_string());
        assert!(!toast.to_lowercase().contains("fail"), "{toast}");
    }
}

/// I-41: the add-failure toast draws the file's name with control, bidi and invisible
/// characters as U+FFFD, as the rows do.
#[test]
fn add_failure_toast_names_the_file_sanitised() {
    let failed = [("a\u{202e}b\u{7}.txt".to_owned(), "why".to_owned())];
    assert_eq!(
        add_failed_message(&failed, None).unwrap(),
        "Could not add \u{2018}a\u{fffd}b\u{fffd}.txt\u{2019}: why"
    );
}

/// Review of S3a: a save-panel path that arrives after the ITEM was deleted (merged in from
/// another device, then in this app) is dropped: no confirm sheet, a confirm writes nothing.
#[gpui::test]
fn late_save_path_after_the_item_was_deleted_is_dropped(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, ids) = setup(dir.path(), FakeStore::new(), cx);
    add(&state, vec![file(dir.path(), "a.txt", b"secret notes")], cx);
    let id = refs(&state, ids[0], cx)[0].0;
    let (held, _, _) = held_save_panel(&state, cx);
    let late = dir.path().join("late.txt");

    // Deleted elsewhere, still selected.
    state.update(cx, |s, cx| s.save_attachment_copy(id, cx));
    let done = held.borrow_mut().take().expect("panel up");
    state.update(cx, |s, cx| {
        let now = text::now_millis();
        s.vault
            .as_mut()
            .unwrap()
            .edit(|v| v.delete(ids[0], now))
            .unwrap()
            .unwrap();
        s.vault_changed();
        cx.notify();
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        assert!(
            s.shown_item().is_none_or(|i| i.id != ids[0]),
            "the deleted item is no longer shown"
        );
    });
    done(Some(late.clone()));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.attachments.save_confirm.is_none()));
    state.update(cx, |s, cx| s.confirm_save_copy(cx));
    cx.run_until_parked();
    assert!(!late.exists(), "nothing written");
    assert_eq!(
        std::fs::read_dir(dir.path().join("late.txt").parent().unwrap())
            .unwrap()
            .filter(|e| crate::plain_temps::is_own_temp(&e.as_ref().unwrap().file_name()))
            .count(),
        0,
        "no temp either"
    );

    // Deleted in this app (⌘⌫ and its confirm) while the panel is up.
    state.update(cx, |s, cx| s.select(ids[1], cx));
    add(&state, vec![file(dir.path(), "b.txt", b"more notes")], cx);
    let id = refs(&state, ids[1], cx)[0].0;
    state.update(cx, |s, cx| s.save_attachment_copy(id, cx));
    let done = held.borrow_mut().take().expect("panel up");
    state.update(cx, |s, cx| {
        s.request_delete(cx);
        s.confirm_delete(cx);
    });
    cx.run_until_parked();
    state.read_with(cx, |s, _| {
        let item = s.unlocked_vault().unwrap().get(ids[1]).unwrap();
        assert!(item.is_deleted(), "deleted");
    });
    done(Some(late.clone()));
    cx.run_until_parked();
    state.read_with(cx, |s, _| assert!(s.attachments.save_confirm.is_none()));
    state.update(cx, |s, cx| s.confirm_save_copy(cx));
    cx.run_until_parked();
    assert!(!late.exists(), "nothing written");
}
