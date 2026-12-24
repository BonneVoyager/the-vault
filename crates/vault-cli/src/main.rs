//! `vault`: thin dev/debug CLI over `vault-core`. Phase 1 deliverable.

mod escape_table;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use vault_core::{
    CsvMapping, ExposeSecret, FORMAT_VERSION, Field, FieldKind, Item, ItemIcon, KdfParams,
    PassphraseSpec, PasswordSpec, Query, SecretString, Totp, UnlockedVault, Uuid, VaultError,
    attachment::MAX_ATTACHMENT_SIZE, export_csv, import_csv, passphrase, password, search,
    strength_bits,
};
use vault_sync::{AttachmentState, NoopHooks, SaveBlocked, SyncError, SyncedVault};
use zeroize::Zeroizing;

mod edit;

/// Write to stdout like `println!`, but a closed pipe (`| grep -q`, `| head`) ends the program
/// quietly with status 0 instead of panicking. Any other write error still panics, as the std
/// macro does. stderr does not go through here: see `eprintln!` below (review L-43).
fn write_or_exit(res: std::io::Result<()>, what: &str) {
    match res {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
        Err(e) => panic!("failed printing to {what}: {e}"),
    }
}

macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        write_or_exit(writeln!(std::io::stdout(), $($arg)*), "stdout")
    }};
}

macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        // A failed write to stderr (closed pipe or otherwise) is ignored: this macro also
        // reports errors, and the exit code must stay the real one (review L-43).
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

#[derive(Parser)]
#[command(
    name = "vault",
    about = "Dev/debug CLI for the vault password manager",
    after_help = "Environment:\n  VAULT_FILE        vault package path (same as --vault)\n  VAULT_DEVICE_ID   use this UUID as the device id instead of the stored one\n  VAULT_BACKUPS_DIR backups root instead of ~/Library/Application Support/dev.vault.app/backups"
)]
struct Cli {
    /// Path to the vault package directory (`<name>.vault`).
    #[arg(long, global = true, env = "VAULT_FILE")]
    vault: Option<PathBuf>,
    /// Read the master password from this environment variable instead of prompting.
    #[arg(long, global = true, value_name = "VAR")]
    password_env: Option<String>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vault.
    Init {
        /// Use fast test KDF parameters instead of calibrating. Hidden; needs
        /// `VAULT_DEV_KDF=1` (security review 2026-11-26 L-20).
        #[arg(long, hide = true)]
        kdf_test_params: bool,
        /// Accept a master password under 50 bits of strength (for scripts and tests).
        #[arg(long)]
        allow_weak: bool,
    },
    /// Add an item.
    Add(AddArgs),
    /// Show an item.
    Get {
        id_or_title: String,
        /// Print secret values. Revealed values are escaped reversibly: a backslash prints as
        /// `\\`, tab as `\t`, and every other control or format character as `\u{hex}`.
        /// Single-line values also print newline as `\n` and carriage return as `\r`; notes
        /// keep their line breaks, with continuation lines indented two spaces.
        #[arg(long)]
        reveal: bool,
        /// Show each field's id in a trailing column.
        #[arg(long)]
        ids: bool,
    },
    /// Edit an item. Values given on the command line are visible in process listings (ps,
    /// shell history); use --set-env for secrets.
    Edit(EditArgs),
    /// Absorb queued conflict copies, merge pending changes from disk and save if needed.
    Sync {
        /// Also take the vault key from conflict copies that hold a newer one (the same master
        /// password is used for that step). Without it such a copy is left in place and
        /// reported.
        #[arg(long)]
        accept_key: bool,
    },
    /// List items.
    List {
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        favorites: bool,
        query: Option<String>,
    },
    /// Delete an item (tombstone).
    Rm { id_or_title: String },
    /// Print the current TOTP code.
    Totp { id_or_title: String },
    /// Generate a password or passphrase.
    Gen(GenArgs),
    /// Export all items as plaintext CSV. An interrupted export can leave a partial hidden
    /// file beside the output; the next export removes it.
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        yes: bool,
        /// Overwrite --out if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Manage item attachments.
    Attach {
        #[command(subcommand)]
        cmd: AttachCmd,
    },
    /// Import items.
    Import {
        #[arg(long)]
        format: String,
        #[arg(long = "in")]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum AttachCmd {
    /// Encrypt a file and attach it to an item.
    Add { item: String, path: PathBuf },
    /// List an item's attachments.
    List { item: String },
    /// Decrypt an attachment into a new file (mode 0600).
    Get {
        item: String,
        attachment_id: Uuid,
        out: PathBuf,
    },
    /// Remove an attachment from an item.
    Rm { item: String, attachment_id: Uuid },
}

#[derive(Args)]
struct AddArgs {
    /// Starting template: login, note, card or identity. Adds the matching tag.
    #[arg(long, default_value = "login", value_parser = ["login", "note", "card", "identity"])]
    template: String,
    #[arg(long)]
    title: String,
    #[arg(long)]
    username: Option<String>,
    /// Prompt for the item password (or read VAULT_ITEM_PASSWORD when --password-env is used).
    #[arg(long)]
    password_field: bool,
    #[arg(long)]
    url: Option<String>,
    #[arg(long)]
    notes: Option<String>,
    /// Insecure on shared machines (visible in ps/history); prefer --totp-field.
    #[arg(long, conflicts_with = "totp_field")]
    totp: Option<String>,
    /// Prompt for the TOTP URI (or read VAULT_ITEM_TOTP when --password-env is used).
    #[arg(long)]
    totp_field: bool,
    #[arg(long = "tag")]
    tags: Vec<String>,
}

#[derive(Args)]
struct EditArgs {
    /// Item id or title.
    id_or_title: String,
    #[arg(long)]
    title: Option<String>,
    #[arg(long, conflicts_with = "unfavorite")]
    favorite: bool,
    #[arg(long)]
    unfavorite: bool,
    /// Add a tag (repeatable).
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Remove a tag (repeatable).
    #[arg(long = "untag")]
    untags: Vec<String>,
    /// auto, symbol:<Lucide identifier, e.g. KeyRound or key-round>[:#RRGGBB] or letter:#RRGGBB.
    #[arg(long)]
    icon: Option<String>,
    /// Set a field value: <field-id-or-name>=<value> (repeatable). A new name creates a text
    /// field; a name shared by several fields is refused, use the id (`vault get --ids`).
    #[arg(long = "set", value_name = "FIELD=VALUE")]
    sets: Vec<String>,
    /// Like --set, but the value is read from the environment variable: <field>=<ENVVAR>. A new
    /// field is created as a password field.
    #[arg(long = "set-env", value_name = "FIELD=ENVVAR")]
    set_envs: Vec<String>,
    /// Add a field: <kind>:<name>[=<value>]; kinds text, password, url, notes, email, section.
    #[arg(long = "add", value_name = "KIND:NAME[=VALUE]")]
    adds: Vec<String>,
    /// Remove the field with this id (repeatable).
    #[arg(long = "rm-field", value_name = "FIELD_ID")]
    rm_fields: Vec<Uuid>,
}

#[derive(Args)]
struct GenArgs {
    #[arg(long, default_value_t = 20)]
    length: usize,
    #[arg(long)]
    no_symbols: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    no_upper: bool,
    #[arg(long)]
    passphrase: bool,
    #[arg(long, default_value_t = 4, requires = "passphrase")]
    words: usize,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn device_id() -> Result<Uuid> {
    vault_macos::try_device_id().context("resolving device id")
}

/// Environment variable that replaces the backups root (tests and scripts).
const BACKUPS_DIR_VAR: &str = "VAULT_BACKUPS_DIR";

/// Where snapshots and unsaved-edit copies go: `VAULT_BACKUPS_DIR`, else the same folder the
/// app uses, `<Application Support>/dev.vault.app/backups`. `None` (no `HOME`) means no backups.
fn backups_root() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os(BACKUPS_DIR_VAR).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(v));
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join("Library/Application Support")
            .join(vault_macos::BUNDLE_ID)
            .join("backups"),
    )
}

/// Create a new file readable only by the owner, with every ACL entry (including inherited
/// ones) removed before the caller writes anything; fails if it already exists. If the ACL
/// cannot be stripped the just-created file is removed and nothing is written (security
/// scan 2026-12-05 findings 40, 81).
fn create_private(path: &Path) -> Result<fs::File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    if let Err(e) = vault_macos::strip_acl(&f) {
        drop(f);
        let _ = fs::remove_file(path);
        bail!("could not secure the output file: {e}");
    }
    Ok(f)
}

/// Age after which a leftover export temp counts as abandoned.
const STALE_TEMP_AGE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// True for exactly `.vault-export-<8 lowercase hex>.tmp`, the export temp of this CLI and of
/// the app. Nothing else ever matches.
fn is_export_temp_name(name: &str) -> bool {
    name.strip_prefix(".vault-export-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|hex| {
            hex.len() == 8 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// True for exactly `.vault-attach-<16 lowercase hex>.tmp`, the temp of `attach get`.
fn is_attach_temp_name(name: &str) -> bool {
    name.strip_prefix(".vault-attach-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|hex| {
            hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Remove abandoned export and `attach get` temps from `dir` (security review 2026-11-28 I-20): regular files
/// (lstat, so a symlink is never followed or removed) named like [`is_export_temp_name`] or [`is_attach_temp_name`],
/// owned by `uid`, last modified at least [`STALE_TEMP_AGE`] ago. Does not recurse; every
/// error is ignored, the sweep is best effort.
fn sweep_stale_export_temps(dir: &Path, uid: u32) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|n| is_export_temp_name(n) || is_attach_temp_name(n))
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .is_some_and(|age| age >= STALE_TEMP_AGE);
        if meta.file_type().is_file() && meta.uid() == uid && stale {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Create the hidden 0600 export temp in `dir`, exclusively.
fn create_export_temp(dir: &Path) -> Result<(PathBuf, fs::File)> {
    let mut last = None;
    for _ in 0..8 {
        let hex = vault_core::Uuid::new_v4().simple().to_string();
        let tmp = dir.join(format!(".vault-export-{}.tmp", &hex[..8]));
        match create_private(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one attempt"))
}

fn exists_error(out: &Path) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::from_raw_os_error(17))
        .context(format!("creating {}", out.display()))
        .context("use --force to overwrite an existing file")
}

/// Write `bytes` to `out` through a hidden temp in the same directory (security review
/// 2026-11-28 I-20): a kill leaves at most `.vault-export-<hex>.tmp`, which the next export
/// sweeps, never a partial `out`. With `force` the temp is renamed over `out` (a symlink is
/// refused); without it `out` must not exist, checked before anything is written and again
/// by the no-replace publish.
fn write_export(out: &Path, bytes: &[u8], force: bool) -> Result<()> {
    match fs::symlink_metadata(out) {
        Ok(meta) if force && meta.file_type().is_symlink() => {
            bail!("refusing to overwrite a symlink: {}", out.display());
        }
        Ok(_) if !force => return Err(exists_error(out)),
        _ => {}
    }
    stage_and_publish(out, bytes, force)
}

fn stage_and_publish(out: &Path, bytes: &[u8], force: bool) -> Result<()> {
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    out.file_name().context("output path has no file name")?;
    let (tmp, mut f) = create_export_temp(dir)?;
    // The current uid is that of the file this process just created (no libc, no `unsafe`).
    if let Ok(meta) = f.metadata() {
        sweep_stale_export_temps(dir, meta.uid());
    }
    let result = f
        .write_all(bytes)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("writing {}", tmp.display()))
        .and_then(|()| publish(&tmp, out, bytes, force));
    drop(f);
    // After a rename the temp is gone already; this is a no-op then.
    let _ = fs::remove_file(&tmp);
    if result.is_ok()
        && let Some(dir) = out.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(d) = fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
    result
}

fn publish(tmp: &Path, out: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if force {
        return fs::rename(tmp, out).with_context(|| format!("replacing {}", out.display()));
    }
    match fs::hard_link(tmp, out) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(exists_error(out)),
        // Volume without hard links: the previous exclusive create and copy.
        Err(_) => write_new_private(out, &mut &bytes[..]),
    }
}

/// Largest CSV file `import` reads: 64 MiB, the same cap vault-sync puts on a vault file.
const MAX_IMPORT_FILE_SIZE: u64 = 64 * 1024 * 1024;

/// `vault_sync::read_capped` (refuses non-regular files and anything over `cap` before
/// allocating; follows symlinks, fine for a path the user typed), with the bytes wiped on
/// drop and the too-large error worded like the app's.
fn read_capped(path: &Path, cap: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
    match vault_sync::read_capped(path, cap) {
        Ok(bytes) => Ok(Zeroizing::new(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::FileTooLarge => Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("file is larger than the {} MiB limit", cap / (1024 * 1024)),
        )),
        Err(e) => Err(e),
    }
}

/// Escape characters that could act on a terminal when multi-line vault content (a revealed
/// value, notes) is printed. every control, format, line-separator and paragraph-separator
/// character becomes `\u{XXXX}`; tab becomes a single space and line feed is kept.
fn sanitize_for_terminal(s: &str) -> String {
    sanitize(s, true, false)
}

/// [`sanitize_for_terminal`] for revealed notes: reversible, so a backslash prints as `\\`
/// and a tab as `\t` (every other escape starts with a backslash, so the output is
/// unambiguous). Line feed is kept.
fn sanitize_revealed_multiline(s: &str) -> String {
    sanitize(s, true, true)
}

/// [`sanitize_line`] for revealed values: reversible like [`sanitize_revealed_multiline`].
fn sanitize_revealed_line(s: &str) -> String {
    sanitize(s, false, true)
}

/// [`sanitize_for_terminal`] for text that must stay on one physical line (titles, names,
/// paths, sync events, errors): line feed and carriage return become a visible `\n` / `\r`,
/// so a crafted name cannot forge extra output lines.
fn sanitize_line(s: &str) -> String {
    sanitize(s, false, false)
}

/// `reversible` (revealed values only) doubles backslashes and writes tab as `\t`, so the
/// printed text maps back to exactly one value; otherwise tab becomes a space.
fn sanitize(s: &str, keep_newlines: bool, reversible: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' if reversible => out.push_str("\\\\"),
            '\t' if reversible => out.push_str("\\t"),
            '\t' => out.push(' '),
            '\n' if keep_newlines => out.push('\n'),
            '\n' => out.push_str("\\n"),
            '\r' if !keep_newlines => out.push_str("\\r"),
            c if escape_table::needs_escape(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            _ => out.push(c),
        }
    }
    out
}

/// First non-section field whose name matches `name` in ASCII case. Sections are headings,
/// never data, so a crafted section name must not shadow or stand in for a real field.
fn named_field<'a>(item: &'a Item, name: &str) -> Option<&'a Field> {
    item.fields
        .iter()
        .find(|f| f.kind != FieldKind::Section && f.name.eq_ignore_ascii_case(name))
}

/// The field the `totp` command reads: one named "totp", else the first of kind Totp.
fn totp_field(item: &Item) -> Option<&Field> {
    named_field(item, "totp").or_else(|| item.fields.iter().find(|f| f.kind == FieldKind::Totp))
}

/// The username shown in the `list` column: a non-sensitive field named "username" in any ASCII case.
fn list_username(item: &Item) -> Option<String> {
    named_field(item, "username")
        .filter(|f| !f.kind.is_sensitive())
        .map(|f| sanitize_line(f.value.expose_secret()))
        .filter(|u| !u.is_empty())
}

/// Unix milliseconds as `YYYY-MM-DD HH:MM:SS UTC` (Hinnant's civil-from-days; no dependency).
/// Every `u64` input is representable, so nothing can overflow.
fn format_utc(millis: u64) -> String {
    let secs = millis / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The trailing `get` lines: `Created:` (when known) above `Modified:`.
fn stamp_lines(item: &Item) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(c) = item.created_at {
        lines.push(format!("Created: {}", format_utc(c)));
    }
    lines.push(format!("Modified: {}", format_utc(item.modified_at)));
    lines
}

/// One `get` output line for a field. A section is a bare uppercased heading with no value.
/// An empty name keeps the `name: value` shape (`: value`), so a value can never pass for a
/// heading or another labelled line. With `show_id`, the field id trails.
fn field_line(item: &Item, f: &Field, reveal: bool, show_id: bool) -> String {
    let mut line = if f.kind == FieldKind::Section {
        sanitize_line(&f.name.to_uppercase())
    } else {
        format!(
            "{}: {}",
            sanitize_line(&f.name),
            display_value(item, f, reveal)
        )
    };
    if show_id {
        line.push_str(&format!("  (id {})", f.id));
    }
    line
}

/// What `vault sync` prints for the events it drained. Every line is terminal-safe: conflict
/// copy names come from other devices and providers.
struct SyncReport {
    lines: Vec<String>,
    problems: Vec<String>,
    absorbed: usize,
}

/// `vault sync` when a conflict copy was left unremembered at a cap (review 2026-12-22 W3).
const OVER_CAP_LINE: &str =
    "too many vault copies beside this one to track in one run; some were not looked at";

/// What `vault sync` says about a conflicted copy left in place as a key offer (owner decision
/// 2026-12-22 on review W-b; security review 2026-12-23 M-13: every copy under another key is
/// offered). `replaces_key`: the copy's merge would replace this vault's key
/// (`SyncedVault::key_offers_replacing_key`); otherwise its header loses, and accepting it
/// merges changes made under another key while the vault keeps its own. The name comes from
/// another device, so it is made terminal-safe.
fn key_offer_line(path: &std::path::Path, replaces_key: bool) -> String {
    let shown = sanitize_line(&path.display().to_string());
    if replaces_key {
        format!(
            "conflict copy {shown} holds another vault key that would replace this vault's key; left in place. To take its key, run `vault sync --accept-key`"
        )
    } else {
        format!(
            "conflict copy {shown} holds changes made under another, losing vault key; left in place, this vault keeps its key. To merge it, run `vault sync --accept-key`"
        )
    }
}

fn sync_report(events: impl Iterator<Item = vault_sync::SyncEvent>) -> SyncReport {
    use vault_sync::SyncEvent;
    let mut r = SyncReport {
        lines: Vec::new(),
        problems: Vec::new(),
        absorbed: 0,
    };
    // Packages reported waiting for blobs (I-48), in order; one absorbed later in the same
    // run converged, so it is no problem (review of the 2026-12-23 fixes, D).
    let mut waiting: Vec<std::path::PathBuf> = Vec::new();
    for ev in events {
        match ev {
            SyncEvent::ConflictAbsorbed { path: p, .. } => {
                waiting.retain(|w| *w != p);
                r.absorbed += 1;
                r.lines.push(format!(
                    "absorbed conflict copy -> {}",
                    sanitize_line(&p.display().to_string())
                ));
            }
            SyncEvent::Merged(vault_sync::MergeEvent { report: m, .. }) => r.lines.push(format!(
                "merged: {} added, {} updated, {} deleted, {} unchanged{}",
                m.added,
                m.updated,
                m.deleted,
                m.unchanged,
                if m.header_updated {
                    ", header updated"
                } else {
                    ""
                }
            )),
            SyncEvent::ForeignVault => r
                .lines
                .push("note: a different vault sits next to this one; left alone".to_owned()),
            // 03 §6 (review W-b): worth a line, the vault now saves under another key. Since
            // 2026-12-22 only `--accept-key` leads here.
            SyncEvent::KeyChangedByConflictCopy => r.lines.push(
                "note: this vault's key was taken from a merged conflict copy (--accept-key)"
                    .to_owned(),
            ),
            // Judged after the run from `key_offers()` (an accepted offer is no problem).
            SyncEvent::KeyOfferedByConflictCopy(_) => {}
            SyncEvent::Error(m) | SyncEvent::BackupFailed { message: m, .. } => {
                r.problems.push(sanitize_line(&format!("error: {m}")))
            }
            SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk => r
                .problems
                .push("the vault on disk no longer opens with this key".to_owned()),
            SyncEvent::SaveBlocked(b) => r.problems.push(save_blocked_line(&b)),
            SyncEvent::CloudUnavailable => r
                .problems
                .push("cloud copy not downloaded in time".to_owned()),
            SyncEvent::UnreadableConflict(p) => r.problems.push(format!(
                "unreadable conflict copy: {}",
                sanitize_line(&p.display().to_string())
            )),
            // Security review 2026-12-23 I-48: merged and saved, but the package stays until
            // the blobs its items reference arrive; not converged until it is absorbed.
            SyncEvent::WaitingForBlobs { path: p, .. } if !waiting.contains(&p) => waiting.push(p),
            _ => {}
        }
    }
    for p in waiting {
        r.problems.push(format!(
            "conflict copy {} merged; kept until the attachment files it references arrive",
            sanitize_line(&p.display().to_string())
        ));
    }
    r
}

/// What `get` prints for a field: secrets are masked unless `reveal` is set.
fn display_value(item: &Item, f: &Field, reveal: bool) -> String {
    let raw = f.value.expose_secret();
    // Only notes are multi-line; any other value with a line break would forge a line. Notes
    // continuation lines are indented by two spaces so they cannot pass for a `label: value`
    // line (a script reading `vault get` output keys on the line start).
    // Revealed output escapes reversibly (backslash and tab included); unrevealed plain
    // values keep the lossy tab-to-space form.
    let shown = |raw: &str| match (f.kind == FieldKind::Notes, reveal) {
        (true, false) => sanitize_for_terminal(raw).replace('\n', "\n  "),
        (true, true) => sanitize_revealed_multiline(raw).replace('\n', "\n  "),
        (false, false) => sanitize_line(raw),
        (false, true) => sanitize_revealed_line(raw),
    };
    if reveal {
        return shown(raw);
    }
    if item.is_card_number(f) {
        // The last four are shown only when they are all ASCII digits (an imported value can
        // carry anything); they still pass through the line sanitiser like every other output.
        let mut last4: Vec<char> = raw
            .chars()
            .rev()
            .filter(|c| !c.is_whitespace())
            .take(4)
            .collect();
        last4.reverse();
        if last4.len() == 4 && last4.iter().all(char::is_ascii_digit) {
            let last4 = sanitize_line(&last4.iter().collect::<String>());
            return format!(
                "\u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} {last4}"
            );
        }
        return "********".to_owned();
    }
    match f.kind {
        _ if f.kind.is_sensitive() => "********".to_owned(),
        _ => shown(raw),
    }
}

fn read_secret(prompt: &str) -> Result<SecretString> {
    Ok(SecretString::new(rpassword::prompt_password(prompt)?))
}

fn env_secret(var: &str) -> Result<SecretString> {
    match std::env::var(var) {
        Ok(v) => Ok(SecretString::new(v)),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("environment variable {var} is not valid UTF-8")
        }
        Err(std::env::VarError::NotPresent) => bail!("environment variable {var} is not set"),
    }
}

fn master_password(cli: &Cli, confirm: bool) -> Result<SecretString> {
    if let Some(var) = &cli.password_env {
        return env_secret(var);
    }
    let pw = read_secret("Master password: ")?;
    if confirm {
        let again = read_secret("Repeat master password: ")?;
        if pw.expose_secret() != again.expose_secret() {
            bail!("passwords do not match");
        }
    }
    Ok(pw)
}

fn vault_path(cli: &Cli) -> Result<PathBuf> {
    cli.vault
        .clone()
        .context("no vault path: pass --vault or set VAULT_FILE")
}

fn find_item(vault: &UnlockedVault, key: &str) -> Result<Uuid> {
    // A full UUID (any form the parser accepts) is only ever an id: it never falls through to
    // a title or prefix lookup, so an item titled with a deleted item's UUID is not reached.
    if let Ok(id) = key.parse::<Uuid>() {
        return match vault.get(id) {
            Some(i) if !i.is_deleted() => Ok(id),
            Some(_) => bail!("item {id} is deleted"),
            None => bail!("no item matches \"{}\"", sanitize_line(key)),
        };
    }
    let lower = key.to_lowercase();
    let by_title: Vec<&Item> = vault
        .items()
        .filter(|i| i.title.to_lowercase() == lower)
        .collect();
    // An id prefix: at least 8 hex characters (hyphens do not count), what `list` prints.
    let hex_shaped = lower.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && lower.bytes().filter(u8::is_ascii_hexdigit).count() >= 8;
    let prefix_matches = |i: &&Item| {
        if lower.contains('-') {
            i.id.to_string().starts_with(&lower)
        } else {
            i.id.simple().to_string().starts_with(&lower)
        }
    };
    let by_prefix: Vec<&Item> = if hex_shaped {
        vault.items().filter(prefix_matches).collect()
    } else {
        Vec::new()
    };
    // Title and prefix lookups only see live items. A valid id prefix of a DELETED item must
    // not silently resolve to some other live item (one titled with that prefix): it is
    // ambiguous, or "deleted" when nothing live matches. Ids only, never deleted titles.
    let deleted_prefix: Vec<&Item> = if hex_shaped {
        vault
            .items_including_deleted()
            .filter(|i| i.is_deleted())
            .filter(prefix_matches)
            .collect()
    } else {
        Vec::new()
    };
    if !deleted_prefix.is_empty() {
        let shown = sanitize_line(key);
        if by_title.is_empty() && by_prefix.is_empty() && deleted_prefix.len() == 1 {
            bail!("item {} is deleted", deleted_prefix[0].id);
        }
        let mut cands: Vec<String> = by_title
            .iter()
            .chain(by_prefix.iter())
            .map(|i| i.id.to_string())
            .collect();
        cands.sort();
        cands.dedup();
        cands.extend(deleted_prefix.iter().map(|i| format!("{} (deleted)", i.id)));
        bail!(
            "ambiguous \"{shown}\": it also matches a deleted item's id; candidates:\n{}",
            cands.join("\n")
        );
    }
    let ids = |items: &[&Item]| {
        items
            .iter()
            .map(|i| i.id.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let shown = sanitize_line(key);
    match (by_title.as_slice(), by_prefix.as_slice()) {
        ([t], [p]) if t.id == p.id => Ok(t.id),
        ([], []) => bail!("no item matches \"{shown}\""),
        ([one], []) | ([], [one]) => Ok(one.id),
        (t, []) => bail!("ambiguous title \"{shown}\"; candidates:\n{}", ids(t)),
        ([], p) => bail!("ambiguous id prefix \"{shown}\"; candidates:\n{}", ids(p)),
        _ => bail!(
            "ambiguous: \"{shown}\" matches both a title and an id prefix; pass the full UUID"
        ),
    }
}

/// The `vault sync` problem line for a refused save. An older label gets words; the others
/// keep their variant name.
fn save_blocked_line(b: &SaveBlocked) -> String {
    match b {
        SaveBlocked::OlderVersion(v) => {
            format!(
                "save blocked: {}; not overwriting it",
                older_format_message(*v)
            )
        }
        b => sanitize_line(&format!("save blocked: {b:?}")),
    }
}

/// The line for a vault file labelled with a previous format version this build no longer
/// reads (package 6). Says what the file's unauthenticated label claims.
fn older_format_message(v: u16) -> String {
    let min = vault_core::format::MIN_FORMAT_VERSION;
    let reads = if min == FORMAT_VERSION {
        format!("version {FORMAT_VERSION}")
    } else {
        format!("versions {min} to {FORMAT_VERSION}")
    };
    format!(
        "this vault uses format version {v}, which is no longer supported (this build reads {reads})"
    )
}

/// The label of a vault file refused as an older format, if `e` is that refusal (through
/// `sync_err` or a `SyncError` passed on as it is).
fn older_format_of(e: &anyhow::Error) -> Option<u16> {
    let v = match (
        e.downcast_ref::<VaultError>(),
        e.downcast_ref::<SyncError>(),
    ) {
        (Some(VaultError::UnsupportedVersion(v)), _)
        | (_, Some(SyncError::Vault(VaultError::UnsupportedVersion(v)))) => *v,
        _ => return None,
    };
    vault_sync::is_older_format(v).then_some(v)
}

fn sync_err(e: SyncError) -> anyhow::Error {
    match e {
        SyncError::Vault(v) => v.into(),
        other => other.into(),
    }
}

/// The package opened and still locked, with this device's backups folder. Every command
/// that opens an existing vault calls this BEFORE it asks for the master password: the open
/// reads the file's format label and refuses another version (older or newer) with the text
/// `main` prints for it, so no password is asked for a file this build cannot open.
fn open_locked(path: &Path) -> Result<SyncedVault> {
    let mut sv = SyncedVault::open(path, device_id()?, Arc::new(NoopHooks)).map_err(sync_err)?;
    sv.set_backups_dir(backups_root());
    Ok(sv)
}

/// The password unlock of every command, with the KDF floor warning.
fn unlock_synced(sv: &mut SyncedVault, password: &SecretString) -> Result<()> {
    sv.unlock(password).map_err(sync_err)?;
    if sv
        .vault()
        .is_some_and(|v| v.header().kdf.below_recommended())
    {
        // Not `eprintln!`: a closed stderr must not end the command (an export would be lost).
        let _ = writeln!(std::io::stderr(), "{KDF_FLOOR_WARNING}");
    }
    Ok(())
}

/// Printed after a successful unlock of a vault whose KDF costs are under
/// [`KdfParams::below_recommended`]'s floor (security review 2026-11-26 L-20).
const KDF_FLOOR_WARNING: &str = "warning: this vault's encryption settings are below the recommended minimum; re-calibrate them in the Vault app (Settings ▸ Security) or re-create the vault";

/// Environment variable that unlocks `init --kdf-test-params` (L-20).
const DEV_KDF_VAR: &str = "VAULT_DEV_KDF";

/// Save, then print each [`vault_sync::SyncEvent::Error`] or
/// [`vault_sync::SyncEvent::BackupFailed`] the save raised (a failed snapshot:
/// symlinked `backups/`, full disk, oversized backup) to stderr as one sanitised
/// `warning: …` line. The warnings do not change the exit code; only a failed save does.
/// `sync` reports its own events and does not use this.
fn save_and_warn(sv: &mut SyncedVault) -> Result<()> {
    let rx = sv.subscribe();
    let saved = sv.save().map_err(sync_err);
    for line in sync_warnings(rx.try_iter()) {
        eprintln!("{line}");
    }
    saved
}

/// The `warning: …` lines for the errors among `events`, each kept to one line.
fn sync_warnings(events: impl Iterator<Item = vault_sync::SyncEvent>) -> Vec<String> {
    events
        .filter_map(|ev| match ev {
            vault_sync::SyncEvent::Error(m)
            | vault_sync::SyncEvent::BackupFailed { message: m, .. } => {
                Some(sanitize_line(&format!("warning: {m}")))
            }
            _ => None,
        })
        .collect()
}

/// Open (label checked first, see [`open_locked`]), ask for the master password, unlock.
fn open_cli(cli: &Cli) -> Result<SyncedVault> {
    let path = vault_path(cli)?;
    let mut sv = open_locked(&path)?;
    unlock_synced(&mut sv, &master_password(cli, false)?)?;
    Ok(sv)
}

fn synced_item(sv: &SyncedVault, key: &str) -> Result<Uuid> {
    find_item(sv.vault().context("vault is locked")?, key)
}

fn state_str(s: AttachmentState) -> &'static str {
    match s {
        AttachmentState::Present => "present",
        AttachmentState::NotDownloaded => "not-downloaded",
        AttachmentState::Missing => "missing",
    }
}

/// The attachment id that holds the item's custom image icon, if the icon is of kind `image`
/// and its value is a UUID. Such an attachment is an implementation detail and stays hidden.
fn icon_attachment_id(item: &Item) -> Option<Uuid> {
    let icon = item.icon.as_ref()?;
    if icon.kind != "image" {
        return None;
    }
    Uuid::parse_str(&icon.value).ok()
}

/// Text after `Icon: ` in `get` output (unsanitized).
fn icon_summary(item: &Item, icon: &ItemIcon) -> String {
    let color = icon.color.as_deref();
    match icon.kind.as_str() {
        "symbol" => match color {
            Some(c) => format!("symbol {} {c}", icon.value),
            None => format!("symbol {}", icon.value),
        },
        "letter" => match color {
            Some(c) => format!("letter {c}"),
            None => "letter".to_owned(),
        },
        "logo" => format!("logo {}", icon.value),
        "image" => match icon_attachment_id(item)
            .and_then(|id| item.attachments.iter().find(|a| a.id == id))
        {
            Some(a) => format!("image ({} bytes)", a.size),
            None => "image (blob missing)".to_owned(),
        },
        other => format!("{other} (unknown)"),
    }
}

/// Drop attachment `id` from `item`. When it is the item's icon image, also clear `item.icon`
/// so no dangling reference is written. Returns whether the icon was cleared.
fn remove_attachment_and_icon(
    v: &mut UnlockedVault,
    item: Uuid,
    id: Uuid,
    now: u64,
) -> Result<bool, VaultError> {
    let clears_icon = v
        .get(item)
        .is_some_and(|it| icon_attachment_id(it) == Some(id));
    v.remove_attachment_ref(item, id, now)?;
    if clears_icon {
        v.update(item, now, |it| it.icon = None)?;
    }
    Ok(clears_icon)
}

fn attach_get(sv: &SyncedVault, item: Uuid, id: Uuid, out: &Path) -> Result<()> {
    let known = sv
        .vault()
        .and_then(|v| v.get(item))
        .is_some_and(|it| it.attachments.iter().any(|a| a.id == id));
    if !known {
        bail!("attachment not found: {id}");
    }
    write_new_private_verified(out, || sv.open_attachment(item, id).map_err(sync_err))
}

/// Mark a finished download as one (macOS quarantine). The only place the real call is made:
/// under `cfg(test)` it records the path and returns the injected result; in a debug build the
/// environment variable [`SKIP_QUARANTINE_VAR`] skips it, so the test suites that run the real
/// binary never write into the user's LaunchServices database. Release builds ignore the variable.
fn mark_downloaded(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    let result = quarantine_probe::call(path);
    #[cfg(all(not(test), debug_assertions))]
    let result = if std::env::var_os(SKIP_QUARANTINE_VAR).is_some() {
        Ok(())
    } else {
        vault_macos::mark_quarantined(path)
    };
    #[cfg(all(not(test), not(debug_assertions)))]
    let result = vault_macos::mark_quarantined(path);
    result
}

/// Debug builds only: when set (any value), `attach get` does not call the quarantine API.
#[cfg(all(not(test), debug_assertions))]
const SKIP_QUARANTINE_VAR: &str = "VAULT_CLI_SKIP_QUARANTINE_MARK";

#[cfg(test)]
mod quarantine_probe {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        /// Paths the code under test asked to mark, with whether the file held bytes then.
        pub static CALLS: RefCell<Vec<(PathBuf, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
        pub static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        /// Directory listing (names) seen at each mark call.
        pub static LISTINGS: RefCell<Vec<Vec<String>>> = const { RefCell::new(Vec::new()) };
        pub static RESULT: RefCell<Option<std::io::ErrorKind>> = const { RefCell::new(None) };
    }

    pub fn call(path: &Path) -> std::io::Result<()> {
        let content = std::fs::read(path).unwrap_or_default();
        let mut names: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        LISTINGS.with(|l| l.borrow_mut().push(names));
        CALLS.with(|c| c.borrow_mut().push((path.to_owned(), content)));
        match RESULT.with(|r| *r.borrow()) {
            Some(kind) => Err(std::io::Error::from(kind)),
            None => Ok(()),
        }
    }
}

/// One stderr line for a failed mark; nothing for success or `Unsupported` (no such API here).
fn quarantine_warning(out: &Path, result: &std::io::Result<()>) -> Option<String> {
    match result {
        Err(e) if e.kind() != std::io::ErrorKind::Unsupported => {
            let name = out.file_name().map_or_else(
                || out.to_string_lossy().into_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            Some(format!(
                "warning: could not mark {} as downloaded: {}",
                sanitize_line(&name),
                e.kind()
            ))
        }
        _ => None,
    }
}

/// `mark_downloaded` plus its warning line; `warned` makes it at most one line per download.
fn mark_and_warn(file: &Path, out: &Path, warned: &std::cell::Cell<bool>) {
    if let Some(w) = quarantine_warning(out, &mark_downloaded(file))
        && !warned.replace(true)
    {
        emit_warning(&w);
    }
}

fn emit_warning(line: &str) {
    #[cfg(test)]
    quarantine_probe::WARNINGS.with(|w| w.borrow_mut().push(line.to_owned()));
    #[cfg(not(test))]
    eprintln!("{line}");
}

/// `hard_link` errors that mean the volume has no hard links (not a permission or a missing
/// folder): EPERM, ENOTSUP / EOPNOTSUPP, or `ErrorKind::Unsupported`.
fn link_unsupported(e: &std::io::Error) -> bool {
    #[cfg(target_os = "macos")]
    const UNSUPPORTED: [i32; 2] = [45, 102]; // ENOTSUP, EOPNOTSUPP
    #[cfg(not(target_os = "macos"))]
    const UNSUPPORTED: [i32; 1] = [95]; // EOPNOTSUPP (= ENOTSUP)
    const EPERM: i32 = 1;
    e.kind() == std::io::ErrorKind::Unsupported
        || e.raw_os_error()
            .is_some_and(|c| c == EPERM || UNSUPPORTED.contains(&c))
}

fn fsync_parent(out: &Path) {
    if let Some(dir) = out.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(d) = fs::File::open(dir)
    {
        let _ = d.sync_all();
    }
}

/// Copy the reader from `open_reader` (which authenticates as it is read) into a hidden 0600
/// temp beside `out`, fsync it, mark it as downloaded, and only then publish it under `out`
/// without replacing anything. An existing `out` is refused (lstat) before the reader is
/// opened or any temp is made; the no-replace publish stays the real guard. The target name
/// never holds partial or unauthenticated plaintext; on any error the temp is removed and
/// `out` is untouched (security scan 2026-12-05 finding 59).
fn write_new_private_verified<R: std::io::Read>(
    out: &Path,
    open_reader: impl FnOnce() -> Result<R>,
) -> Result<()> {
    publish_verified(out, open_reader, |a, b| fs::hard_link(a, b))
}

/// [`write_new_private_verified`] with the link step injectable (tests).
fn publish_verified<R: std::io::Read>(
    out: &Path,
    open_reader: impl FnOnce() -> Result<R>,
    link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
) -> Result<()> {
    use std::io::{Seek as _, SeekFrom};
    let exists = || {
        anyhow::Error::new(std::io::Error::from_raw_os_error(17))
            .context(format!("creating {}", out.display()))
    };
    if fs::symlink_metadata(out).is_ok() {
        return Err(exists());
    }
    let mut reader = open_reader()?;
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut last = None;
    let mut temp = None;
    for _ in 0..8 {
        let hex = vault_core::Uuid::new_v4().simple().to_string();
        let tmp = dir.join(format!(".vault-attach-{}.tmp", &hex[..16]));
        match create_private(&tmp) {
            Ok(f) => {
                temp = Some((tmp, f));
                break;
            }
            Err(e) => {
                let collision = e
                    .root_cause()
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists);
                last = Some(e);
                if !collision {
                    break;
                }
            }
        }
    }
    let Some((tmp, mut f)) = temp else {
        // Name the target the user typed, not the hidden temp.
        let e = last.expect("at least one attempt");
        return Err(anyhow::anyhow!(
            "creating {}: {}",
            out.display(),
            e.root_cause()
        ));
    };
    if let Ok(meta) = f.metadata() {
        sweep_stale_export_temps(dir, meta.uid());
    }
    let warned = std::cell::Cell::new(false);
    let result = std::io::copy(&mut reader, &mut f)
        .map(drop)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("writing {}", out.display()))
        .and_then(|()| {
            // After the last byte and fsync, before the file can be seen under its name.
            mark_and_warn(&tmp, out, &warned);
            match link(&tmp, out) {
                Ok(()) => Ok(()),
                Err(e) if link_unsupported(&e) => {
                    // Volume without hard links: the data is complete and authenticated, so
                    // copy it from the same handle with the exclusive create. The copy is a
                    // new file: marked while still empty, before any byte is in it.
                    f.seek(SeekFrom::Start(0))
                        .with_context(|| format!("reading {}", tmp.display()))?;
                    write_new_private_with(out, &mut f, |p| mark_and_warn(p, out, &warned))
                }
                Err(e) => Err(anyhow::Error::new(e).context(format!("creating {}", out.display()))),
            }
        });
    drop(f);
    let _ = fs::remove_file(&tmp);
    if result.is_ok() {
        fsync_parent(out);
    }
    result
}

/// Create `out` exclusively (0600), copy `reader` into it and fsync; on any failure after the
/// create the partial file is removed. Used by `attach get` and `export` without `--force`
/// (security review 2026-11-26 L-25).
fn write_new_private(out: &Path, reader: &mut impl std::io::Read) -> Result<()> {
    write_new_private_with(out, reader, |_| {})
}

/// [`write_new_private`] with a hook run on the new, still empty file before any byte is copied.
fn write_new_private_with(
    out: &Path,
    reader: &mut impl std::io::Read,
    after_create: impl FnOnce(&Path),
) -> Result<()> {
    let mut f = create_private(out)?;
    after_create(out);
    let result = std::io::copy(reader, &mut f)
        .map(drop)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("writing {}", out.display()));
    if result.is_err() {
        drop(f);
        let _ = fs::remove_file(out);
    }
    result
}

fn run_attach(cli: &Cli, cmd: &AttachCmd) -> Result<()> {
    let path = vault_path(cli)?;
    // The label before the password (see `open_locked`).
    let mut sv = open_locked(&path)?;
    let pw = master_password(cli, false)?;
    match cmd {
        AttachCmd::Add { item, path: src } => {
            // One no-follow, non-blocking open; the size comes from this handle.
            let (file, len) = vault_sync::open_user_file(src).map_err(sync_err)?;
            if len > MAX_ATTACHMENT_SIZE {
                bail!("file is larger than 100 MB");
            }
            let name = src
                .file_name()
                .with_context(|| format!("{} has no file name", src.display()))?
                .to_string_lossy()
                .into_owned();
            unlock_synced(&mut sv, &pw)?;
            let item = synced_item(&sv, item)?;
            let id = sv
                .add_attachment(item, &name, file, len, now_millis())
                .map_err(sync_err)?;
            save_and_warn(&mut sv)?;
            println!("{id}");
        }
        AttachCmd::List { item } => {
            unlock_synced(&mut sv, &pw)?;
            let item = synced_item(&sv, item)?;
            let it = sv
                .vault()
                .and_then(|v| v.get(item))
                .context("item vanished")?;
            let hidden = icon_attachment_id(it);
            for a in it.attachments.iter().filter(|a| Some(a.id) != hidden) {
                println!(
                    "{}  {}  {}  {}",
                    a.id,
                    sanitize_line(&a.name),
                    a.size,
                    state_str(sv.attachment_state(a.id))
                );
            }
        }
        AttachCmd::Get {
            item,
            attachment_id,
            out,
        } => {
            unlock_synced(&mut sv, &pw)?;
            let item = synced_item(&sv, item)?;
            attach_get(&sv, item, *attachment_id, out)?;
            println!("wrote {}", out.display());
        }
        AttachCmd::Rm {
            item,
            attachment_id,
        } => {
            unlock_synced(&mut sv, &pw)?;
            let item = synced_item(&sv, item)?;
            let now = now_millis();
            let clears_icon = sv
                .edit(|v| remove_attachment_and_icon(v, item, *attachment_id, now))
                .map_err(sync_err)??;
            save_and_warn(&mut sv)?;
            println!("removed {attachment_id}");
            if clears_icon {
                println!("this was the item's icon image; the icon was cleared");
            }
        }
    }
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    match &cli.command {
        Cmd::Attach { cmd } => run_attach(&cli, cmd)?,
        Cmd::Gen(a) => {
            if a.passphrase {
                if a.words < 1 {
                    bail!("words must be at least 1");
                }
            } else {
                // Lowercase is always on; each other enabled class needs one character.
                let min = 1
                    + usize::from(!a.no_symbols)
                    + usize::from(!a.no_digits)
                    + usize::from(!a.no_upper);
                if a.length < min {
                    bail!("length must be at least {min} for the enabled character classes");
                }
            }
            let secret = if a.passphrase {
                passphrase(&PassphraseSpec {
                    words: a.words,
                    ..PassphraseSpec::default()
                })
            } else {
                password(&PasswordSpec {
                    length: a.length,
                    symbols: !a.no_symbols,
                    digits: !a.no_digits,
                    upper: !a.no_upper,
                    ..PasswordSpec::default()
                })
            };
            println!("{}", secret.expose_secret());
        }
        Cmd::Init {
            kdf_test_params,
            allow_weak,
        } => {
            if *kdf_test_params && std::env::var_os(DEV_KDF_VAR).is_none_or(|v| v != "1") {
                bail!("--kdf-test-params is for tests only and requires {DEV_KDF_VAR}=1");
            }
            let path = vault_path(&cli)?;
            let pw = master_password(&cli, true)?;
            if !*allow_weak {
                let bits = strength_bits(pw.expose_secret());
                if bits < 50.0 {
                    bail!(
                        "master password too weak ({bits:.0} bits, minimum 50). Use a 4-word passphrase, or pass --allow-weak."
                    );
                }
            }
            let kdf = if *kdf_test_params {
                KdfParams::for_tests()
            } else {
                let k = KdfParams::calibrate(Duration::from_millis(500));
                println!(
                    "KDF: m={} KiB, t={}, p={}",
                    k.m_cost_kib, k.t_cost, k.p_cost
                );
                k
            };
            let mut sv = SyncedVault::create(&path, &pw, kdf, device_id()?, Arc::new(NoopHooks))
                .map_err(sync_err)?;
            sv.set_backups_dir(backups_root());
            println!("created {}", path.display());
        }
        Cmd::Add(a) => {
            edit::check_tags(&a.tags)?;
            let path = vault_path(&cli)?;
            // The label before the password (see `open_locked`).
            let mut sv = open_locked(&path)?;
            let pw = master_password(&cli, false)?;
            let item_pw = if a.password_field {
                Some(if cli.password_env.is_some() {
                    env_secret("VAULT_ITEM_PASSWORD")?
                } else {
                    read_secret("Item password: ")?
                })
            } else {
                None
            };
            let totp_uri: Option<SecretString> = if a.totp_field {
                Some(if cli.password_env.is_some() {
                    env_secret("VAULT_ITEM_TOTP")?
                } else {
                    read_secret("TOTP otpauth URI: ")?
                })
            } else {
                a.totp.clone().map(SecretString::new)
            };
            if let Some(uri) = &totp_uri {
                Totp::parse_uri(uri.expose_secret())
                    .map_err(|e| anyhow::anyhow!("invalid totp URI: {e}"))?;
            }
            unlock_synced(&mut sv, &pw)?;
            let now = now_millis();
            let mut item = Item::new(a.title.clone(), sv.device_id(), now);
            item.tags = a.tags.clone();
            if !item
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&a.template))
            {
                item.tags.push(a.template.clone());
            }
            match a.template.as_str() {
                "login" => {
                    if a.username.is_none() {
                        item.fields.push(Field::new(
                            "username",
                            FieldKind::Text,
                            SecretString::new(String::new()),
                            now,
                        ));
                    }
                    if item_pw.is_none() {
                        item.fields.push(Field::new(
                            "password",
                            FieldKind::Password,
                            SecretString::new(String::new()),
                            now,
                        ));
                    }
                }
                "note" if a.notes.is_none() => item.fields.push(Field::new(
                    "notes",
                    FieldKind::Notes,
                    SecretString::new(String::new()),
                    now,
                )),
                _ => {}
            }
            let mut push = |name: &str, kind: FieldKind, v: SecretString| {
                item.fields.push(Field::new(name, kind, v, now));
            };
            if let Some(v) = &a.username {
                push("username", FieldKind::Text, SecretString::new(v.clone()));
            }
            if let Some(v) = item_pw {
                push("password", FieldKind::Password, v);
            }
            if let Some(v) = &a.url {
                push("url", FieldKind::Url, SecretString::new(v.clone()));
            }
            if let Some(v) = &a.notes {
                push("notes", FieldKind::Notes, SecretString::new(v.clone()));
            }
            if let Some(v) = totp_uri {
                push("totp", FieldKind::Totp, v);
            }
            let id = sv
                .edit(|v| v.try_insert(item, now))
                .map_err(sync_err)?
                .context("adding the item")?;
            save_and_warn(&mut sv)?;
            println!("{id}");
        }
        Cmd::Get {
            id_or_title,
            reveal,
            ids,
        } => {
            let sv = open_cli(&cli)?;
            let vault = sv.vault().context("vault is locked")?;
            let item = vault
                .get(find_item(vault, id_or_title)?)
                .context("item vanished")?;
            println!("id:    {}", item.id);
            println!("title: {}", sanitize_line(&item.title));
            println!("tags:  {}", sanitize_line(&item.tags.join(", ")));
            if *ids {
                println!("Device: {}", item.device_id);
            }
            if let Some(icon) = &item.icon {
                println!("Icon: {}", sanitize_line(&icon_summary(item, icon)));
            }
            for f in &item.fields {
                println!("{}", field_line(item, f, *reveal, *ids));
            }
            for line in stamp_lines(item) {
                println!("{line}");
            }
        }
        Cmd::List {
            tag,
            favorites,
            query,
        } => {
            let sv = open_cli(&cli)?;
            let vault = sv.vault().context("vault is locked")?;
            let q = Query {
                text: query.as_deref().unwrap_or(""),
                tag: tag.as_deref(),
                favorites_only: *favorites,
            };
            for item in search(vault, &q) {
                let short = &item.id.simple().to_string()[..8];
                let user = list_username(item);
                let tags = sanitize_line(&item.tags.join(","));
                let title = sanitize_line(&item.title);
                match user {
                    Some(u) => println!("{short}  {title}  {u}  [{tags}]"),
                    None => println!("{short}  {title}  [{tags}]"),
                }
            }
        }
        Cmd::Edit(a) => {
            edit::check_tags(&a.tags)?;
            let mut plan = edit::EditPlan {
                title: a.title.clone(),
                favorite: if a.favorite {
                    Some(true)
                } else if a.unfavorite {
                    Some(false)
                } else {
                    None
                },
                tags_add: a.tags.clone(),
                tags_rm: a.untags.clone(),
                icon: a.icon.as_deref().map(edit::parse_icon).transpose()?,
                rm_fields: a.rm_fields.clone(),
                ..Default::default()
            };
            for s in &a.sets {
                let (t, v) = edit::parse_target(s)?;
                plan.sets.push((t, SecretString::new(v)));
            }
            for s in &a.set_envs {
                let (key, var) = s
                    .split_once('=')
                    .context("--set-env expects <field>=<ENVVAR>")?;
                plan.secret_sets
                    .push((edit::parse_field_ref(key)?, env_secret(var)?));
            }
            for s in &a.adds {
                plan.adds.push(edit::parse_add(s)?);
            }
            if plan.is_empty() {
                bail!("nothing to edit: pass at least one edit flag");
            }
            let path = vault_path(&cli)?;
            // The label before the password (see `open_locked`).
            let mut sv = open_locked(&path)?;
            let pw = master_password(&cli, false)?;
            unlock_synced(&mut sv, &pw)?;
            let item = synced_item(&sv, &a.id_or_title)?;
            let warnings = sv
                .vault()
                .and_then(|v| v.get(item))
                .map(|it| edit::visible_secret_warnings(it, &plan))
                .unwrap_or_default();
            sv.edit(|v| edit::apply(v, item, &plan, now_millis()))
                .map_err(sync_err)??;
            save_and_warn(&mut sv)?;
            for w in warnings {
                eprintln!("{w}");
            }
            println!("updated {item}");
        }
        Cmd::Sync { accept_key } => {
            let accept_key = *accept_key;
            let path = vault_path(&cli)?;
            // The label before the password (see `open_locked`).
            // Watching starts while locked, and the unlock comes after the copies are seen
            // (bug hunt 2026-12-22 L1): only a password unlock opens a conflicted copy sealed
            // under another vault key (03 §6 step 2); unlocked first, such a copy was tried
            // with the session's key alone and reported as "wrong password".
            let mut sv = open_locked(&path)?;
            let pw = master_password(&cli, false)?;
            let rx = sv.subscribe();
            let run = sv.start_watching().map_err(sync_err).and_then(|()| {
                while sv.poll() > 0 {}
                unlock_synced(&mut sv, &pw)?;
                // One poll handles a bounded batch of conflict candidates; drain them all.
                // `poll` returns 0 once the queue is empty and no rescan is due.
                while sv.poll() > 0 {}
                // Owner decision 2026-12-22 (review W-b): the unlock never takes a vault key
                // from a copy; it offers the copy. Taking it is this explicit step.
                while accept_key && !sv.key_offers().is_empty() {
                    let done = sv.accept_key_from_copies(&pw).map_err(sync_err)?;
                    while sv.poll() > 0 {}
                    if done.merged == 0 {
                        break;
                    }
                }
                if sv.is_dirty() {
                    sv.save().map_err(sync_err)?;
                }
                Ok(())
            });
            let offers = sv.key_offers();
            let replacing = sv.key_offers_replacing_key();
            // Review 2026-12-22 W3: a copy left unremembered at a cap was not judged to the end.
            let over_cap = sv.candidates_over_cap();
            // Always stop the watcher and report what was queued, even when a step failed.
            sv.stop_watching();
            let report = sync_report(rx.try_iter());
            for line in &report.lines {
                println!("{line}");
            }
            for p in &report.problems {
                eprintln!("{p}");
            }
            for p in &offers {
                eprintln!("{}", key_offer_line(p, replacing.contains(p)));
            }
            if over_cap {
                eprintln!("{OVER_CAP_LINE}");
            }
            run?;
            if !report.problems.is_empty() || !offers.is_empty() || over_cap {
                bail!("not converged");
            }
            println!("synced: {} conflict copies absorbed", report.absorbed);
        }
        Cmd::Rm { id_or_title } => {
            let mut sv = open_cli(&cli)?;
            let id = synced_item(&sv, id_or_title)?;
            sv.edit(|v| v.delete(id, now_millis()))
                .map_err(sync_err)?
                .map_err(anyhow::Error::from)?;
            save_and_warn(&mut sv)?;
            println!("deleted {id}");
        }
        Cmd::Totp { id_or_title } => {
            let sv = open_cli(&cli)?;
            let vault = sv.vault().context("vault is locked")?;
            let item = vault
                .get(find_item(vault, id_or_title)?)
                .context("item vanished")?;
            let field = totp_field(item).context("item has no totp field")?;
            let raw = field.value.expose_secret();
            let totp = if raw.starts_with("otpauth://") {
                Totp::parse_uri(raw)
            } else {
                Totp::from_secret_base32(raw)
            }
            .map_err(|e| anyhow::anyhow!("invalid totp secret: {e}"))?;
            let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            println!(
                "{} ({}s remaining)",
                sanitize_line(&totp.code(secs)),
                totp.seconds_remaining(secs)
            );
        }
        Cmd::Export { out, yes, force } => {
            if !*yes {
                bail!("export writes ALL secrets in plaintext; re-run with --yes to confirm");
            }
            let sv = open_cli(&cli)?;
            let vault = sv.vault().context("vault is locked")?;
            let export = export_csv(vault);
            write_export(out, &export.0, *force)?;
            // Warn only after the file is written: a closed stderr must not end the program
            // before the export exists.
            eprintln!(
                "WARNING: writing UNENCRYPTED passwords and secrets to {}",
                out.display()
            );
            eprintln!(
                "WARNING: anyone who can read that file can read every secret. Delete it after use."
            );
            println!("exported to {}", out.display());
        }
        Cmd::Import { format, input } => {
            if format != "csv" {
                bail!("unsupported format {format:?}");
            }
            let mut sv = open_cli(&cli)?;
            let bytes = read_capped(input, MAX_IMPORT_FILE_SIZE)
                .with_context(|| format!("reading {}", input.display()))?;
            let now = now_millis();
            let items = import_csv(&bytes, &CsvMapping::default(), sv.device_id(), now)?;
            let count = items.len();
            // All or nothing: on the first refused item nothing is saved (the edit stays
            // in memory and the program exits with the error).
            sv.edit(|v| insert_all(v, items, now))
                .map_err(sync_err)?
                .context("importing the items")?;
            save_and_warn(&mut sv)?;
            println!("imported {count} items");
        }
    }
    Ok(())
}

/// Inserts `items` through `try_insert` (an id the vault holds is refused at format 5, as
/// is a malformed item), stopping at the first refusal with its error. The caller does not
/// save on error, so an import is all or nothing on disk.
fn insert_all(v: &mut UnlockedVault, items: Vec<Item>, now: u64) -> Result<(), VaultError> {
    for item in items {
        v.try_insert(item, now)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if matches!(
                e.downcast_ref::<VaultError>(),
                Some(VaultError::WrongPassword)
            ) {
                eprintln!("wrong password");
                return ExitCode::from(2);
            }
            if matches!(
                e.downcast_ref::<VaultError>(),
                Some(VaultError::NoUsableSlot)
            ) {
                eprintln!(
                    "this vault was created by a newer version of vault with an unlock method this version does not support"
                );
                return ExitCode::FAILURE;
            }
            // Exit code as for a newer version's file (the generic failure).
            if let Some(v) = older_format_of(&e) {
                eprintln!("{}", older_format_message(v));
                return ExitCode::FAILURE;
            }
            // Error text can carry file names from disk (conflict copies, backups).
            eprintln!("error: {}", sanitize_line(&format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Package 6: the line for an older label, with the numbers from the error and the
    /// constants; the `vault sync` block line in words; newer, 0 and readable labels are
    /// not "older".
    #[test]
    fn older_format_lines() {
        assert_eq!(
            older_format_message(4),
            format!(
                "this vault uses format version 4, which is no longer supported (this build reads {})",
                if vault_core::format::MIN_FORMAT_VERSION == FORMAT_VERSION {
                    format!("version {FORMAT_VERSION}")
                } else {
                    format!(
                        "versions {} to {FORMAT_VERSION}",
                        vault_core::format::MIN_FORMAT_VERSION
                    )
                }
            )
        );
        assert_eq!(
            save_blocked_line(&SaveBlocked::OlderVersion(4)),
            format!(
                "save blocked: {}; not overwriting it",
                older_format_message(4)
            )
        );
        assert_eq!(
            save_blocked_line(&SaveBlocked::NewerVersion(99)),
            "save blocked: NewerVersion(99)"
        );
        for v in [0, FORMAT_VERSION, FORMAT_VERSION + 1, u16::MAX] {
            let e = anyhow::Error::from(VaultError::UnsupportedVersion(v));
            assert_eq!(older_format_of(&e), None, "label {v}");
        }
        for v in 0..=FORMAT_VERSION {
            let older = vault_sync::is_older_format(v).then_some(v);
            let direct = anyhow::Error::from(VaultError::UnsupportedVersion(v));
            let wrapped = anyhow::Error::from(SyncError::Vault(VaultError::UnsupportedVersion(v)));
            assert_eq!(older_format_of(&direct), older, "label {v}");
            assert_eq!(older_format_of(&wrapped), older, "label {v}");
            assert_eq!(
                older_format_of(&direct.context("opening")),
                older,
                "label {v}"
            );
        }
    }

    /// After `MIN_FORMAT_VERSION = 5`: labels 1 to 4 get the line, "this build reads version 5".
    #[test]
    fn labels_one_to_four_get_the_older_line_after_the_switch() {
        for v in 1..=4u16 {
            let e = sync_err(SyncError::Vault(VaultError::UnsupportedVersion(v)));
            assert_eq!(older_format_of(&e), Some(v));
            assert_eq!(
                older_format_message(v),
                format!(
                    "this vault uses format version {v}, which is no longer supported (this build reads version 5)"
                )
            );
        }
    }

    #[test]
    fn sanitize_escapes_controls_and_format_chars() {
        assert_eq!(sanitize_for_terminal("a\tb"), "a b");
        assert_eq!(sanitize_for_terminal("a\\b"), "a\\b");
        assert_eq!(sanitize_revealed_multiline("a\tb\\c\nd"), "a\\tb\\\\c\nd");
        assert_eq!(sanitize_revealed_line("a\tb\\c\nd"), "a\\tb\\\\c\\nd");
        assert_eq!(sanitize_revealed_line("\u{1b}"), "\\u{1b}");
        assert_eq!(sanitize_revealed_line("\\u{1b}"), "\\\\u{1b}");
        assert_eq!(sanitize_for_terminal("a\nb"), "a\nb");
        assert_eq!(sanitize_for_terminal("a\rb"), "a\\u{d}b");
        assert_eq!(sanitize_for_terminal("\u{9b}31m"), "\\u{9b}31m");
        assert_eq!(sanitize_for_terminal("a\u{2028}b"), "a\\u{2028}b");
        assert_eq!(sanitize_for_terminal("\u{feff}x"), "\\u{feff}x");
        for c in [
            '\u{61c}', '\u{180e}', '\u{206a}', '\u{206f}', '\u{fff9}', '\u{fffb}',
        ] {
            let out = sanitize_for_terminal(&c.to_string());
            assert!(out.starts_with("\\u{"), "{c:?} -> {out}");
        }
        assert_eq!(
            sanitize_for_terminal("Plain \u{e9}\u{4e16}"),
            "Plain \u{e9}\u{4e16}"
        );
    }

    /// Test-only inverse of the reversible escaping (`\\`, `\t`, `\n`, `\r`, `\u{hex}`).
    fn unescape(s: &str) -> String {
        let mut out = String::new();
        let mut it = s.chars();
        while let Some(c) = it.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match it.next().expect("dangling backslash") {
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                'u' => {
                    assert_eq!(it.next(), Some('{'));
                    let hex: String = it.by_ref().take_while(|&h| h != '}').collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap());
                }
                other => panic!("bad escape \\{other}"),
            }
        }
        out
    }

    fn assert_no_raw_escapable(out: &str) {
        for c in out.chars() {
            assert!(
                !escape_table::needs_escape(c),
                "raw {:#x} in {out:?}",
                c as u32
            );
        }
    }

    #[test]
    fn reveal_escapes_every_cc_cf_zl_zp_and_round_trips() {
        let mut all: Vec<char> = (0u32..=0x10ffff)
            .filter_map(char::from_u32)
            .filter(|c| c.is_control())
            .collect();
        for &(lo, hi) in escape_table::ranges() {
            all.extend((lo..=hi).filter_map(char::from_u32));
        }
        for c in all {
            let s = format!("a{c}\\b");
            let out = sanitize_revealed_line(&s);
            assert_no_raw_escapable(&out);
            assert_eq!(unescape(&out), s, "{:#x}", c as u32);
            let line = sanitize_line(&s);
            assert_no_raw_escapable(&line);
        }
    }

    #[test]
    fn revealed_note_round_trips() {
        let note = "a\nb\r\tc\\d\u{ad}e\n";
        let shown = sanitize_revealed_multiline(note).replace('\n', "\n  ");
        assert!(shown.contains("\n  "));
        let back = unescape(&shown.replace("\n  ", "\n"));
        assert_eq!(back, note);
    }

    #[test]
    fn reveal_escapes_listed_format_characters() {
        let mut listed = vec![0xAD, 0x6DD, 0x70F, 0x8E2, 0x110BD, 0x110CD, 0xE0001];
        listed.extend(0x600..=0x605);
        listed.extend(0x890..=0x891);
        listed.extend(0x13430..=0x1343F);
        listed.extend(0x1BCA0..=0x1BCA3);
        listed.extend(0x1D173..=0x1D17A);
        listed.extend(0xE0020..=0xE007F);
        for u in listed {
            let c = char::from_u32(u).unwrap();
            assert_eq!(
                sanitize_revealed_line(&c.to_string()),
                format!("\\u{{{u:x}}}")
            );
            assert_eq!(sanitize_line(&c.to_string()), format!("\\u{{{u:x}}}"));
        }
    }

    #[test]
    fn ordinary_text_passes_through() {
        // U+200D is Cf and was already escaped before this change, so it stays escaped.
        for s in [
            "Plain text 123 !~",
            "caf\u{e9} \u{4e16}\u{754c} \u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{1f600}",
        ] {
            assert_eq!(sanitize_revealed_line(s), s.replace('\\', "\\\\"));
            assert_eq!(sanitize_line(s), s);
        }
        assert_eq!(
            sanitize_line("\u{1f468}\u{200d}\u{1f469}"),
            "\u{1f468}\\u{200d}\u{1f469}"
        );
    }

    #[test]
    fn sync_warnings_lists_only_errors_on_one_line_each() {
        use vault_sync::SyncEvent;
        let lines = sync_warnings(
            vec![
                SyncEvent::BackupTaken(PathBuf::from("/x/b.vault.bin")),
                SyncEvent::BackupFailed {
                    unsafe_dir: false,
                    message: "backup failed: disk\nerror: forged".to_owned(),
                },
                SyncEvent::AttachmentsPruned(2),
            ]
            .into_iter(),
        );
        assert_eq!(lines, ["warning: backup failed: disk\\nerror: forged"]);
    }

    #[test]
    fn sanitize_line_keeps_everything_on_one_line() {
        assert_eq!(sanitize_line("a\nb"), "a\\nb");
        assert_eq!(sanitize_line("a\rb"), "a\\rb");
        assert_eq!(sanitize_line("a\r\nb"), "a\\r\\nb");
        assert_eq!(sanitize_line("a\tb"), "a b");
        assert_eq!(sanitize_line("\u{1b}[2J"), "\\u{1b}[2J");
        assert_eq!(sanitize_line("\u{85}x\u{2028}"), "\\u{85}x\\u{2028}");
        assert_eq!(sanitize_line("Plain \u{e9}"), "Plain \u{e9}");
        for c in ('\u{0}'..='\u{9f}').chain(['\u{2028}', '\u{2029}']) {
            let out = sanitize_line(&format!("a{c}b"));
            assert!(
                !out.contains(['\n', '\r', '\u{b}', '\u{c}', '\u{85}']),
                "{c:?}"
            );
            assert!(!out.chars().any(char::is_control), "{c:?} -> {out:?}");
        }
    }

    /// A non-notes value with a line break stays on its line, masked or revealed.
    #[test]
    fn get_values_cannot_forge_lines() {
        let mut i = Item::new("t", Uuid::nil(), 0);
        for kind in [
            FieldKind::Text,
            FieldKind::Url,
            FieldKind::Email,
            FieldKind::Password,
        ] {
            i.fields.push(Field::new(
                "f",
                kind,
                SecretString::new("v\npassword: forged".into()),
                0,
            ));
        }
        for f in &i.fields {
            for reveal in [false, true] {
                let line = field_line(&i, f, reveal, false);
                assert!(!line.contains(['\n', '\r']), "{:?} {line:?}", f.kind);
            }
        }
        assert_eq!(
            field_line(&i, &i.fields[0], false, false),
            "f: v\\npassword: forged"
        );
    }

    #[test]
    fn single_line_outputs_escape_newlines() {
        let mut i = Item::new("t", Uuid::nil(), 0);
        i.fields.push(Field::new(
            "evil\nforged: line",
            FieldKind::Text,
            SecretString::new("v".into()),
            0,
        ));
        i.fields.push(Field::new(
            "sec\nx",
            FieldKind::Section,
            SecretString::new(String::new()),
            0,
        ));
        let line = field_line(&i, &i.fields[0], false, false);
        assert_eq!(line, "evil\\nforged: line: v");
        assert_eq!(field_line(&i, &i.fields[1], false, false), "SEC\\nX");
        // Notes stay multi-line where intended; continuation lines are indented.
        i.fields.push(Field::new(
            "notes",
            FieldKind::Notes,
            SecretString::new("one\ntwo".into()),
            0,
        ));
        assert_eq!(
            field_line(&i, &i.fields[2], true, false),
            "notes: one\n  two"
        );
    }

    fn item(card: bool, fname: &str, fkind: FieldKind, v: &str) -> Item {
        let mut i = Item::new("t", Uuid::nil(), 0);
        if card {
            i.tags.push("card".to_owned());
        }
        i.fields
            .push(Field::new(fname, fkind, SecretString::new(v.to_owned()), 0));
        i
    }

    #[test]
    fn masks_totp_and_password() {
        let uri = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        let i = item(false, "totp", FieldKind::Totp, uri);
        assert_eq!(display_value(&i, &i.fields[0], false), "********");
        assert_eq!(display_value(&i, &i.fields[0], true), uri);
        let i = item(false, "password", FieldKind::Password, "pw");
        assert_eq!(display_value(&i, &i.fields[0], false), "********");
    }

    /// Finding 29: the card-number rule over (tag / legacy extra / neither) × (kind) ×
    /// (name), the same table as `vault-app` `listing::card_number_rule_truth_table`.
    /// The CLI uses vault-core's card rule (truth table in `vault-core/tests/card_rule.rs`):
    /// `display_value` masks exactly what `Item::is_card_number` says.
    #[test]
    fn card_number_masking_follows_core() {
        // (tag, legacy `kind: card` extra): the tag, a padded tag, any case, the legacy extra
        // alone, and non-cards.
        let items = [
            (Some("Card"), false),
            (Some(" card "), false),
            (Some("CARD"), false),
            (None, true),
            (Some("cards"), false),
            (None, false),
        ];
        for (tag, legacy) in items {
            for kind in [FieldKind::Text, FieldKind::Pin] {
                let mut item = Item::new("V", Uuid::nil(), 1);
                item.tags.extend(tag.map(str::to_owned));
                if legacy {
                    item.extras.push(("kind".into(), "card".into()));
                }
                let name = if kind == FieldKind::Text {
                    "number"
                } else {
                    "Number"
                };
                let f = Field::new(name, kind, SecretString::new("4111111111111234".into()), 1);
                let shown = display_value(&item, &f, false);
                let masked_as_card = shown.ends_with(" 1234") && !shown.contains("4111");
                assert_eq!(
                    masked_as_card,
                    item.is_card_number(&f),
                    "{tag:?} {legacy} {kind:?}"
                );
                if kind == FieldKind::Pin {
                    assert_eq!(shown, "********", "a PIN keeps its own mask");
                }
            }
        }
    }

    /// A 4-digit PIN named "Number" on a card prints masked by the PIN rule, never as
    /// `•••• … 4821`; a legacy `kind: card` item masks its Text number to the last four.
    #[test]
    fn pin_named_number_is_masked_and_legacy_cards_count() {
        let pin = item(true, "Number", FieldKind::Pin, "4821");
        assert_eq!(display_value(&pin, &pin.fields[0], false), "********");
        let mut legacy = item(false, "number", FieldKind::Text, "4111 1111 1111 1234");
        legacy.extras.push(("kind".into(), "card".into()));
        let masked = display_value(&legacy, &legacy.fields[0], false);
        assert!(
            masked.ends_with(" 1234") && !masked.contains("4111"),
            "{masked}"
        );
    }

    #[test]
    fn masks_card_number_to_last4() {
        let i = item(true, "number", FieldKind::Text, "4111 1111 1111 1234");
        let masked = display_value(&i, &i.fields[0], false);
        assert!(
            masked.ends_with(" 1234") && !masked.contains("4111"),
            "{masked}"
        );
        assert_eq!(display_value(&i, &i.fields[0], true), "4111 1111 1111 1234");
        for v in [
            "4111 1111 1111 1\u{1b}[2J",
            "4111 1111 1111 12\u{1b}4",
            "4111 1111 1111 \u{0663}234",
        ] {
            let hostile = item(true, "number", FieldKind::Text, v);
            assert_eq!(
                display_value(&hostile, &hostile.fields[0], false),
                "********"
            );
        }
        let short = item(true, "number", FieldKind::Text, "12");
        assert_eq!(display_value(&short, &short.fields[0], false), "********");
    }

    fn with_icon(kind: &str, value: &str, color: Option<&str>) -> Item {
        let mut i = Item::new("t", Uuid::nil(), 0);
        let mut icon = ItemIcon::new(kind, value);
        icon.color = color.map(str::to_owned);
        i.icon = Some(icon);
        i
    }

    fn icon_line(i: &Item) -> String {
        sanitize_line(&icon_summary(i, i.icon.as_ref().unwrap()))
    }

    fn add_blob(i: &mut Item, size: u64) -> Uuid {
        let r = vault_core::attachment::new_ref("pic.png", size, 1).unwrap();
        let id = r.id;
        i.attachments.push(r);
        id
    }

    fn test_vault() -> UnlockedVault {
        UnlockedVault::create(
            &SecretString::new("pw".to_owned()),
            KdfParams::for_tests(),
            Uuid::nil(),
        )
    }

    #[test]
    fn icon_attachment_id_only_for_valid_image() {
        let id = Uuid::new_v4();
        let i = with_icon("image", &id.to_string(), None);
        assert_eq!(icon_attachment_id(&i), Some(id));
        assert_eq!(
            icon_attachment_id(&with_icon("image", "not-a-uuid", None)),
            None
        );
        assert_eq!(
            icon_attachment_id(&with_icon("logo", &id.to_string(), None)),
            None
        );
        assert_eq!(icon_attachment_id(&Item::new("t", Uuid::nil(), 0)), None);
    }

    #[test]
    fn icon_lines_for_every_kind() {
        let i = with_icon("symbol", "star", Some("#112233"));
        assert_eq!(icon_line(&i), "symbol star #112233");
        assert_eq!(icon_line(&with_icon("symbol", "star", None)), "symbol star");
        assert_eq!(
            icon_line(&with_icon("letter", "", Some("#AABBCC"))),
            "letter #AABBCC"
        );
        assert_eq!(icon_line(&with_icon("logo", "github", None)), "logo github");
        let mut i = with_icon("image", "x", None);
        let id = add_blob(&mut i, 42);
        i.icon = Some(ItemIcon::new("image", id.to_string()));
        assert_eq!(icon_line(&i), "image (42 bytes)");
        let gone = with_icon("image", &Uuid::new_v4().to_string(), None);
        assert_eq!(icon_line(&gone), "image (blob missing)");
        assert_eq!(
            icon_line(&with_icon("image", "not-a-uuid", None)),
            "image (blob missing)"
        );
        assert_eq!(
            icon_line(&with_icon("hologram", "x", None)),
            "hologram (unknown)"
        );
        assert_eq!(
            icon_line(&with_icon("ev\u{1b}il", "x", None)),
            "ev\\u{1b}il (unknown)"
        );
    }

    /// Package 6: an import that meets an id the vault holds (format 5 refuses it) fails
    /// with the error instead of panicking, and the item already held is untouched.
    #[test]
    fn insert_all_returns_the_refusal_of_a_held_id() {
        let mut v = test_vault();
        assert_eq!(v.header().format_version, vault_core::FORMAT_VERSION);
        let held = Item::new("held", Uuid::nil(), 1);
        let id = v.insert(held.clone(), 1);
        let fresh = Item::new("fresh", Uuid::nil(), 1);
        let again = Item {
            title: "again".into(),
            ..held
        };
        assert!(insert_all(&mut v, vec![fresh, again], 2).is_err());
        assert_eq!(v.get(id).unwrap().title, "held");
        assert!(insert_all(&mut v, vec![Item::new("ok", Uuid::nil(), 1)], 3).is_ok());
    }

    #[test]
    fn malformed_image_value_keeps_attachments_visible_and_icon_on_removal() {
        let mut v = test_vault();
        let mut i = with_icon("image", "not-a-uuid", None);
        let a = add_blob(&mut i, 3);
        let item = v.insert(i, 10);
        let cleared = remove_attachment_and_icon(&mut v, item, a, 20).unwrap();
        assert!(!cleared);
        assert!(v.get(item).unwrap().icon.is_some());
    }

    #[test]
    fn removing_icon_attachment_by_id_clears_icon() {
        let mut v = test_vault();
        let mut i = Item::new("t", Uuid::nil(), 0);
        let icon_blob = add_blob(&mut i, 5);
        let other = add_blob(&mut i, 6);
        i.icon = Some(ItemIcon::new("image", icon_blob.to_string()));
        let item = v.insert(i, 10);
        // Listing hides only the icon blob.
        let it = v.get(item).unwrap();
        let hidden = icon_attachment_id(it);
        let visible: Vec<Uuid> = it
            .attachments
            .iter()
            .filter(|a| Some(a.id) != hidden)
            .map(|a| a.id)
            .collect();
        assert_eq!(visible, vec![other]);
        // Removing a normal attachment leaves the icon alone.
        assert!(!remove_attachment_and_icon(&mut v, item, other, 20).unwrap());
        assert!(v.get(item).unwrap().icon.is_some());
        // Removing the icon blob by id clears the icon.
        assert!(remove_attachment_and_icon(&mut v, item, icon_blob, 30).unwrap());
        let it = v.get(item).unwrap();
        assert!(it.icon.is_none() && it.attachments.is_empty());
    }

    #[test]
    fn capitalised_names_mask_and_match() {
        let i = item(true, "Number", FieldKind::Text, "4111 1111 1111 1234");
        let masked = display_value(&i, &i.fields[0], false);
        assert!(
            masked.ends_with(" 1234") && !masked.contains("4111"),
            "{masked}"
        );
        assert_eq!(display_value(&i, &i.fields[0], true), "4111 1111 1111 1234");
        let mut t = item(false, "Number", FieldKind::Text, "4111111111111234");
        t.tags.push("Card".to_owned());
        assert!(!display_value(&t, &t.fields[0], false).contains("4111"));
        let u = item(false, "Username", FieldKind::Text, "octo");
        assert_eq!(list_username(&u).as_deref(), Some("octo"));
    }

    #[test]
    fn section_renders_as_heading() {
        let i = item(false, "Login \u{1b}[31mdetails", FieldKind::Section, "");
        let line = field_line(&i, &i.fields[0], true, false);
        assert_eq!(line, "LOGIN \\u{1b}[31MDETAILS");
        assert!(!line.contains(':') && !line.contains("hidden"));
        let plain = item(false, "Work", FieldKind::Section, "");
        assert_eq!(field_line(&plain, &plain.fields[0], false, false), "WORK");
    }

    #[test]
    fn format_utc_known_values() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(86_399_999), "1970-01-01 23:59:59 UTC");
        assert_eq!(format_utc(951_782_400_000), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_utc(1_700_000_000_000), "2023-11-14 22:13:20 UTC");
        assert!(format_utc(u64::MAX).ends_with(" UTC"));
    }

    #[test]
    fn stamp_lines_order_and_presence() {
        let mut i = Item::new("t", Uuid::nil(), 1_700_000_000_000);
        i.created_at = Some(0);
        assert_eq!(
            stamp_lines(&i),
            [
                "Created: 1970-01-01 00:00:00 UTC",
                "Modified: 2023-11-14 22:13:20 UTC"
            ]
        );
        i.created_at = None;
        assert_eq!(stamp_lines(&i), ["Modified: 2023-11-14 22:13:20 UTC"]);
    }

    #[test]
    fn sections_never_satisfy_name_lookups() {
        let mut i = item(false, "Username", FieldKind::Section, "SHOULD-NOT-SHOW");
        assert_eq!(list_username(&i), None);
        i.fields.push(Field::new(
            "username",
            FieldKind::Text,
            SecretString::new("octo".to_owned()),
            0,
        ));
        assert_eq!(list_username(&i).as_deref(), Some("octo"));

        let uri = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP";
        let mut t = item(false, "totp", FieldKind::Section, "junk");
        t.fields.push(Field::new(
            "Authenticator",
            FieldKind::Totp,
            SecretString::new(uri.to_owned()),
            0,
        ));
        let f = totp_field(&t).unwrap();
        assert_eq!(f.kind, FieldKind::Totp);
        assert_eq!(f.value.expose_secret(), uri);
        assert!(totp_field(&item(false, "totp", FieldKind::Section, "x")).is_none());
    }

    #[test]
    fn empty_name_keeps_label_shape_and_ids_trail() {
        let i = item(false, "", FieldKind::Text, "just-a-value");
        let f = &i.fields[0];
        assert_eq!(field_line(&i, f, false, false), ": just-a-value");
        assert_eq!(
            field_line(&i, f, false, true),
            format!(": just-a-value  (id {})", f.id)
        );
        for v in ["LOGIN DETAILS", "password: hunter2"] {
            let e = item(false, "", FieldKind::Text, v);
            let line = field_line(&e, &e.fields[0], false, false);
            assert_eq!(line, format!(": {v}"));
            assert!(line.starts_with(": "));
        }
        let masked = item(false, "", FieldKind::Password, "hunter2");
        assert_eq!(
            field_line(&masked, &masked.fields[0], false, false),
            ": ********"
        );
        assert_eq!(
            field_line(&masked, &masked.fields[0], true, false),
            ": hunter2"
        );
        let named = item(false, "user", FieldKind::Text, "v");
        assert_eq!(
            field_line(&named, &named.fields[0], false, false),
            "user: v"
        );
    }

    #[test]
    fn sync_report_escapes_paths_and_collects_problems() {
        use vault_sync::SyncEvent;
        let r = sync_report(
            vec![
                SyncEvent::ConflictAbsorbed {
                    path: PathBuf::from("/x/conflict-\u{1b}[31mred.bin"),
                    report: vault_core::MergeReport::default(),
                },
                SyncEvent::Error("bad \u{1b}[2J".to_owned()),
                SyncEvent::KeyRotatedOnDisk,
            ]
            .into_iter(),
        );
        assert_eq!(r.absorbed, 1);
        let all = format!("{:?}{:?}", r.lines, r.problems);
        assert!(!all.contains('\u{1b}'), "{all}");
        assert!(r.lines[0].contains("\\u{1b}[31mred"));
        assert_eq!(r.problems.len(), 2);
    }

    #[test]
    fn sync_report_names_a_key_taken_from_a_conflict_copy() {
        let r = sync_report(vec![vault_sync::SyncEvent::KeyChangedByConflictCopy].into_iter());
        assert_eq!(
            r.lines,
            vec![
                "note: this vault's key was taken from a merged conflict copy (--accept-key)"
                    .to_owned()
            ]
        );
        assert!(r.problems.is_empty());
    }

    /// Owner decision 2026-12-22 (review W-b): an offer is judged from `key_offers()` after the
    /// run, not from its event (accepted with `--accept-key`, it is no problem); its line names
    /// the copy terminal-safe and says how to accept.
    #[test]
    fn sync_report_leaves_key_offers_to_the_run_and_names_them_safely() {
        let r = sync_report(
            vec![vault_sync::SyncEvent::KeyOfferedByConflictCopy(
                PathBuf::from("/x/vault 2.bin"),
            )]
            .into_iter(),
        );
        assert!(r.lines.is_empty() && r.problems.is_empty());
        let line = key_offer_line(Path::new("/x/vault 2.bin\n\u{1b}[2J"), true);
        assert!(!line.contains('\u{1b}') && !line.contains('\n'), "{line}");
        // Retargeted 2026-12-22 (review of the fix set): "another", not "newer" (equal epochs).
        assert!(line.contains("holds another vault key"), "{line}");
        assert!(line.contains("would replace this vault's key"), "{line}");
        assert!(line.contains("vault sync --accept-key"), "{line}");
        // Security review 2026-12-23 M-13: a copy whose header loses is offered too, worded
        // as changes under another key that leave the vault's own key in place.
        let line = key_offer_line(Path::new("/x/vault 2.bin\n\u{1b}[2J"), false);
        assert!(!line.contains('\u{1b}') && !line.contains('\n'), "{line}");
        assert!(
            line.contains("changes made under another, losing vault key"),
            "{line}"
        );
        assert!(line.contains("this vault keeps its key"), "{line}");
        assert!(!line.contains("replace"), "{line}");
        assert!(line.contains("vault sync --accept-key"), "{line}");
    }

    /// Review of the 2026-12-23 fixes, D: a package that waited for its blobs and was absorbed
    /// later in the same run converged: no problem line. Another one still waiting is one.
    #[test]
    fn sync_report_drops_a_wait_absorbed_in_the_same_run() {
        use vault_sync::SyncEvent;
        let p = |s: &str| PathBuf::from(s);
        let wait = |s: &str| SyncEvent::WaitingForBlobs {
            path: p(s),
            report: vault_core::MergeReport::default(),
        };
        let r = sync_report(
            vec![
                wait("/x/a 2.vault"),
                wait("/x/a 3.vault"),
                wait("/x/a 2.vault"),
                SyncEvent::ConflictAbsorbed {
                    path: p("/x/a 2.vault"),
                    report: vault_core::MergeReport::default(),
                },
            ]
            .into_iter(),
        );
        assert_eq!(r.absorbed, 1);
        assert_eq!(
            r.problems,
            vec![
                "conflict copy /x/a 3.vault merged; kept until the attachment files it references arrive"
                    .to_owned()
            ]
        );
    }

    /// Security review 2026-12-23 I-48: a merged package kept waiting for its blobs is a
    /// problem (not converged), named terminal-safe on one line, and not counted as absorbed.
    #[test]
    fn sync_report_waiting_for_blobs_is_a_problem() {
        let r = sync_report(
            vec![vault_sync::SyncEvent::WaitingForBlobs {
                path: PathBuf::from("/x/test 2.vault\n\u{1b}[2J"),
                report: vault_core::MergeReport::default(),
            }]
            .into_iter(),
        );
        assert_eq!(r.absorbed, 0);
        assert!(r.lines.is_empty());
        assert_eq!(
            r.problems,
            vec![
                "conflict copy /x/test 2.vault\\n\\u{1b}[2J merged; kept until the attachment files it references arrive"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn sync_report_unreadable_conflict_is_a_problem() {
        use vault_sync::SyncEvent;
        let r = sync_report(
            vec![SyncEvent::UnreadableConflict(PathBuf::from(
                "/x/vault 2.bin\n\u{1b}[2J",
            ))]
            .into_iter(),
        );
        assert_eq!(r.absorbed, 0);
        assert!(r.lines.is_empty());
        assert_eq!(
            r.problems,
            vec!["unreadable conflict copy: /x/vault 2.bin\\n\\u{1b}[2J".to_owned()]
        );
    }

    /// Security review 2026-11-26 L-25: a write that fails after the exclusive create (here a
    /// reader that errors mid-copy) leaves no partial file; a success is complete and 0600.
    #[test]
    fn export_temp_name_is_exact() {
        assert!(is_export_temp_name(".vault-export-0123abcd.tmp"));
        for bad in [
            ".env.tmp-1-2",
            ".x.csv.tmp-12-34",
            ".vault-export-0123ABCD.tmp",
            ".vault-export-0123abc.tmp",
            ".vault-export-0123abcde.tmp",
            ".vault-export-0123abcd.tmp2",
            "vault-export-0123abcd.tmp",
            ".vault-export-0123abcg.tmp",
            "x.vault-export-0123abcd.tmp",
        ] {
            assert!(!is_export_temp_name(bad), "{bad}");
        }
    }

    #[test]
    fn failed_publish_removes_temp_and_keeps_out() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("e.csv");
        std::fs::write(&out, "mine").unwrap();
        // Skips the early existence check, as if `out` appeared after it.
        let e = stage_and_publish(&out, b"secret", false).unwrap_err();
        assert!(format!("{e:#}").contains("use --force"), "{e:#}");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "mine");
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1, "temp must be gone");
    }

    #[test]
    fn attach_temp_name_is_exact() {
        assert!(is_attach_temp_name(".vault-attach-0123456789abcdef.tmp"));
        for bad in [
            ".vault-attach-0123456789abcde.tmp",
            ".vault-attach-0123456789abcdeF.tmp",
            ".vault-attach-0123456789abcdef0.tmp",
            ".vault-attach-0123456789abcdef.tmp2",
            "vault-attach-0123456789abcdef.tmp",
            ".vault-attach-0123456789abcdeg.tmp",
        ] {
            assert!(!is_attach_temp_name(bad), "{bad}");
        }
    }

    #[test]
    fn sweep_removes_stale_attach_temps_only_when_safe() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let mk = |n: &str| {
            let p = dir.path().join(n);
            let f = fs::File::create(&p).unwrap();
            (p, f)
        };
        let (stale, f) = mk(".vault-attach-0123456789abcdef.tmp");
        f.set_modified(old).unwrap();
        let (fresh, _f2) = mk(".vault-attach-fedcba9876543210.tmp");
        let (other, f3) = mk(".vault-attach-short.tmp");
        f3.set_modified(old).unwrap();
        let link = dir.path().join(".vault-attach-aaaaaaaaaaaaaaaa.tmp");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        sweep_stale_export_temps(dir.path(), uid);
        assert!(fs::symlink_metadata(&stale).is_err(), "stale temp kept");
        assert!(fs::symlink_metadata(&fresh).is_ok(), "fresh temp removed");
        assert!(fs::symlink_metadata(&other).is_ok());
        assert!(fs::symlink_metadata(&link).is_ok(), "symlink removed");
        // A different owner is never touched.
        let (mine, f4) = mk(".vault-attach-1111111111111111.tmp");
        f4.set_modified(old).unwrap();
        sweep_stale_export_temps(dir.path(), uid.wrapping_add(1));
        assert!(fs::symlink_metadata(&mine).is_ok());
    }

    #[test]
    fn symlink_entries_are_not_swept() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t");
        std::fs::write(&target, "x").unwrap();
        let link = dir.path().join(".vault-export-0123abcd.tmp");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        sweep_stale_export_temps(dir.path(), 0);
        assert!(std::fs::symlink_metadata(&link).is_ok());
    }

    #[test]
    fn write_new_private_removes_partial_file_on_failure() {
        use std::os::unix::fs::PermissionsExt as _;
        struct Failing(bool);
        impl std::io::Read for Failing {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("disk full"));
                }
                buf[..7].copy_from_slice(b"partial");
                Ok(7)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("export.csv");
        let e = write_new_private(&out, &mut Failing(false)).unwrap_err();
        assert!(format!("{e:#}").contains("disk full"), "{e:#}");
        assert!(
            fs::symlink_metadata(&out).is_err(),
            "partial file left behind"
        );
        // A target that cannot be created (an existing directory) is left as it was.
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        assert!(write_new_private(&sub, &mut &b"x"[..]).is_err());
        assert!(sub.is_dir());

        write_new_private(&out, &mut &b"title\n"[..]).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"title\n");
        let mode = fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn verified_write_never_exposes_partial_output() {
        use std::os::unix::fs::PermissionsExt as _;
        struct Failing(bool, PathBuf);
        impl std::io::Read for Failing {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let gone = |p: &Path| {
                    fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                };
                assert!(gone(&self.1), "target visible while reading");
                if std::mem::replace(&mut self.0, true) {
                    assert!(gone(&self.1), "target visible before the error");
                    return Err(std::io::Error::other("authentication failed"));
                }
                buf[..7].copy_from_slice(b"partial");
                Ok(7)
            }
        }
        let names = |d: &Path| fs::read_dir(d).unwrap().count();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("a.bin");
        let e = write_new_private_verified(&out, || Ok(Failing(false, out.clone()))).unwrap_err();
        assert!(format!("{e:#}").contains("authentication failed"), "{e:#}");
        assert_eq!(names(dir.path()), 0, "target or temp left behind");

        // An existing target is refused before the reader is opened; no temp is made.
        fs::write(&out, b"old").unwrap();
        let e = write_new_private_verified(&out, || -> Result<&[u8]> {
            panic!("reader opened for an existing target")
        })
        .unwrap_err();
        assert!(format!("{e:#}").contains("exists"), "{e:#}");
        assert!(
            format!("{e:#}").contains(&out.display().to_string()),
            "{e:#}"
        );
        assert_eq!(fs::read(&out).unwrap(), b"old");
        assert_eq!(names(dir.path()), 1, "temp left behind");
        // Also a dangling symlink at the target.
        let link = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
        assert!(write_new_private_verified(&link, || Ok(&b"x"[..])).is_err());
        assert_eq!(names(dir.path()), 2);

        let ok = dir.path().join("b.bin");
        write_new_private_verified(&ok, || Ok(&b"full content"[..])).unwrap();
        assert_eq!(fs::read(&ok).unwrap(), b"full content");
        assert_eq!(
            fs::metadata(&ok).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(names(dir.path()), 3, "temp left behind");
    }

    #[test]
    fn verified_write_link_errors() {
        let names = |d: &Path| fs::read_dir(d).unwrap().count();
        // Any link error that is not "unsupported": returned, no target, no temp.
        let bad: [fn() -> std::io::Error; 3] = [
            || std::io::Error::from_raw_os_error(13),
            || std::io::Error::from_raw_os_error(28),
            || std::io::Error::other("boom"),
        ];
        for kind in bad {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("t.bin");
            let msg = kind().to_string();
            let e = publish_verified(&out, || Ok(&b"data"[..]), |_, _| Err(kind())).unwrap_err();
            assert!(format!("{e:#}").contains(&msg), "{e:#}");
            assert!(
                format!("{e:#}").contains(&out.display().to_string()),
                "{e:#}"
            );
            assert_eq!(names(dir.path()), 0);
        }
        // Links unsupported: the full content is copied from the temp handle, never replacing.
        let unsupported: [fn() -> std::io::Error; 3] = [
            || std::io::Error::from_raw_os_error(1),
            || std::io::Error::from_raw_os_error(45),
            || std::io::Error::from(std::io::ErrorKind::Unsupported),
        ];
        for kind in unsupported {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("t.bin");
            let big = vec![7u8; 300_000];
            publish_verified(&out, || Ok(&big[..]), |_, _| Err(kind())).unwrap();
            assert_eq!(fs::read(&out).unwrap(), big);
            assert_eq!(names(dir.path()), 1, "temp left behind");
        }
        // Fallback race: the target appears after the first check; it is never replaced.
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("t.bin");
        let target = out.clone();
        let e = publish_verified(
            &out,
            || Ok(&b"new"[..]),
            |_, _| {
                fs::write(&target, b"theirs").unwrap();
                Err(std::io::Error::from_raw_os_error(1))
            },
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("exists"), "{e:#}");
        assert_eq!(fs::read(&out).unwrap(), b"theirs");
        assert_eq!(names(dir.path()), 1);
    }

    /// A copy that fails part way (the fallback's second copy) removes the target it created and
    /// returns the error.
    #[test]
    fn failed_fallback_copy_removes_the_target() {
        struct Failing(bool);
        impl std::io::Read for Failing {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("read failed"));
                }
                buf[..4].copy_from_slice(b"part");
                Ok(4)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("c.bin");
        let e = write_new_private_with(&out, &mut Failing(false), |_| {}).unwrap_err();
        assert!(format!("{e:#}").contains("read failed"), "{e:#}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn verified_write_names_the_target_when_the_folder_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("nofolder").join("a.bin");
        let e = write_new_private_verified(&out, || Ok(&b"x"[..])).unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains(&out.display().to_string()), "{text}");
        assert!(!text.contains(".vault-attach-"), "{text}");
    }

    #[test]
    fn quarantine_mark_comes_after_the_last_byte_and_before_the_name() {
        use quarantine_probe::{CALLS, RESULT};
        CALLS.with(|c| c.borrow_mut().clear());
        RESULT.with(|r| *r.borrow_mut() = None);
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("q.bin");
        write_new_private_verified(&out, || Ok(&b"payload"[..])).unwrap();
        CALLS.with(|c| {
            let c = c.borrow();
            assert_eq!(c.len(), 1);
            let (path, content) = &c[0];
            assert_ne!(path, &out, "marked the published name, not the temp");
            assert!(
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".vault-attach-")
            );
            assert_eq!(
                content, b"payload",
                "marked before the last byte was written"
            );
        });
        // A refused existing target never reaches the mark.
        CALLS.with(|c| c.borrow_mut().clear());
        assert!(write_new_private_verified(&out, || Ok(&b"x"[..])).is_err());
        assert!(CALLS.with(|c| c.borrow().is_empty()));
        // Fallback copy: the temp, then the new file while still empty.
        let out2 = dir.path().join("q2.bin");
        publish_verified(
            &out2,
            || Ok(&b"abc"[..]),
            |_, _| Err(std::io::Error::from_raw_os_error(1)),
        )
        .unwrap();
        CALLS.with(|c| {
            let c = c.borrow();
            assert_eq!(c.len(), 2, "the temp, then the empty copy");
            assert!(
                c[0].0
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(".vault-attach-")
            );
            assert_eq!(c[0].1, b"abc");
            assert_eq!(c[1], (out2.clone(), Vec::new()));
        });
        // A failed mark does not fail the download.
        RESULT.with(|r| *r.borrow_mut() = Some(std::io::ErrorKind::PermissionDenied));
        let out3 = dir.path().join("q3.bin");
        write_new_private_verified(&out3, || Ok(&b"abc"[..])).unwrap();
        assert_eq!(fs::read(&out3).unwrap(), b"abc");
        RESULT.with(|r| *r.borrow_mut() = None);

        // Fallback with both marks failing: one warning line, no extra names at any mark.
        use quarantine_probe::{LISTINGS, WARNINGS};
        CALLS.with(|c| c.borrow_mut().clear());
        LISTINGS.with(|l| l.borrow_mut().clear());
        WARNINGS.with(|w| w.borrow_mut().clear());
        RESULT.with(|r| *r.borrow_mut() = Some(std::io::ErrorKind::PermissionDenied));
        let dir = tempfile::tempdir().unwrap();
        let out4 = dir.path().join("q4.bin");
        publish_verified(
            &out4,
            || Ok(&b"abc"[..]),
            |_, _| Err(std::io::Error::from_raw_os_error(1)),
        )
        .unwrap();
        RESULT.with(|r| *r.borrow_mut() = None);
        assert_eq!(CALLS.with(|c| c.borrow().len()), 2);
        let w = WARNINGS.with(|w| w.borrow().clone());
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("q4.bin") && !w[0].contains(".vault-attach-"),
            "{w:?}"
        );
        LISTINGS.with(|l| {
            let l = l.borrow();
            assert_eq!(l.len(), 2);
            assert!(l.iter().flatten().all(|n| !n.ends_with(".lnk")), "{l:?}");
            assert_eq!(l[0].len(), 1, "temp only: {:?}", l[0]);
            assert_eq!(l[1].len(), 2, "temp and the empty copy: {:?}", l[1]);
        });
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn quarantine_warning_text() {
        let out = Path::new("/x/re\u{1b}[31mport.pdf");
        let w = quarantine_warning(out, &Err(std::io::ErrorKind::PermissionDenied.into())).unwrap();
        assert!(w.starts_with("warning: could not mark "), "{w}");
        assert!(w.ends_with(" as downloaded: permission denied"), "{w}");
        assert!(!w.contains('\u{1b}') && !w.contains("/x/"), "{w:?}");
        assert!(quarantine_warning(out, &Err(std::io::ErrorKind::Unsupported.into())).is_none());
        assert!(quarantine_warning(out, &Ok(())).is_none());
    }

    #[test]
    fn read_capped_refuses_files_over_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("in.csv");
        fs::write(&path, b"abcd").unwrap();
        assert_eq!(read_capped(&path, 4).unwrap().as_slice(), b"abcd");
        let e = read_capped(&path, 3).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::FileTooLarge);
        // Sparse: refused on its size, nothing is read or allocated.
        let big = dir.path().join("big.csv");
        fs::File::create(&big)
            .unwrap()
            .set_len(MAX_IMPORT_FILE_SIZE + 1)
            .unwrap();
        let e = read_capped(&big, MAX_IMPORT_FILE_SIZE).unwrap_err();
        assert_eq!(e.to_string(), "file is larger than the 64 MiB limit");
        assert_eq!(
            read_capped(dir.path(), 4).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    /// A synced conflict name or error text with LF/CR cannot forge extra report lines.
    #[test]
    fn sync_report_lines_are_one_physical_line() {
        use vault_sync::SyncEvent;
        let r = sync_report(
            vec![
                SyncEvent::ConflictAbsorbed {
                    path: PathBuf::from("/x/vault 2.vault\nmerged: 0 added, 0 updated, 0 deleted"),
                    report: vault_core::MergeReport::default(),
                },
                SyncEvent::Error("disk\r\nerror: forged".to_owned()),
            ]
            .into_iter(),
        );
        assert_eq!(r.lines.len(), 1);
        assert_eq!(r.problems.len(), 1);
        for line in r.lines.iter().chain(&r.problems) {
            assert!(!line.contains(['\n', '\r']), "{line:?}");
        }
        assert!(r.lines[0].ends_with("vault 2.vault\\nmerged: 0 added, 0 updated, 0 deleted"));
        assert_eq!(r.problems[0], "error: disk\\r\\nerror: forged");
    }

    #[test]
    fn find_item_accepts_unambiguous_id_prefixes() {
        let mut v = test_vault();
        let mut a = Item::new("Alpha", Uuid::nil(), 1);
        a.id = Uuid::parse_str("aaaaaaaa-1111-4111-8111-111111111111").unwrap();
        let mut b = Item::new("Beta", Uuid::nil(), 1);
        b.id = Uuid::parse_str("aaaaaaaa-2222-4222-8222-222222222222").unwrap();
        let mut c = Item::new("Gamma", Uuid::nil(), 1);
        c.id = Uuid::parse_str("cccccccc-3333-4333-8333-333333333333").unwrap();
        let (a, _b, c) = (v.insert(a, 1), v.insert(b, 1), v.insert(c, 1));
        assert_eq!(find_item(&v, "cccccccc").unwrap(), c);
        assert_eq!(find_item(&v, "CCCCCCCC33").unwrap(), c);
        assert_eq!(find_item(&v, "aaaaaaaa-1").unwrap(), a);
        let e = find_item(&v, "aaaaaaaa").unwrap_err().to_string();
        assert!(e.contains("ambiguous id prefix"), "{e}");
        assert!(
            find_item(&v, "cccccc").is_err(),
            "under 8 chars is not a prefix"
        );
        assert!(find_item(&v, "dddddddd").is_err());
        assert_eq!(find_item(&v, "alpha").unwrap(), a);
    }

    #[test]
    fn find_item_title_and_prefix_collision_and_hyphen_count() {
        let mut v = test_vault();
        let mut a = Item::new("Alpha", Uuid::nil(), 1);
        a.id = Uuid::parse_str("abcdef12-1111-4111-8111-111111111111").unwrap();
        let mut b = Item::new("abcdef12", Uuid::nil(), 1);
        b.id = Uuid::parse_str("99999999-2222-4222-8222-222222222222").unwrap();
        let (a, _b) = (v.insert(a, 1), v.insert(b, 1));
        let e = find_item(&v, "abcdef12").unwrap_err().to_string();
        assert!(
            e.contains("title and an id prefix") && e.contains("full UUID"),
            "{e}"
        );
        assert_eq!(find_item(&v, &a.to_string()).unwrap(), a);
        // Seven hex characters plus a hyphen is still too short.
        assert!(find_item(&v, "abcdef1-").is_err());
        assert!(find_item(&v, "abcdef1").is_err());
        // Ambiguity lists show ids only.
        let mut c = Item::new("Secret title", Uuid::nil(), 1);
        c.id = Uuid::parse_str("abcdef12-3333-4333-8333-333333333333").unwrap();
        v.insert(c, 1);
        let e = find_item(&v, "abcdef12-").unwrap_err().to_string();
        assert!(
            e.contains("ambiguous id prefix") && !e.contains("Secret title"),
            "{e}"
        );
    }
}
