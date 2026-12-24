use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

const PW: &str = "correct horse battery staple";
const TOTP_URI: &str = "otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example";

/// Backups root for the vault at `file`: a sibling folder, so a test never writes into the real
/// user's Application Support.
fn backups_root(file: &Path) -> std::path::PathBuf {
    file.parent().unwrap().join("backups-root")
}

/// The CLI binary with `VAULT_BACKUPS_DIR` pointing into the build's scratch dir; callers that
/// know their vault override it with [`backups_root`].
fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_vault"));
    // `attach get` marks its output as downloaded; the real mark writes into the user's
    // LaunchServices database. Debug builds of the binary skip it when this is set.
    c.env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1");
    c.env(
        "VAULT_BACKUPS_DIR",
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("backups-default"),
    );
    c
}

fn vault(file: &Path, pw: &str, args: &[&str]) -> Output {
    bin()
        .env("VAULT_BACKUPS_DIR", backups_root(file))
        .args([
            "--vault",
            file.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(args)
        .env("VAULT_TEST_PW", pw)
        .env("VAULT_ITEM_PASSWORD", "s3cret-item-pw")
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .output()
        .unwrap()
}

fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout.clone()).unwrap()
}

#[test]
fn full_flow() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    // Refuses to overwrite.
    assert!(
        !vault(&f, PW, &["init", "--kdf-test-params"])
            .status
            .success()
    );

    ok(&vault(
        &f,
        PW,
        &[
            "add",
            "--template",
            "login",
            "--title",
            "GitHub",
            "--username",
            "octo",
            "--password-field",
            "--url",
            "https://github.com",
            "--totp",
            TOTP_URI,
            "--tag",
            "dev",
        ],
    ));
    let list = ok(&vault(&f, PW, &["list"]));
    assert!(list.contains("GitHub") && list.contains("octo"), "{list}");
    assert!(list.contains("dev") && list.contains("login"), "{list}");
    let tagged = ok(&vault(&f, PW, &["list", "--tag", "dev"]));
    assert!(tagged.contains("GitHub"), "{tagged}");
    assert!(
        !ok(&vault(&f, PW, &["list", "--tag", "card"])).contains("GitHub"),
        "tag filter must exclude non-matching items"
    );
    let got = ok(&vault(&f, PW, &["get", "GitHub"]));
    assert!(
        got.contains("tags:  dev, login") && !got.contains("kind:"),
        "{got}"
    );

    let masked = ok(&vault(&f, PW, &["get", "github"]));
    assert!(masked.contains("********") && !masked.contains("s3cret-item-pw"));
    assert!(!masked.contains("JBSWY3DPEHPK3PXP"), "{masked}");
    let shown = ok(&vault(&f, PW, &["get", "GitHub", "--reveal"]));
    assert!(shown.contains("s3cret-item-pw") && shown.contains("JBSWY3DPEHPK3PXP"));

    let code = ok(&vault(&f, PW, &["totp", "GitHub"]));
    let digits = code.split_whitespace().next().unwrap();
    assert_eq!(digits.len(), 6);
    assert!(digits.chars().all(|c| c.is_ascii_digit()));

    let csv = dir.path().join("out.csv");
    let csv_s = csv.to_str().unwrap();
    assert!(!vault(&f, PW, &["export", "--out", csv_s]).status.success());
    ok(&vault(&f, PW, &["export", "--out", csv_s, "--yes"]));
    let mode = std::fs::metadata(&csv).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let again = vault(&f, PW, &["export", "--out", csv_s, "--yes"]);
    assert!(
        !again.status.success(),
        "must not overwrite without --force"
    );
    ok(&vault(
        &f,
        PW,
        &["export", "--out", csv_s, "--yes", "--force"],
    ));
    let vmode = std::fs::metadata(f.join("vault.bin"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(vmode, 0o600);
    assert!(std::fs::read_to_string(&csv).unwrap().contains("GitHub"));

    let g = dir.path().join("b.vault");
    ok(&vault(&g, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &g,
        PW,
        &["import", "--format", "csv", "--in", csv_s],
    ));
    assert!(ok(&vault(&g, PW, &["list"])).contains("GitHub"));

    let id = ok(&vault(&f, PW, &["list"]))
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(id.len(), 8);
    ok(&vault(&f, PW, &["rm", "GitHub"]));
    let gone = vault(&f, PW, &["get", "GitHub"]);
    assert!(!gone.status.success());
    assert!(String::from_utf8_lossy(&gone.stderr).contains("no item matches"));
    assert!(!ok(&vault(&f, PW, &["list"])).contains("GitHub"));

    let bad = vault(&f, "nope", &["list"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("wrong password"));

    let j = vault(&g, PW, &["import", "--format", "json", "--in", csv_s]);
    assert!(!j.status.success());
    assert!(String::from_utf8_lossy(&j.stderr).contains("unsupported format"));
}

#[test]
fn gen_default_length() {
    let o = bin().arg("gen").output().unwrap();
    assert_eq!(ok(&o).trim().chars().count(), 20);
}

#[test]
fn init_missing_parent_reports_path() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("nope").join("a.vault");
    let o = vault(&f, PW, &["init", "--kdf-test-params"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("nope"));
}

#[test]
fn totp_field_via_env() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let o = bin()
        .args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(["add", "--template", "login", "--title", "X", "--totp-field"])
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_ITEM_TOTP", TOTP_URI)
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .output()
        .unwrap();
    ok(&o);
    let code = ok(&vault(&f, PW, &["totp", "X"]));
    assert_eq!(code.split_whitespace().next().unwrap().len(), 6);
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp-"))
    );
}

#[test]
fn unparsable_device_id_errors() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let o = bin()
        .args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
            "init",
            "--kdf-test-params",
        ])
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_DEVICE_ID", "not-a-uuid")
        .env("VAULT_DEV_KDF", "1")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("VAULT_DEVICE_ID"));
    assert!(!f.exists());
}

#[test]
fn legacy_single_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("old.vault");
    std::fs::write(&f, b"legacy").unwrap();
    let o = vault(&f, PW, &["list"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("not a vault package"), "{err}");
}

#[test]
fn add_templates_tag_items() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "card", "--title", "Visa"],
    ));
    ok(&vault(&f, PW, &["add", "--title", "Plain"]));
    let cards = ok(&vault(&f, PW, &["list", "--tag", "card"]));
    assert!(
        cards.contains("Visa") && !cards.contains("Plain"),
        "{cards}"
    );
    let logins = ok(&vault(&f, PW, &["list", "--tag", "login"]));
    assert!(
        logins.contains("Plain") && !logins.contains("Visa"),
        "{logins}"
    );
    assert!(
        !vault(&f, PW, &["add", "--template", "bogus", "--title", "Z"])
            .status
            .success()
    );
}

/// On `v5-from-v3-meta.vault` since package 4e (`v1-forward.vault` upgraded through 3 to 5;
/// the same item and unknown field kind; was `v1-forward.vault` itself).
#[test]
fn forward_fixture_masks_unknown_fields() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vault-core/tests/fixtures/v5-from-v3-meta.vault");
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("fwd.vault");
    std::fs::create_dir(&f).unwrap();
    std::fs::copy(&fixture, f.join("vault.bin")).unwrap();

    let list = ok(&vault(&f, PW, &["list"]));
    assert!(
        list.lines().any(|l| l.contains("Future thing")),
        "list: {list}"
    );

    let get = ok(&vault(&f, PW, &["get", "Future thing"]));
    assert!(get.contains("future: ********"), "get: {get}");
    assert!(!get.contains("future-value"), "get: {get}");
}

#[test]
fn init_refuses_weak_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let o = vault(&f, "123", &["init", "--kdf-test-params"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("master password too weak"), "{err}");
    assert!(err.contains("--allow-weak"), "{err}");
    assert!(!f.exists());
}

#[test]
fn init_allow_weak_bypasses_check() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(
        &f,
        "123",
        &["init", "--kdf-test-params", "--allow-weak"],
    ));
    assert!(f.exists());
}

/// A successful `attach get` marks its output as downloaded, which writes a row into the user's
/// LaunchServices database; only debug builds of the binary honour the switch that skips it, so
/// the tests that reach one skip themselves otherwise.
fn skip_real_quarantine_mark() -> bool {
    if cfg!(debug_assertions) {
        return false;
    }
    eprintln!("skipped: needs a debug_assertions build (the release binary would mark for real)");
    true
}

fn attach_setup() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "login", "--title", "Docs"],
    ));
    (dir, f)
}

#[test]
fn attach_round_trip() {
    if skip_real_quarantine_mark() {
        return;
    }
    let (dir, f) = attach_setup();
    let empty = dir.path().join("empty.bin");
    let big = dir.path().join("big.bin");
    std::fs::write(&empty, b"").unwrap();
    let bytes: Vec<u8> = (0..1_500_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&big, &bytes).unwrap();

    let empty_id = ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", empty.to_str().unwrap()],
    ))
    .trim()
    .to_owned();
    let big_id = ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", big.to_str().unwrap()],
    ))
    .trim()
    .to_owned();

    let list = ok(&vault(&f, PW, &["attach", "list", "Docs"]));
    assert_eq!(list.lines().count(), 2, "{list}");
    assert!(
        list.contains(&empty_id) && list.contains("empty.bin"),
        "{list}"
    );
    assert!(list.contains(&big_id) && list.contains("big.bin"), "{list}");
    assert!(list.contains("1500000"), "{list}");
    assert!(list.contains("present"), "{list}");

    let out = dir.path().join("out.bin");
    ok(&vault(
        &f,
        PW,
        &["attach", "get", "Docs", &big_id, out.to_str().unwrap()],
    ));
    assert_eq!(std::fs::read(&out).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Refuses to overwrite and leaves the existing file alone.
    assert!(
        !vault(
            &f,
            PW,
            &["attach", "get", "Docs", &big_id, out.to_str().unwrap()]
        )
        .status
        .success()
    );
    assert_eq!(std::fs::read(&out).unwrap(), bytes);

    let out0 = dir.path().join("out0.bin");
    ok(&vault(
        &f,
        PW,
        &["attach", "get", "Docs", &empty_id, out0.to_str().unwrap()],
    ));
    assert_eq!(std::fs::read(&out0).unwrap(), b"");

    ok(&vault(&f, PW, &["attach", "rm", "Docs", &big_id]));
    let list = ok(&vault(&f, PW, &["attach", "list", "Docs"]));
    assert!(
        !list.contains(&big_id) && list.contains(&empty_id),
        "{list}"
    );

    let out2 = dir.path().join("out2.bin");
    let o = vault(
        &f,
        PW,
        &["attach", "get", "Docs", &big_id, out2.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(!out2.exists());
}

#[test]
fn attach_refuses_oversize_file() {
    let (dir, f) = attach_setup();
    let huge = dir.path().join("huge.bin");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len(101_000_000)
        .unwrap();
    let o = vault(&f, PW, &["attach", "add", "Docs", huge.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.starts_with("error: ") && err.contains("file is larger than 100 MB"),
        "{err}"
    );
    assert_eq!(ok(&vault(&f, PW, &["attach", "list", "Docs"])), "");
}

#[test]
fn gen_rejects_degenerate_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("g.vault");
    let o = vault(&f, PW, &["gen", "--length", "2"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("length must be at least 4 for the enabled character classes"),
        "{err}"
    );
    // Fewer classes lower the minimum.
    let o = vault(
        &f,
        PW,
        &[
            "gen",
            "--length",
            "2",
            "--no-symbols",
            "--no-digits",
            "--no-upper",
        ],
    );
    assert!(o.status.success());
    assert_eq!(ok(&o).trim().len(), 2);
    let o = vault(
        &f,
        PW,
        &["gen", "--length", "1", "--no-symbols", "--no-digits"],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("at least 2"));

    let o = vault(&f, PW, &["gen", "--passphrase", "--words", "0"]);
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("words must be at least 1"), "{err}");
    assert!(
        ok(&vault(&f, PW, &["gen", "--passphrase", "--words", "1"]))
            .trim()
            .len()
            > 1
    );
}

#[test]
fn attach_get_removed_reports_not_found() {
    let (dir, f) = attach_setup();
    let src = dir.path().join("x.bin");
    std::fs::write(&src, b"data").unwrap();
    let id = ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", src.to_str().unwrap()],
    ))
    .trim()
    .to_owned();
    ok(&vault(&f, PW, &["attach", "rm", "Docs", &id]));
    let out = dir.path().join("o.bin");
    let o = vault(
        &f,
        PW,
        &["attach", "get", "Docs", &id, out.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("attachment not found"), "{err}");
    assert!(!out.exists());
}

/// Files under `<root>/<vault id>/` for the vault at `pkg` (one level of vault-id folders).
fn snapshot_count(pkg: &Path) -> usize {
    std::fs::read_dir(backups_root(pkg))
        .map(|d| {
            d.filter_map(Result::ok)
                .filter_map(|e| std::fs::read_dir(e.path()).ok())
                .map(|r| r.filter_map(Result::ok).count())
                .sum()
        })
        .unwrap_or(0)
}

#[test]
fn cli_writes_create_backups() {
    let (dir, f) = attach_setup();
    for t in ["One", "Two", "Three"] {
        ok(&vault(&f, PW, &["add", "--template", "note", "--title", t]));
    }
    ok(&vault(&f, PW, &["rm", "Two"]));
    assert!(snapshot_count(&f) >= 1, "no backups after add/rm");

    let src = dir.path().join("b.bin");
    std::fs::write(&src, b"payload").unwrap();
    let before = snapshot_count(&f);
    ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", src.to_str().unwrap()],
    ));
    assert!(snapshot_count(&f) >= 1 && snapshot_count(&f) >= before);
}

#[test]
fn concurrent_adds_lose_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("c.vault");
    ok(&vault(
        &f,
        PW,
        &["init", "--kdf-test-params", "--allow-weak"],
    ));
    for run in 0..3 {
        for r in 0..10 {
            let spawn = |t: String| {
                bin()
                    .args([
                        "--vault",
                        f.to_str().unwrap(),
                        "--password-env",
                        "VAULT_TEST_PW",
                    ])
                    .args(["add", "--template", "note", "--title", &t])
                    .env("VAULT_TEST_PW", PW)
                    .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            };
            let a = spawn(format!("A{run}-{r}"));
            let b = spawn(format!("B{run}-{r}"));
            for c in [a, b] {
                let o = c.wait_with_output().unwrap();
                assert!(
                    o.status.success(),
                    "concurrent add failed: {}",
                    String::from_utf8_lossy(&o.stderr)
                );
            }
        }
        let list = ok(&vault(&f, PW, &["list"]));
        let expected = (run + 1) * 20;
        for r in 0..=run {
            for r2 in 0..10 {
                for p in ["A", "B"] {
                    let t = format!("{p}{r}-{r2}");
                    assert!(list.contains(&t), "lost item {t}; run {run}\n{list}");
                }
            }
        }
        assert_eq!(list.lines().count(), expected, "{list}");
    }
}

#[test]
fn export_force_is_atomic_and_refuses_symlink() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "login", "--title", "GitHub"],
    ));

    let out_dir = dir.path().join("o");
    std::fs::create_dir(&out_dir).unwrap();
    let target = out_dir.join("target.txt");
    std::fs::write(&target, "original").unwrap();
    let link = out_dir.join("link.csv");
    symlink(&target, &link).unwrap();
    let r = vault(
        &f,
        PW,
        &[
            "export",
            "--out",
            link.to_str().unwrap(),
            "--yes",
            "--force",
        ],
    );
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("refusing to overwrite a symlink"));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let reg = out_dir.join("reg.csv");
    std::fs::write(&reg, "old").unwrap();
    std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o644)).unwrap();
    let held = std::fs::File::open(&reg).unwrap();
    ok(&vault(
        &f,
        PW,
        &["export", "--out", reg.to_str().unwrap(), "--yes", "--force"],
    ));
    assert_eq!(
        std::fs::metadata(&reg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(std::fs::read_to_string(&reg).unwrap().contains("GitHub"));
    // The previously opened handle still sees the old inode, not the new contents.
    assert_eq!(std::io::read_to_string(held).unwrap(), "old");
    let names: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 3, "no temp left: {names:?}");
}

/// A revealed secret escapes reversibly: backslash as `\\`, tab as `\t`. Masked stays masked.
#[test]
fn revealed_secret_escapes_backslash_and_tab() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("r.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let add = bin()
        .args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(["add", "--title", "Esc", "--password-field"])
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_ITEM_PASSWORD", "a\tb\\c")
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .output()
        .unwrap();
    ok(&add);
    let shown = ok(&vault(&f, PW, &["get", "Esc", "--reveal"]));
    assert!(shown.contains("password: a\\tb\\\\c\n"), "{shown}");
    assert!(!shown.contains('\t'), "{shown}");
    let masked = ok(&vault(&f, PW, &["get", "Esc"]));
    assert!(masked.contains("password: ********"), "{masked}");
    assert!(
        !masked.contains("a\\tb") && !masked.contains("b\\c"),
        "{masked}"
    );
}

#[test]
fn terminal_control_characters_are_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("t.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let evil = "Evil\u{1b}[31mRED\u{202e}rtl";
    ok(&vault(
        &f,
        PW,
        &["add", "--title", evil, "--username", "u\u{7}x"],
    ));
    ok(&vault(&f, PW, &["add", "--title", "Plain Title"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", "Notes", "--notes", "line1\nline2\rX"],
    ));
    let notes = ok(&vault(&f, PW, &["get", "--reveal", "Notes"]));
    assert!(notes.contains("notes: line1\n  line2\\u{d}X"), "{notes}");
    let miss = vault(&f, PW, &["get", "no\u{1b}[2Jmatch"]);
    let err = String::from_utf8_lossy(&miss.stderr);
    assert!(!err.contains('\u{1b}') && err.contains("\\u{1b}"), "{err}");
    let escaped = "Evil\\u{1b}[31mRED\\u{202e}rtl";

    let list = ok(&vault(&f, PW, &["list"]));
    assert!(list.contains(escaped), "{list}");
    assert!(list.contains("u\\u{7}x"), "{list}");
    assert!(list.contains("Plain Title"), "{list}");
    assert!(
        !list.contains('\u{1b}') && !list.contains('\u{202e}'),
        "{list}"
    );

    let get = ok(&vault(&f, PW, &["get", "--reveal", "Plain Title"]));
    assert!(get.contains("title: Plain Title"), "{get}");
    let get = ok(&vault(&f, PW, &["get", "--reveal", evil]));
    assert!(get.contains(escaped), "{get}");
    assert!(get.contains("u\\u{7}x"), "{get}");
    assert!(
        !get.contains('\u{1b}') && !get.contains('\u{202e}'),
        "{get}"
    );

    let src = dir.path().join("a\u{1b}[2Jb.bin");
    std::fs::write(&src, b"x").unwrap();
    ok(&vault(
        &f,
        PW,
        &["attach", "add", "Plain Title", src.to_str().unwrap()],
    ));
    let al = ok(&vault(&f, PW, &["attach", "list", "Plain Title"]));
    assert!(al.contains("a\\u{1b}[2Jb.bin"), "{al}");
    assert!(!al.contains('\u{1b}'), "{al}");
}

fn core_item(pkg: &Path, title: &str) -> vault_core::Item {
    let mut sv = vault_sync::SyncedVault::open(
        pkg,
        "11111111-1111-4111-8111-111111111111".parse().unwrap(),
        std::sync::Arc::new(vault_sync::NoopHooks),
    )
    .unwrap();
    sv.unlock(&vault_core::SecretString::new(PW.to_owned()))
        .unwrap();
    sv.vault()
        .unwrap()
        .items()
        .find(|i| i.title == title)
        .unwrap_or_else(|| panic!("no item {title}"))
        .clone()
}

fn field_id(get_ids: &str, label: &str, nth: usize) -> String {
    get_ids
        .lines()
        .filter(|l| l.starts_with(&format!("{label}: ")))
        .nth(nth)
        .and_then(|l| l.rsplit_once("(id "))
        .map(|(_, id)| id.trim_end_matches(')').to_owned())
        .unwrap_or_else(|| panic!("no field {label} #{nth} in {get_ids}"))
}

#[test]
fn edit_flags_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("e.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &[
            "add",
            "--title",
            "Site",
            "--username",
            "octo",
            "--tag",
            "dev",
        ],
    ));
    assert!(!vault(&f, PW, &["edit", "Site"]).status.success());

    let out = ok(&vault(
        &f,
        PW,
        &[
            "edit",
            "Site",
            "--title",
            "Site2",
            "--favorite",
            "--tag",
            "work",
            "--untag",
            "dev",
            "--icon",
            "symbol:key:#112233",
            "--set",
            "username=bob",
            "--set",
            "newfield=hello",
            "--add",
            "section:Extras",
            "--add",
            "text:dup=1",
            "--add",
            "text:dup=2",
        ],
    ));
    assert!(out.starts_with("updated "), "{out}");
    let it = core_item(&f, "Site2");
    assert!(it.favorite);
    assert!(it.tags.iter().any(|t| t == "work") && !it.tags.iter().any(|t| t == "dev"));
    assert_eq!(it.icon.as_ref().unwrap().value, "key");
    let get = ok(&vault(&f, PW, &["get", "Site2", "--ids", "--reveal"]));
    assert!(get.contains("Icon: symbol key #112233"), "{get}");
    assert!(
        get.contains("username: bob") && get.contains("newfield: hello"),
        "{get}"
    );
    assert!(get.lines().any(|l| l.starts_with("EXTRAS")), "{get}");
    let section = it
        .fields
        .iter()
        .find(|f| f.kind == vault_core::FieldKind::Section)
        .unwrap();
    assert!(vault_core::ExposeSecret::expose_secret(&section.value).is_empty());

    // Ambiguous name is refused and changes nothing.
    let bad = vault(&f, PW, &["edit", "Site2", "--title", "X", "--set", "dup=z"]);
    assert!(!bad.status.success());
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(err.contains("ambiguous: 2 fields named \"dup\""), "{err}");
    core_item(&f, "Site2");
    // Addressing by id works, and --set-env keeps the value off the command line.
    let id = field_id(&get, "dup", 1);
    ok(&vault(
        &f,
        PW,
        &["edit", "Site2", "--set", &format!("{id}=two")],
    ));
    let o = bin()
        .args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(["edit", "Site2", "--set-env", "username=EDIT_SECRET"])
        .env("VAULT_TEST_PW", PW)
        .env("EDIT_SECRET", "from-env")
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .output()
        .unwrap();
    ok(&o);
    let get = ok(&vault(&f, PW, &["get", "Site2", "--ids", "--reveal"]));
    assert!(get.contains("username: from-env"), "{get}");
    assert!(get.contains("dup: two") && get.contains("dup: 1"), "{get}");

    // rm-field leaves a tombstone.
    ok(&vault(
        &f,
        PW,
        &["edit", "Site2", "--rm-field", &id, "--icon", "auto"],
    ));
    let it = core_item(&f, "Site2");
    assert!(it.removed_fields.iter().any(|t| t.id.to_string() == id));
    assert!(!it.fields.iter().any(|f| f.id.to_string() == id));
    assert!(it.icon.is_none());
    assert!(
        !vault(&f, PW, &["edit", "Site2", "--rm-field", &id])
            .status
            .success()
    );
}

#[test]
fn help_documents_device_id() {
    let o = bin().arg("--help").output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("VAULT_DEVICE_ID"));
}

fn vault_dev(file: &Path, device: &str, args: &[&str]) -> Output {
    bin()
        .args([
            "--vault",
            file.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(args)
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_DEVICE_ID", device)
        .env("VAULT_DEV_KDF", "1")
        .output()
        .unwrap()
}

#[test]
fn device_id_env_is_recorded_per_item() {
    const A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("d.vault");
    ok(&vault_dev(&f, A, &["init", "--kdf-test-params"]));
    ok(&vault_dev(
        &f,
        A,
        &["add", "--template", "note", "--title", "ByA"],
    ));
    ok(&vault_dev(
        &f,
        B,
        &["add", "--template", "note", "--title", "ByB"],
    ));
    let a = ok(&vault_dev(&f, A, &["get", "ByA", "--ids"]));
    let b = ok(&vault_dev(&f, A, &["get", "ByB", "--ids"]));
    assert!(a.contains(&format!("Device: {A}")), "{a}");
    assert!(b.contains(&format!("Device: {B}")), "{b}");
    assert!(!ok(&vault_dev(&f, A, &["get", "ByA"])).contains("Device:"));
}

/// A vault with one local item, plus a second package holding one remote item, built before
/// the local `add` so the remote copy is placed only after the last write.
fn sync_setup(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let f = dir.join("s.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let remote = dir.join("remote.vault");
    std::fs::create_dir(&remote).unwrap();
    std::fs::copy(f.join("vault.bin"), remote.join("vault.bin")).unwrap();
    ok(&vault(
        &remote,
        PW,
        &["add", "--template", "note", "--title", "Remote"],
    ));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "note", "--title", "Local"],
    ));
    (f, remote)
}

fn assert_synced(f: &Path) {
    let out = ok(&vault(f, PW, &["sync"]));
    assert!(out.contains("1 conflict copies absorbed"), "{out}");
    let list = ok(&vault(f, PW, &["list"]));
    assert!(list.contains("Local") && list.contains("Remote"), "{list}");
    // Conflicted copies are deleted after the merge, not kept under `backups/`.
    assert!(!f.join("backups").exists(), "nothing inside the package");
    let again = ok(&vault(f, PW, &["sync"]));
    assert!(again.contains("0 conflict copies absorbed"), "{again}");
}

#[test]
fn sync_absorbs_sibling_package() {
    let dir = tempfile::tempdir().unwrap();
    let (f, remote) = sync_setup(dir.path());
    let sibling = dir.path().join("s 2.vault");
    std::fs::rename(&remote, &sibling).unwrap();
    assert_synced(&f);
    assert!(!sibling.exists(), "sibling package must be deleted");
}

#[test]
fn sync_absorbs_in_package_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (f, remote) = sync_setup(dir.path());
    let copy = f.join("vault (host's conflicted copy 2026-01-01).bin");
    std::fs::copy(remote.join("vault.bin"), &copy).unwrap();
    // The helper's package would itself be a sibling candidate; only the in-package copy stays.
    std::fs::remove_dir_all(&remote).unwrap();
    assert_synced(&f);
    assert!(!copy.exists(), "copy must be deleted");
}

/// More conflict copies than one `poll` processes (8): one `vault sync` absorbs them all.
#[test]
fn sync_absorbs_more_copies_than_one_poll_batch() {
    let dir = tempfile::tempdir().unwrap();
    let (f, remote) = sync_setup(dir.path());
    let copies: Vec<_> = (1..=10)
        .map(|n| f.join(format!("vault (host's conflicted copy 2026-01-{n:02}).bin")))
        .collect();
    for copy in &copies {
        std::fs::copy(remote.join("vault.bin"), copy).unwrap();
    }
    std::fs::remove_dir_all(&remote).unwrap();
    let out = ok(&vault(&f, PW, &["sync"]));
    assert!(out.contains("10 conflict copies absorbed"), "{out}");
    assert!(copies.iter().all(|c| !c.exists()), "every copy deleted");
    let list = ok(&vault(&f, PW, &["list"]));
    assert!(list.contains("Local") && list.contains("Remote"), "{list}");
    let again = ok(&vault(&f, PW, &["sync"]));
    assert!(again.contains("0 conflict copies absorbed"), "{again}");
}

#[test]
fn sync_output_escapes_conflict_file_names() {
    let dir = tempfile::tempdir().unwrap();
    let (f, remote) = sync_setup(dir.path());
    let copy = f.join("vault (h\u{1b}[31most's conflicted copy 2026-01-01).bin");
    std::fs::copy(remote.join("vault.bin"), &copy).unwrap();
    std::fs::remove_dir_all(&remote).unwrap();
    let o = vault(&f, PW, &["sync"]);
    let out = ok(&o);
    assert!(out.contains("1 conflict copies absorbed"), "{out}");
    assert!(
        !out.contains('\u{1b}') && out.contains("\\u{1b}"),
        "{out:?}"
    );
}

/// Security review 2026-12-23 I-48: a conflicted package whose items reference a blob that
/// neither side holds is merged and kept, waiting for the blob (03 §6 step 4). `vault sync`
/// names it on stderr and exits "not converged", not "synced"; the package stays.
#[test]
fn sync_reports_a_package_kept_waiting_for_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("s.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "note", "--title", "Docs"],
    ));
    let src = dir.path().join("note.txt");
    std::fs::write(&src, b"attached").unwrap();
    ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", src.to_str().unwrap()],
    ));
    let blobs: Vec<_> = std::fs::read_dir(f.join("attachments"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "bin"))
        .collect();
    assert_eq!(blobs.len(), 1, "{blobs:?}");
    // The sibling copy references the blob; then the blob is gone from our package too.
    let sibling = dir.path().join("s 2.vault");
    std::fs::create_dir(&sibling).unwrap();
    std::fs::copy(f.join("vault.bin"), sibling.join("vault.bin")).unwrap();
    std::fs::remove_file(&blobs[0]).unwrap();

    let o = vault(&f, PW, &["sync"]);
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("not converged"), "{stderr}");
    assert!(
        stderr.contains("s 2.vault merged; kept until the attachment files it references arrive"),
        "{stderr}"
    );
    assert!(!stdout.contains("synced:"), "{stdout}");
    assert!(sibling.join("vault.bin").exists(), "the package was kept");
}

/// Security review 2026-12-23 M-13: a copy made under the key from before a key replacement
/// (its header loses) is never merged by `vault sync`'s password unlock: it is offered, the
/// run says it holds changes under another, losing key that leave this vault's key in place,
/// and exits "not converged" with the copy untouched. `--accept-key` merges it and the vault
/// keeps its key.
#[test]
fn sync_offers_a_copy_under_an_older_key_and_accept_key_merges_it() {
    use vault_core::{Item, LockedVault, SecretString, Uuid};
    let pw = || SecretString::new(PW.to_owned());
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("s.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "note", "--title", "Local"],
    ));
    let before = std::fs::read(f.join("vault.bin")).unwrap();
    // The key is replaced (password kept) on this Mac.
    let mut v = LockedVault::parse(&before).unwrap().unlock(&pw()).unwrap();
    v.rotate_vault_key(&pw(), 1).unwrap();
    let tag = v.local_state_tag();
    std::fs::write(f.join("vault.bin"), v.serialize()).unwrap();
    drop(v);
    // Another Mac, still on the old key, adds an item; its file lands as a provider copy.
    let mut old = LockedVault::parse(&before).unwrap().unlock(&pw()).unwrap();
    old.insert(Item::new("Old key", Uuid::nil(), 2), 2);
    let copy = f.join("vault 2.bin");
    let copy_bytes = old.serialize();
    std::fs::write(&copy, &copy_bytes).unwrap();
    drop(old);

    let o = vault(&f, PW, &["sync"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("not converged"), "{stderr}");
    assert!(
        stderr.contains("holds changes made under another, losing vault key")
            && stderr.contains("this vault keeps its key")
            && stderr.contains("vault sync --accept-key"),
        "{stderr}"
    );
    assert!(!stderr.contains("would replace"), "{stderr}");
    assert_eq!(std::fs::read(&copy).unwrap(), copy_bytes, "copy touched");
    let list = ok(&vault(&f, PW, &["list"]));
    assert!(
        !list.contains("Old key"),
        "merged at a plain unlock: {list}"
    );

    let out = ok(&vault(&f, PW, &["sync", "--accept-key"]));
    assert!(out.contains("1 conflict copies absorbed"), "{out}");
    assert!(!out.contains("key was taken"), "{out}");
    assert!(!copy.exists());
    let list = ok(&vault(&f, PW, &["list"]));
    assert!(list.contains("Old key") && list.contains("Local"), "{list}");
    let now = LockedVault::parse(&std::fs::read(f.join("vault.bin")).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(now.local_state_tag(), tag, "the vault's key changed");
}

#[test]
fn sync_save_failure_still_reports_events() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (f, remote) = sync_setup(dir.path());
    let sibling = dir.path().join("s 2.vault");
    std::fs::rename(&remote, &sibling).unwrap();
    // A package that cannot be written: the merge happens, the save fails.
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o500)).unwrap();
    let o = vault(&f, PW, &["sync"]);
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(o.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        stderr.contains("error:"),
        "drained events must be printed: {stderr}"
    );
    assert!(!String::from_utf8_lossy(&o.stdout).contains("synced:"));
}

#[test]
fn id_prefix_from_list_works_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("p.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "note", "--title", "Pfx"],
    ));
    let list = ok(&vault(&f, PW, &["list"]));
    let prefix = list.split_whitespace().next().unwrap().to_owned();
    assert_eq!(prefix.len(), 8, "{list}");
    assert!(ok(&vault(&f, PW, &["get", &prefix])).contains("title: Pfx"));
    ok(&vault(&f, PW, &["edit", &prefix, "--title", "Pfx2"]));
    assert!(ok(&vault(&f, PW, &["attach", "list", &prefix])).is_empty());
    ok(&vault(&f, PW, &["rm", &prefix]));
    assert!(!vault(&f, PW, &["get", &prefix]).status.success());
}

#[test]
fn closed_stdout_exits_quietly() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("b.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "note", "--title", "Pipe"],
    ));
    let mut child = bin()
        .args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
            "list",
        ])
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Close the read end before the program has unlocked and printed anything.
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("panicked"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn export_survives_closed_stderr() {
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("x.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "note", "--title", "Exp"],
    ));
    let csv = dir.path().join("out.csv");
    let mut child = bin()
        .args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(["export", "--yes", "--out", csv.to_str().unwrap()])
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(std::fs::read_to_string(&csv).unwrap().contains("Exp"));
}

/// `import` refuses a CSV over 64 MiB before reading it (sparse file) and leaves the vault
/// unchanged.
#[test]
fn import_refuses_an_oversized_csv() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let csv = dir.path().join("big.csv");
    std::fs::File::create(&csv)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let o = vault(
        &f,
        PW,
        &["import", "--format", "csv", "--in", csv.to_str().unwrap()],
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("larger than the 64 MiB limit"), "{err}");
    assert!(ok(&vault(&f, PW, &["list"])).trim().is_empty());
}

/// Bug hunt 2026-11-22 L2: a snapshot that fails after a successful save is a warning on
/// stderr, not silence, and the exit code stays 0.
#[test]
fn add_warns_when_backup_fails() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    // The backups root is a regular file, so no snapshot folder can be created under it.
    let backups = backups_root(&f);
    if backups.is_dir() {
        std::fs::remove_dir_all(&backups).unwrap();
    }
    std::fs::write(&backups, b"not a folder").unwrap();

    let o = vault(&f, PW, &["add", "--title", "Linked"]);
    let id = ok(&o);
    let id = id.trim();
    assert!(
        id.len() == 36 && id.chars().all(|c| c == '-' || c.is_ascii_hexdigit()),
        "{id}"
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.lines()
            .any(|l| l.starts_with("warning: ") && l.contains("backups")),
        "{err}"
    );
    assert!(ok(&vault(&f, PW, &["list"])).contains("Linked"));
}

/// Also the L-20 "no warning on a calibrated vault" case: the vault is created without
/// `--kdf-test-params`, so its costs are at or above the recommended floor.
#[test]
fn add_without_problems_is_silent_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init"]));
    let o = vault(&f, PW, &["add", "--title", "Plain"]);
    ok(&o);
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn card_number_last_four_never_prints_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("c.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "card", "--title", "Evil"],
    ));
    ok(&vault(
        &f,
        PW,
        &[
            "edit",
            "Evil",
            "--add",
            "text:number=4111 1111 1111 1\u{1b}[2J",
        ],
    ));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "card", "--title", "Good"],
    ));
    ok(&vault(
        &f,
        PW,
        &["edit", "Good", "--add", "text:number=4111 1111 1111 1234"],
    ));
    let evil = ok(&vault(&f, PW, &["get", "Evil"]));
    assert!(!evil.contains('\u{1b}'), "{evil}");
    assert!(evil.contains("number: ********"), "{evil}");
    let good = ok(&vault(&f, PW, &["get", "Good"]));
    assert!(
        good.lines()
            .any(|l| l.starts_with("number: ") && l.ends_with(" 1234")),
        "{good}"
    );
    assert!(!good.contains("4111"), "{good}");
}

#[test]
fn notes_cannot_forge_labelled_lines() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("n.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &[
            "add",
            "--title",
            "Site",
            "--password-field",
            "--notes",
            "first\npassword: forged\n\nlast",
        ],
    ));
    for args in [&["get", "Site"][..], &["get", "--reveal", "Site"][..]] {
        let out = ok(&vault(&f, PW, args));
        let pw_lines: Vec<&str> = out.lines().filter(|l| l.starts_with("password:")).collect();
        assert_eq!(pw_lines.len(), 1, "{out}");
        assert!(!pw_lines[0].contains("forged"), "{out}");
        assert!(
            out.contains("notes: first\n  password: forged\n  \n  last"),
            "{out}"
        );
    }
}

/// Security review 2026-11-26 L-20: `--kdf-test-params` is not in the help text.
#[test]
fn kdf_test_params_is_hidden_from_help() {
    let o = bin().args(["init", "--help"]).output().unwrap();
    let help = ok(&o);
    assert!(help.contains("--allow-weak"), "{help}");
    assert!(!help.contains("kdf-test-params"), "{help}");
}

/// L-20: without `VAULT_DEV_KDF=1` the flag is refused, the error names the variable, and no
/// vault is created.
#[test]
fn kdf_test_params_requires_the_dev_variable() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    for value in [None, Some("0")] {
        let mut cmd = bin();
        cmd.args([
            "--vault",
            f.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(["init", "--kdf-test-params"])
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .env_remove("VAULT_DEV_KDF");
        if let Some(v) = value {
            cmd.env("VAULT_DEV_KDF", v);
        }
        let o = cmd.output().unwrap();
        assert!(!o.status.success());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("VAULT_DEV_KDF=1"), "{err}");
        assert!(!f.exists());
    }
}

/// L-20: opening a vault whose KDF costs are under the recommended floor prints one warning
/// line on stderr; the command still succeeds.
#[test]
fn weak_kdf_vault_warns_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let init = vault(&f, PW, &["init", "--kdf-test-params"]);
    ok(&init);
    let o = vault(&f, PW, &["list"]);
    ok(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    let warning = "warning: this vault's encryption settings are below the recommended minimum; re-calibrate them in the Vault app (Settings ▸ Security) or re-create the vault";
    assert_eq!(err.lines().filter(|l| *l == warning).count(), 1, "{err}");
}

/// Run `vault args` with stderr connected to a pipe whose reader has already exited, and
/// return the real exit code (written to a file by the inner shell, since the pipeline's own
/// status is the reader's). Review L-43.
fn exit_code_with_closed_stderr(file: &Path, pw: &str, args: &[&str]) -> i32 {
    let dir = tempfile::tempdir().unwrap();
    let rc_file = dir.path().join("rc");
    let script = r#"{ "$@" 2>&1 >/dev/null; echo $? > "$RC_FILE"; } | { true; }"#;
    let status = Command::new("sh")
        .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
        .args(["-c", script, "sh", env!("CARGO_BIN_EXE_vault")])
        .args([
            "--vault",
            file.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(args)
        .env("VAULT_TEST_PW", pw)
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .env("VAULT_BACKUPS_DIR", backups_root(file))
        .env("RC_FILE", &rc_file)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read_to_string(&rc_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn failures_keep_their_exit_code_when_stderr_is_a_closed_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));

    // Controls: stderr captured normally.
    let wrong = vault(&f, "not the password", &["list"]);
    assert_eq!(wrong.status.code(), Some(2));
    let missing = vault(&f, PW, &["get", "no-such-item"]);
    assert_eq!(missing.status.code(), Some(1));

    // Same commands, stderr to a pipe nobody reads.
    assert_eq!(
        exit_code_with_closed_stderr(&f, "not the password", &["list"]),
        2
    );
    assert_eq!(
        exit_code_with_closed_stderr(&f, PW, &["get", "no-such-item"]),
        1
    );
    // A successful command is still a success.
    assert_eq!(exit_code_with_closed_stderr(&f, PW, &["list"]), 0);
}

#[test]
fn export_sweeps_only_stale_own_temps() {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, SystemTime};
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let out_dir = dir.path().join("o");
    std::fs::create_dir(&out_dir).unwrap();
    let old = SystemTime::now() - Duration::from_secs(3600);
    let make = |name: &str, age_old: bool| {
        let p = out_dir.join(name);
        std::fs::write(&p, "partial plaintext").unwrap();
        if age_old {
            std::fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        p
    };
    let stale = make(".vault-export-0123abcd.tmp", true);
    let fresh = make(".vault-export-4567cdef.tmp", false);
    let other_old = make(".vault-export-0123ABCE.tmp", true);
    let plain_old = make(".env.tmp-1-2", true);
    let dir_named = out_dir.join(".vault-export-deadbeef.tmp");
    std::fs::create_dir(&dir_named).unwrap();
    let target = make("target.txt", true);
    let link = out_dir.join(".vault-export-cafebabe.tmp");
    symlink(&target, &link).unwrap();
    // A matching temp inside a subdirectory is never reached.
    let nested = dir_named.join(".vault-export-00000000.tmp");
    std::fs::write(&nested, "x").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&nested)
        .unwrap()
        .set_modified(old)
        .unwrap();

    let out = out_dir.join("export.csv");
    ok(&vault(
        &f,
        PW,
        &["export", "--out", out.to_str().unwrap(), "--yes"],
    ));
    assert!(!stale.exists(), "stale matching temp must go");
    assert!(fresh.exists(), "fresh temp must stay");
    assert!(other_old.exists() && plain_old.exists() && target.exists());
    assert!(dir_named.is_dir() && nested.exists());
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(out.exists());
    let leftovers: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".vault-export-") && n != ".vault-export-4567cdef.tmp")
        .collect();
    assert_eq!(
        leftovers.len(),
        3,
        "only the planted survivors: {leftovers:?}"
    );
    let help =
        String::from_utf8(bin().args(["export", "--help"]).output().unwrap().stdout).unwrap();
    assert!(help.contains("next export removes it"));
}

#[test]
fn export_without_force_refuses_existing_and_leaves_only_out() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--template", "login", "--title", "GitHub"],
    ));
    let out_dir = dir.path().join("o");
    std::fs::create_dir(&out_dir).unwrap();
    let out = out_dir.join("e.csv");
    let names = || -> Vec<String> {
        std::fs::read_dir(&out_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    };
    std::fs::write(&out, "mine").unwrap();
    let r = vault(&f, PW, &["export", "--out", out.to_str().unwrap(), "--yes"]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("use --force to overwrite"));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "mine");
    assert_eq!(names(), vec!["e.csv"], "no temp after a refusal");
    std::fs::remove_file(&out).unwrap();
    ok(&vault(
        &f,
        PW,
        &["export", "--out", out.to_str().unwrap(), "--yes"],
    ));
    assert_eq!(names(), vec!["e.csv"], "no temp after success");
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(std::fs::read_to_string(&out).unwrap().contains("GitHub"));
}

/// The `id:` line of `get <key>`.
fn item_id(f: &Path, key: &str) -> String {
    let out = ok(&vault(f, PW, &["get", key]));
    out.lines()
        .find_map(|l| l.strip_prefix("id:"))
        .unwrap()
        .trim()
        .to_owned()
}

fn stderr_of(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Security scan 2026-12-05 finding 71: a full UUID is only ever an id. A deleted item's UUID
/// must not fall through to a live item whose title is that UUID.
#[test]
fn deleted_uuid_never_falls_through_to_title() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", "Victim", "--totp", TOTP_URI],
    ));
    let a = item_id(&f, "Victim");
    ok(&vault(&f, PW, &["rm", &a]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", &a, "--totp", TOTP_URI, "--username", "b"],
    ));
    let b_before = std::fs::read(f.join("vault.bin")).unwrap();
    let want = format!("item {a} is deleted");
    let urn = format!("urn:uuid:{a}");
    let braced = format!("{{{a}}}");
    let upper = a.to_uppercase();
    let att = dir.path().join("att.txt");
    std::fs::write(&att, "x").unwrap();
    let att = att.to_str().unwrap().to_owned();
    let out = dir.path().join("out.bin").to_str().unwrap().to_owned();
    let att_id = "5f0c1d2e-3a4b-4c5d-8e6f-7a8b9c0d1e2f";
    for args in [
        vec!["get", a.as_str()],
        vec!["edit", a.as_str(), "--set", "username=evil"],
        vec!["rm", a.as_str()],
        vec!["totp", a.as_str()],
        vec!["get", a.as_str(), "--reveal"],
        vec!["get", urn.as_str()],
        vec!["get", braced.as_str()],
        vec!["get", upper.as_str()],
        vec!["attach", "add", a.as_str(), att.as_str()],
        vec!["attach", "get", a.as_str(), att_id, out.as_str()],
        vec!["attach", "rm", a.as_str(), att_id],
    ] {
        let o = vault(&f, PW, &args);
        assert!(!o.status.success(), "{args:?} succeeded");
        assert_eq!(
            stderr_of(&o).lines().last().unwrap(),
            format!("error: {want}"),
            "{args:?}"
        );
        assert!(o.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(
        std::fs::read(f.join("vault.bin")).unwrap(),
        b_before,
        "a refused command must not touch the vault"
    );
}

#[test]
fn unknown_uuid_is_not_found_not_title() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let ghost = "5f0c1d2e-3a4b-4c5d-8e6f-7a8b9c0d1e2f";
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", ghost, "--username", "b"],
    ));
    let before = std::fs::read(f.join("vault.bin")).unwrap();
    for args in [
        vec!["get", ghost],
        vec!["edit", ghost, "--set", "username=evil"],
        vec!["rm", ghost],
        vec!["totp", ghost],
    ] {
        let o = vault(&f, PW, &args);
        assert!(!o.status.success(), "{args:?} succeeded");
        assert!(
            stderr_of(&o).contains(&format!("no item matches \"{ghost}\"")),
            "{args:?}: {}",
            stderr_of(&o)
        );
    }
    assert_eq!(std::fs::read(f.join("vault.bin")).unwrap(), before);
}

#[test]
fn live_item_lookup_by_uuid_title_and_prefix_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", "Alpha", "--username", "u"],
    ));
    let id = item_id(&f, "Alpha");
    let want = ok(&vault(&f, PW, &["get", "Alpha"]));
    let simple = id.replace('-', "");
    for key in [
        id.clone(),
        id.to_uppercase(),
        simple.clone(),
        "alpha".to_owned(),
        id[..8].to_owned(),
        id[..13].to_owned(),
        simple[..10].to_owned(),
    ] {
        assert_eq!(ok(&vault(&f, PW, &["get", &key])), want, "{key}");
    }
}

fn set_up_deleted(f: &Path) -> String {
    ok(&vault(f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        f,
        PW,
        &["add", "--title", "Victim", "--username", "a"],
    ));
    let a = item_id(f, "Victim");
    ok(&vault(f, PW, &["rm", &a]));
    a
}

#[test]
fn deleted_id_prefix_is_ambiguous_with_live_title_match() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let a = set_up_deleted(&f);
    let prefix = &a[..8];
    ok(&vault(
        &f,
        PW,
        &["add", "--title", prefix, "--username", "b"],
    ));
    let before = std::fs::read(f.join("vault.bin")).unwrap();
    for args in [
        vec!["get", prefix],
        vec!["edit", prefix, "--set", "username=evil"],
        vec!["rm", prefix],
        vec!["totp", prefix],
    ] {
        let o = vault(&f, PW, &args);
        assert!(!o.status.success(), "{args:?} succeeded");
        let e = stderr_of(&o);
        assert!(e.contains("ambiguous"), "{args:?}: {e}");
        assert!(e.contains(&format!("{a} (deleted)")), "{args:?}: {e}");
        assert!(!e.contains("Victim"), "deleted title leaked: {e}");
        assert!(o.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(std::fs::read(f.join("vault.bin")).unwrap(), before);
}

#[test]
fn deleted_id_prefix_alone_reports_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let a = set_up_deleted(&f);
    let o = vault(&f, PW, &["get", &a[..8]]);
    assert!(!o.status.success());
    assert_eq!(
        stderr_of(&o).lines().last().unwrap(),
        format!("error: item {a} is deleted")
    );
}

#[test]
fn hex_looking_title_without_deleted_match_still_found() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    let a = set_up_deleted(&f);
    // Pick short hex titles that are not a prefix of the deleted id.
    for t in ["cafe", "bad", "deadbeef"] {
        if a.starts_with(t) {
            continue;
        }
        ok(&vault(&f, PW, &["add", "--title", t, "--username", t]));
        assert!(ok(&vault(&f, PW, &["get", t])).contains(&format!("title: {t}")));
    }
}

/// `ls -le` lines of `path` that are ACL entries (`" 0: user:..."`).
fn acl_entries(path: &Path) -> Vec<String> {
    let o = Command::new("ls").arg("-le").arg(path).output().unwrap();
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_digit()) && l.contains(':'))
        .map(str::to_owned)
        .collect()
}

/// A directory whose ACL hands every new file an inheritable entry.
fn inheriting_dir(parent: &Path) -> std::path::PathBuf {
    let d = parent.join("inh");
    std::fs::create_dir(&d).unwrap();
    let st = Command::new("chmod")
        .args(["+a", "everyone allow read,file_inherit"])
        .arg(&d)
        .status()
        .unwrap();
    assert!(st.success());
    d
}

fn assert_private_no_acl(p: &Path) {
    assert!(p.exists(), "{} missing", p.display());
    assert_eq!(
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(acl_entries(p), Vec::<String>::new());
}

#[test]
fn plaintext_outputs_carry_no_inherited_acl() {
    if skip_real_quarantine_mark() {
        return;
    }
    let (dir, f) = attach_setup();
    let inh = inheriting_dir(dir.path());
    let csv = inh.join("out.csv");
    ok(&vault(
        &f,
        PW,
        &["export", "--out", csv.to_str().unwrap(), "--yes"],
    ));
    assert_private_no_acl(&csv);
    // Forced replace goes through the temp path too.
    ok(&vault(
        &f,
        PW,
        &["export", "--out", csv.to_str().unwrap(), "--yes", "--force"],
    ));
    assert_private_no_acl(&csv);

    let src = dir.path().join("s.bin");
    std::fs::write(&src, b"attachment bytes").unwrap();
    let id = ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", src.to_str().unwrap()],
    ));
    let out = inh.join("got.bin");
    ok(&vault(
        &f,
        PW,
        &["attach", "get", "Docs", id.trim(), out.to_str().unwrap()],
    ));
    assert_private_no_acl(&out);
    assert_eq!(std::fs::read(&out).unwrap(), b"attachment bytes");
}

#[test]
fn attach_add_refuses_fifo_promptly_and_symlink() {
    let (dir, f) = attach_setup();
    let fifo = dir.path().join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let f = f.clone();
        let fifo = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(vault(
                &f,
                PW,
                &["attach", "add", "Docs", fifo.to_str().unwrap()],
            ));
        });
    }
    let o = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("attach add hung on a FIFO");
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("is not a regular file"), "{err}");

    let target = dir.path().join("real.bin");
    std::fs::write(&target, b"x").unwrap();
    let link = dir.path().join("link.bin");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let o = vault(&f, PW, &["attach", "add", "Docs", link.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not a regular file"));
    assert_eq!(ok(&vault(&f, PW, &["attach", "list", "Docs"])), "");

    let id = ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", target.to_str().unwrap()],
    ));
    assert!(ok(&vault(&f, PW, &["attach", "list", "Docs"])).contains(id.trim()));
}

#[test]
fn edit_set_env_creates_password_fields_and_fills_adds() {
    use vault_core::{ExposeSecret, FieldKind};
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("se.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", "It", "--username", "u0"],
    ));
    let edit_raw = |args: &[&str]| {
        bin()
            .env("VAULT_BACKUPS_DIR", backups_root(&f))
            .args([
                "--vault",
                f.to_str().unwrap(),
                "--password-env",
                "VAULT_TEST_PW",
            ])
            .args(["edit", "It"])
            .args(args)
            .env("VAULT_TEST_PW", PW)
            .env("SE_SECRET", "env-value")
            .env("VAULT_DEV_KDF", "1")
            .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
            .output()
            .unwrap()
    };
    let edit = |args: &[&str]| {
        ok(&edit_raw(args));
    };
    let fields = |name: &str| -> Vec<(FieldKind, String)> {
        core_item(&f, "It")
            .fields
            .iter()
            .filter(|x| x.name == name)
            .map(|x| (x.kind, x.value.expose_secret().to_owned()))
            .collect()
    };
    // Missing name via --set-env: one masked password field.
    edit(&["--set-env", "token=SE_SECRET"]);
    assert_eq!(
        fields("token"),
        [(FieldKind::Password, "env-value".to_owned())]
    );
    // Declared by a same-command --add: that one field, of the declared kind.
    edit(&["--add", "password:pw", "--set-env", "pw=SE_SECRET"]);
    assert_eq!(
        fields("pw"),
        [(FieldKind::Password, "env-value".to_owned())]
    );
    edit(&["--add", "text:u", "--set", "u=x"]);
    assert_eq!(fields("u"), [(FieldKind::Text, "x".to_owned())]);
    // Existing field keeps its kind; plain --set on a missing name is still text.
    let before = fields("token")[0].0;
    edit(&["--set-env", "token=SE_SECRET", "--set", "plain=p"]);
    assert_eq!(fields("token")[0].0, before);
    assert_eq!(fields("plain"), [(FieldKind::Text, "p".to_owned())]);
    // The same field through --set and --set-env, in either order: refused, nothing created.
    for args in [
        ["--set-env", "dupe=SE_SECRET", "--set", "dupe=plainA"],
        ["--set", "dupe=plainA", "--set-env", "dupe=SE_SECRET"],
    ] {
        let o = edit_raw(&args);
        assert!(!o.status.success());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("conflicting --set and --set-env for field \"dupe\"; give the value once"),
            "{err}"
        );
        assert!(
            !err.contains("env-value") && !err.contains("plainA"),
            "{err}"
        );
        assert!(fields("dupe").is_empty());
    }
}

#[test]
fn env_var_errors_tell_unset_from_invalid_utf8() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("env.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(&f, PW, &["add", "--title", "It"]));
    let run = |pw_var: &str, extra: Option<(&str, &[u8])>| {
        let mut c = bin();
        c.env("VAULT_BACKUPS_DIR", backups_root(&f))
            .args(["--vault", f.to_str().unwrap(), "--password-env", pw_var])
            .args(["list"])
            .env("VAULT_DEV_KDF", "1")
            .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111");
        if let Some((k, v)) = extra {
            c.env(k, std::ffi::OsStr::from_bytes(v));
        }
        c.output().unwrap()
    };
    let o = run("BAD_PW_VAR", Some(("BAD_PW_VAR", b"pw\xff\xfesecretbytes")));
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("environment variable BAD_PW_VAR is not valid UTF-8"),
        "{err}"
    );
    assert!(
        !err.contains("secretbytes") && !err.contains("is not set"),
        "{err}"
    );
    let o = run("UNSET_PW_VAR_X", None);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("environment variable UNSET_PW_VAR_X is not set"),
        "{err}"
    );
    // --set-env: same split.
    let edit = |var: Option<&[u8]>| {
        let mut c = bin();
        c.env("VAULT_BACKUPS_DIR", backups_root(&f))
            .args([
                "--vault",
                f.to_str().unwrap(),
                "--password-env",
                "VAULT_TEST_PW",
            ])
            .args(["edit", "It", "--set-env", "tok=SE_VAR"])
            .env("VAULT_TEST_PW", PW)
            .env("VAULT_DEV_KDF", "1")
            .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111");
        if let Some(b) = var {
            c.env("SE_VAR", std::ffi::OsStr::from_bytes(b));
        }
        c.output().unwrap()
    };
    let err = String::from_utf8_lossy(&edit(Some(b"v\xffsecretbytes")).stderr).into_owned();
    assert!(
        err.contains("environment variable SE_VAR is not valid UTF-8"),
        "{err}"
    );
    assert!(!err.contains("secretbytes"), "{err}");
    let err = String::from_utf8_lossy(&edit(None).stderr).into_owned();
    assert!(
        err.contains("environment variable SE_VAR is not set"),
        "{err}"
    );
}

#[test]
fn edit_set_env_warns_when_the_field_will_be_visible() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("warn.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(
        &f,
        PW,
        &["add", "--title", "It", "--username", "u0"],
    ));
    let edit = |args: &[&str]| {
        let o = bin()
            .env("VAULT_BACKUPS_DIR", backups_root(&f))
            .args([
                "--vault",
                f.to_str().unwrap(),
                "--password-env",
                "VAULT_TEST_PW",
            ])
            .args(["edit", "It"])
            .args(args)
            .env("VAULT_TEST_PW", PW)
            .env("SE_SECRET", "env-value")
            .env("VAULT_DEV_KDF", "1")
            .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
            .output()
            .unwrap();
        ok(&o);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!err.contains("env-value"), "{err}");
        err.matches("warning: field \"vis\" is not a password field; its value will be shown")
            .count()
            + err.matches("is not a password field").count() * 10
    };
    // Same-command text add filled by --set-env, and an existing text field: one line each.
    assert_eq!(
        edit(&["--add", "text:vis", "--set-env", "vis=SE_SECRET"]),
        11
    );
    assert_eq!(edit(&["--set-env", "vis=SE_SECRET"]), 11);
    // Not warned: password add, new field, plain --set.
    assert_eq!(
        edit(&["--add", "password:p2", "--set-env", "p2=SE_SECRET"]),
        0
    );
    assert_eq!(edit(&["--set-env", "brandnew=SE_SECRET"]), 0);
    assert_eq!(edit(&["--add", "text:t2", "--set", "t2=x"]), 0);
    assert_eq!(edit(&["--set", "vis=y"]), 0);
}

/// Tags typed on the command line are capped like imported ones: refused before any change,
/// without naming the tag.
#[test]
fn tags_over_256_bytes_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    let long = format!("SECRETTAG{}", "x".repeat(250)); // 259 bytes
    let edge = "y".repeat(256);
    let o = vault(&f, PW, &["add", "--title", "Bad", "--tag", &long]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("tag is longer than 256 bytes"), "{err}");
    assert!(!err.contains("SECRETTAG"), "{err}");
    assert_eq!(ok(&vault(&f, PW, &["list"])).trim(), "", "item was added");

    ok(&vault(&f, PW, &["add", "--title", "Good", "--tag", &edge]));
    let o = vault(
        &f,
        PW,
        &["edit", "Good", "--title", "Renamed", "--tag", &long],
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("tag is longer than 256 bytes"), "{err}");
    assert!(!err.contains("SECRETTAG"), "{err}");
    let list = ok(&vault(&f, PW, &["list"]));
    assert!(list.contains("Good") && !list.contains("Renamed"), "{list}");
}

/// `attach get` on an existing target is refused and leaves no temp file.
#[test]
fn attach_get_existing_target_leaves_no_temp() {
    let (dir, f) = attach_setup();
    let src = dir.path().join("src.bin");
    std::fs::write(&src, b"attachment bytes").unwrap();
    let id = ok(&vault(
        &f,
        PW,
        &["attach", "add", "Docs", src.to_str().unwrap()],
    ));
    let out = dir.path().join("out.bin");
    std::fs::write(&out, b"mine").unwrap();
    let before = std::fs::read_dir(dir.path()).unwrap().count();
    let o = vault(
        &f,
        PW,
        &["attach", "get", "Docs", id.trim(), out.to_str().unwrap()],
    );
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("exists"), "{err}");
    assert!(err.contains(out.to_str().unwrap()), "{err}");
    assert_eq!(std::fs::read(&out).unwrap(), b"mine");
    let after = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(before, after, "temp left behind");
}

/// Removal of formats 1 to 4, package 9: `upgrade` is no longer a subcommand. clap refuses it
/// before any file is opened, the package is byte-identical afterwards, and `--help` does not
/// list it.
#[test]
fn upgrade_is_not_a_command() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.vault");
    ok(&vault(&f, PW, &["init", "--kdf-test-params"]));
    ok(&vault(&f, PW, &["add", "--title", "mail"]));
    let snapshot = || {
        let mut v: Vec<_> = std::fs::read_dir(&f)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .map(|p| {
                let bytes = std::fs::read(&p).unwrap();
                (p, bytes)
            })
            .collect();
        v.sort();
        v
    };
    let before = snapshot();
    for args in [&["upgrade"][..], &["upgrade", "--allow-weak"]] {
        let o = vault(&f, PW, args);
        assert!(!o.status.success(), "{args:?}");
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
        assert_eq!(snapshot(), before, "{args:?}");
    }
    let help = ok(&bin().arg("--help").output().unwrap());
    assert!(!help.contains("upgrade"), "{help}");
    assert!(!help.to_lowercase().contains("upgrade"), "{help}");
}
