//! Removal of formats 1 to 4, package 7b: every command against a vault file labelled with a
//! previous format version (a format 5 file relabelled 4, and two committed format 5 files of
//! another vault relabelled 4 and 1) prints the one "no longer supported" line, exits
//! non-zero and leaves every file of the package and the backups root byte for byte as it
//! was. (The `upgrade` rows went with the command in package 9.)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PW: &str = "correct horse battery staple";

/// Two committed format 5 files of another vault, relabelled 4 and 1 by the tests (until
/// 2026-12-23 the genuine `v4-basic` and `v1-basic`, deleted with the files of formats 1 to
/// 4).
const V5_FROM_V4_BASIC: &[u8] =
    include_bytes!("../../vault-core/tests/fixtures/v5-from-v4-basic.vault");
const V5_FROM_V1_BASIC: &[u8] =
    include_bytes!("../../vault-core/tests/fixtures/v5-from-v1-basic.vault");

fn relabelled(bytes: &[u8], label: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[4..6].copy_from_slice(&label.to_be_bytes());
    b
}

fn backups_root(dir: &Path) -> PathBuf {
    dir.join("backups-root")
}

fn vault(dir: &Path, pkg: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vault"))
        .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
        .env("VAULT_BACKUPS_DIR", backups_root(dir))
        .args([
            "--vault",
            pkg.to_str().unwrap(),
            "--password-env",
            "VAULT_TEST_PW",
        ])
        .args(args)
        .env("VAULT_TEST_PW", PW)
        .env("VAULT_ITEM_PASSWORD", "s3cret-item-pw")
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .output()
        .unwrap()
}

/// Every regular file under `root` with its bytes (directories by name only).
fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(at: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        let Ok(rd) = fs::read_dir(at) else {
            return;
        };
        for e in rd {
            let p = e.unwrap().path();
            let m = fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                out.insert(p.clone(), None);
                walk(&p, out);
            } else {
                out.insert(p.clone(), Some(fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, &mut out);
    out
}

/// A format 5 package made by the CLI with one login item and one attachment, then its
/// `vault.bin` replaced by `older` (or relabelled 4 when `None`). Returns the label.
fn package(dir: &Path, older: Option<&[u8]>) -> (PathBuf, u16) {
    let pkg = dir.join("a.vault");
    let ok = |o: Output| assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    ok(vault(dir, &pkg, &["init", "--kdf-test-params"]));
    ok(vault(
        dir,
        &pkg,
        &["add", "--title", "mail", "--username", "me"],
    ));
    let blob = dir.join("note.txt");
    fs::write(&blob, b"attached").unwrap();
    ok(vault(
        dir,
        &pkg,
        &["attach", "add", "mail", blob.to_str().unwrap()],
    ));
    let bin = pkg.join("vault.bin");
    let bytes = match older {
        Some(b) => b.to_vec(),
        None => {
            let mut b = fs::read(&bin).unwrap();
            assert_eq!(u16::from_be_bytes([b[4], b[5]]), 5);
            b[4..6].copy_from_slice(&4u16.to_be_bytes());
            b
        }
    };
    let label = u16::from_be_bytes([bytes[4], bytes[5]]);
    assert!((1..5).contains(&label), "{label}");
    fs::write(&bin, &bytes).unwrap();
    (pkg, label)
}

/// One row per subcommand that names a vault; `export` and `attach get` point at outputs
/// that must not appear.
fn commands(dir: &Path) -> Vec<Vec<String>> {
    let csv_in = dir.join("in.csv");
    fs::write(&csv_in, "title,username,password,url,notes\nx,y,z,,\n").unwrap();
    let s = |p: PathBuf| p.to_str().unwrap().to_owned();
    let any_id = "00000000-0000-4000-8000-000000000001";
    [
        vec!["list"],
        vec!["get", "mail"],
        vec!["get", "mail", "--reveal"],
        vec!["add", "--title", "new"],
        vec!["edit", "mail", "--title", "renamed"],
        vec!["rm", "mail"],
        vec!["totp", "mail"],
        vec!["sync"],
        vec!["sync", "--accept-key"],
        vec!["attach", "list", "mail"],
        vec!["attach", "rm", "mail", any_id],
    ]
    .into_iter()
    .map(|r| r.into_iter().map(str::to_owned).collect())
    .chain([
        vec![
            "export".into(),
            "--out".into(),
            s(dir.join("out.csv")),
            "--yes".into(),
        ],
        vec![
            "attach".into(),
            "get".into(),
            "mail".into(),
            any_id.into(),
            s(dir.join("got.bin")),
        ],
        vec![
            "attach".into(),
            "add".into(),
            "mail".into(),
            s(dir.join("note.txt")),
        ],
        vec![
            "import".into(),
            "--format".into(),
            "csv".into(),
            "--in".into(),
            s(csv_in),
        ],
    ])
    .collect()
}

fn every_command_refuses(older: Option<&[u8]>, what: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (pkg, label) = package(dir.path(), older);
    let line = format!(
        "this vault uses format version {label}, which is no longer supported (this build reads version 5)"
    );
    for args in commands(dir.path()) {
        let pkg_before = tree(&pkg);
        let backups_before = tree(&backups_root(dir.path()));
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = vault(dir.path(), &pkg, &argv);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{what} {args:?}: exit 0");
        assert_eq!(out.status.code(), Some(1), "{what} {args:?}: {stderr}");
        assert_eq!(stderr.trim_end(), line, "{what} {args:?}");
        assert!(out.stdout.is_empty(), "{what} {args:?}: stdout");
        // `.lock` may be created by the shared read lock; nothing else appears or changes.
        let strip = |mut t: BTreeMap<PathBuf, Option<Vec<u8>>>| {
            t.remove(&pkg.join(".lock"));
            t
        };
        assert_eq!(
            strip(tree(&pkg)),
            strip(pkg_before),
            "{what} {args:?}: package"
        );
        assert_eq!(
            tree(&backups_root(dir.path())),
            backups_before,
            "{what} {args:?}: backups"
        );
        assert!(!dir.path().join("out.csv").exists(), "{what} {args:?}");
        assert!(!dir.path().join("got.bin").exists(), "{what} {args:?}");
    }
    // `init` over it: refused (the package exists), nothing written.
    let before = tree(&pkg);
    let out = vault(dir.path(), &pkg, &["init", "--kdf-test-params"]);
    assert!(!out.status.success(), "{what}: init over an older file");
    assert_eq!(tree(&pkg), before, "{what}: init");
}

#[test]
fn every_command_refuses_a_relabelled_file_and_writes_nothing() {
    every_command_refuses(None, "relabelled 4");
}

/// (Until 2026-12-23 `every_command_refuses_the_real_format_4_fixture_and_writes_nothing`.)
#[test]
fn every_command_refuses_a_committed_file_relabelled_4_and_writes_nothing() {
    let older = relabelled(V5_FROM_V4_BASIC, 4);
    every_command_refuses(Some(&older), "v5-from-v4-basic relabelled 4");
}

/// (Until 2026-12-23 `every_command_refuses_the_real_format_1_fixture_and_writes_nothing`.)
#[test]
fn every_command_refuses_a_committed_file_relabelled_1_and_writes_nothing() {
    let older = relabelled(V5_FROM_V1_BASIC, 1);
    every_command_refuses(Some(&older), "v5-from-v1-basic relabelled 1");
}

/// `vault` as [`vault`] runs it, but with `--password-env` naming a variable that is not set:
/// a command that asks for the master password fails with "environment variable ... is not
/// set" at that point.
fn vault_without_password(dir: &Path, pkg: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vault"))
        .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
        .env("VAULT_BACKUPS_DIR", backups_root(dir))
        .env_remove("VAULT_UNSET_TEST_PW")
        .args([
            "--vault",
            pkg.to_str().unwrap(),
            "--password-env",
            "VAULT_UNSET_TEST_PW",
        ])
        .args(args)
        .env("VAULT_ITEM_PASSWORD", "s3cret-item-pw")
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_DEVICE_ID", "11111111-1111-4111-8111-111111111111")
        .output()
        .unwrap()
}

/// Quick win (orchestrator, 2026-12-23): every command that opens the vault reads the file's
/// format label before it asks for the master password. For a file labelled 4 (older) and 6
/// (newer), each command run with no password available prints exactly what it prints after
/// a correct password (the refusal), never the missing-password error, with the same exit
/// code and nothing written.
#[test]
fn every_command_reads_the_label_before_the_password() {
    for label in [4u16, 6] {
        let dir = tempfile::tempdir().unwrap();
        let (pkg, _) = package(dir.path(), None);
        let bin = pkg.join("vault.bin");
        let mut bytes = fs::read(&bin).unwrap();
        bytes[4..6].copy_from_slice(&label.to_be_bytes());
        fs::write(&bin, &bytes).unwrap();
        for args in commands(dir.path()) {
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let with = vault(dir.path(), &pkg, &argv);
            let before = tree(&pkg);
            let without = vault_without_password(dir.path(), &pkg, &argv);
            let stderr = String::from_utf8_lossy(&without.stderr);
            assert!(!without.status.success(), "label {label} {args:?}");
            assert!(
                !stderr.contains("is not set"),
                "label {label} {args:?}: asked for the password first: {stderr}"
            );
            assert!(
                stderr.contains(&format!("version {label}")),
                "label {label} {args:?}: {stderr}"
            );
            assert_eq!(
                stderr,
                String::from_utf8_lossy(&with.stderr),
                "label {label} {args:?}"
            );
            assert_eq!(without.status.code(), with.status.code(), "{args:?}");
            assert!(without.stdout.is_empty(), "label {label} {args:?}");
            assert_eq!(tree(&pkg), before, "label {label} {args:?}");
        }
    }
}
