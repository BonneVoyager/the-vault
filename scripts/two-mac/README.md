# Two-Mac sync scenarios

Automates the data scenarios S1 to S6 and S10 of `docs/two-device-sync-checklist.md` with the vault CLI
on both Macs against a REAL Dropbox folder. Run on Mac A; it drives Mac B over ssh.

    scripts/two-mac/run.sh [--keep] [S1 S2 S3 S4 S5 S6 S10]
    scripts/two-mac/run.sh --clean          # remove tmtest-* leftovers of a killed run (never automatic)
    scripts/two-mac/run.sh --self-test      # one Mac, no ssh, no Dropbox (fake cloud)

Needs only bash 3.2 (macOS), ssh, shasum, xxd, osascript, pgrep, git (all shipped with macOS). No `shellcheck` run is part of it.

## One-time setup

1. Both Macs: the SAME commit of this repo, built (`cargo build -p vault-cli`). The preflight compares `git rev-parse HEAD` and the
   vault format version bytes and refuses on a mismatch. A prebuilt binary is recommended: set `CLI_A` / `CLI_B` to its path
   (they are shell syntax, so quote a path with spaces inside the value). The default `cargo run -q -p vault-cli --` also works; the
   script asks a `zsh -l` login shell for PATH once per Mac in the preflight, before any password exists, and adds `~/.cargo/bin`.
2. Mac B: System Settings > General > Sharing > Remote Login on. Mac A: an ssh key that logs in to B with no prompt, and an alias in
   `~/.ssh/config`. Test with `ssh -o BatchMode=yes <alias> true`. Both Macs need a logged-in desktop session and macOS
   Automation permission for the process that runs the commands (sshd on B, your terminal on A) to quit Dropbox with `osascript`
   (System Settings > Privacy & Security > Automation); without it "offline" fails and the run stops with a message. The script reuses one
   ssh connection (ControlMaster, a socket in `/tmp/vtm.*`, closed on exit); nothing to configure.
3. Both Macs: Dropbox signed in to the same account. Create the folder `vault-two-mac-test` in Dropbox. Its path differs per Mac.
4. `cp scripts/two-mac/config.example scripts/two-mac/config.local` and fill it in. `config.local` must stay out of git (see below).
5. `ssh` to B once by hand so the host key is known.

## Safety

- Creates and deletes only inside `vault-two-mac-test` (its last path component must match exactly, on both Macs; the path must contain
  `Dropbox`), and only packages it named `tmtest-<scenario>-<runid>.vault`. It never opens any other vault.
- `VAULT_BACKUPS_DIR` is a scratch directory on each Mac (`$TMPDIR/vault-two-mac-scratch.*`), so your real backups folder is never written.
- Preflight: ssh works non-interactively, the CLI runs on both sides (probe vault in the scratch dir, outside Dropbox; its stderr is shown
  on failure) with the same format and commit, test folders exist and resolve to a folder really named `vault-two-mac-test` (no symlink,
  no trailing slash), clock skew at most 5 s (printed), Dropbox running on both, leftover `tmtest-*` packages reported (`--clean` removes
  them), and a small marker file written on each Mac must appear in the other Mac's folder within 60 s (proves the folders sync to each
  other, so S1 does not time out for a setup mistake).
- Config: `config.local` may only set the variables listed in `config.example`; anything else is refused, and the file cannot overwrite
  the script's internals. `ORDER_GAP` must be at least 10.
- Dropbox is restored to running on both Macs on exit, failure and Ctrl-C (trap; a second Ctrl-C is ignored during the restore). If
  Dropbox cannot be restarted between scenarios the run stops. EVERY run ends with a line `Dropbox: A=<running|STOPPED> B=<running|STOPPED|unknown (ssh failed)>`
  and, when not running, the command to start it by hand.
- The master password is generated per run (28 random alphanumerics). The script puts it on no command line: the CLI reads it from an
  environment variable (`--password-env`), and it reaches B through ssh STDIN (two lines: master password, item password), which the remote
  script reads with `read -r`. It is never written to a file or echoed. Limit: an environment variable of a process is visible to the same
  user through `ps eww` on that Mac while the process runs. With `cargo run`, cargo (and the build check it does) holds the variable too,
  for the whole run of the CLI; a prebuilt binary keeps this to the CLI process itself, so use one. All data is throwaway, and revealed values are logged as
  `[test data]`. `--self-test` samples `ps` for the password during the whole run and greps the log and every file for it.

## How "offline", "online" and "wait" work

- Offline = `osascript -e 'quit app "Dropbox"'` on that Mac, online = `open -a Dropbox`.
- Wait for sync = poll until `shasum` of `vault.bin` is equal on both Macs and unchanged for `STABLE_SECS` (8) and no `conflicted copy`
  file is left, with `SYNC_TIMEOUT` (180 s). A timeout fails the scenario with both hashes and both directory listings.
- Is offline real? After the last offline edit of S2 to S6 and S10 the script watches both `vault.bin` files for `STABLE_SECS`: they must
  differ and stay unchanged. If not, the scenario FAILs with "sync was not paused" (Dropbox did not stop syncing, so no real conflict was
  tested). Each scenario also reports `conflict copy seen: yes/no`; "no" means Dropbox delivered one side's file before the other
  edited or merged without a copy, which is worth a look but not a failure (S10 does fail on it).
- "Later" actions are `ORDER_GAP` (10 s) apart (S3, S4); the output says so each time.
- Where the script stands in for the app: the checklist's app merges by itself on a watcher event. The CLI has no watcher, so after the
  Macs agree on `vault.bin` the script runs `vault sync` on A, waits, runs it on B, waits. That is the only place the CLI replaces the app.
  S10 additionally checks the copy is gone right after the sync and that `backups/` was never created.

## Scenarios

| ID | Covers |
|---|---|
| S1 | A creates a vault and an item with a tag; B receives it (fields, tag), adds Login2; A receives it; hashes and format bytes equal |
| S2 | Both offline; A edits username, B edits URL; both survive, hashes equal |
| S3 | Same field (password): A first, B 10 s later, B wins; then reversed (3.7), A wins. History is NOT asserted (the CLI cannot show it); the row reads "PASS (history not checked)" |
| S4 | Delete vs edit in both orders (two items, one offline window): later edit keeps the item, later delete removes it |
| S5 | Rename on A vs favourite on B; both kept |
| S6 | Tag removed and re-added (so it lands last) on A vs icon change on B; order `two, one` and the icon survive. SKIP if the CLI lacks `--untag`/`--icon` |
| S10 | Both offline, both edit, both online: a conflicted copy must appear (else FAIL "did not exercise the path"; rerun), `sync` absorbs and deletes it, both edits present, hashes equal |

Every scenario ends with a clean check on both Macs: no `vault (… conflicted copy …).bin`, no hidden `.…merged-…` or `.vault.bin.tmp-*`
file, no `backups/` folder in the package, no sibling package beside it.

S9 (iCloud whole-package copy) is not included: this runs against Dropbox only.

## What it does NOT cover

Everything the app shows or does: toasts ("Vault updated from another device"), the lock and red message when the master password changes
elsewhere (S11, S12), notices, the backups list and backup rotation (S13), restore (S13b), Recently Deleted, Touch ID, password history
display, attachments (S7), eviction and iCloud (S8, S9), and the edit buffer stamping only the touched attribute. The CLI has no commands
for change password, restore or backup; those stay manual.

## Reading a failure

`FAIL <id>` is followed by the reasons. "no convergence" lists `vault.bin` sha256 on A and B, any conflicted copies and the folder listings:
different hashes with nothing left to arrive means Dropbox has not delivered (check its status icon) or a merge wrote different bytes on the
two Macs; a conflicted copy that stays means `vault sync` did not absorb it. "got X, want Y" lines are field assertions (values are test data).
A failed scenario keeps its package on both Macs (paths printed); delete it by hand. `--keep` keeps passed ones too.

## What it leaves behind

Passed scenarios delete their package on both Macs. The scratch dirs are removed on exit. A killed run (kill -9) can leave
`tmtest-*.vault` packages in `vault-two-mac-test` and `vault-two-mac-scratch.*` in `$TMPDIR`; Dropbox is not restarted in that case. Delete by hand.
Also: the ssh socket folder `/tmp/vtm.*` on A after a kill -9 (delete it by hand); `tmtest-marker-*.txt` files in the test folders after a
Ctrl-C during the marker check (`run.sh --clean` removes them with any `tmtest-*` leftovers). `config.local` is executed as shell (in a subshell,
only the allowed names are taken back): it is your own file, so keep it that way and never use one from someone else.

## Self-test

`run.sh --self-test` runs the same scenario functions with B as a second directory driven through the same script transport (a local `bash`
in place of ssh, same quoting and stdin path), and the fake cloud of `scripts/sync-lab` (`copy_pkg`; offline = stop copying; a
Dropbox-style conflicted copy when both sides changed). It also checks the guards (G1, G2), that a timeout reports hashes (G3), that a cloud that keeps copying while "offline" is caught as
"sync was not paused" (G4), that an interrupted run cleans up once and prints the Dropbox line (G5), and password hygiene.
It needs `cargo build -p vault-cli` (it builds it) or `VAULT_BIN`.

## git

`scripts/two-mac/config.local` is listed in `.gitignore`.
