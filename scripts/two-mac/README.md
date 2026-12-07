# Two-Mac sync scenarios

Automates the data scenarios S1 to S6 and S10 of `docs/two-device-sync-checklist.md` with the vault CLI
on both Macs against a REAL Dropbox folder. Run on Mac A; it drives Mac B over ssh.

    scripts/two-mac/run.sh [--keep] [S1 S2 S3 S4 S5 S6 S10]
    scripts/two-mac/run.sh --clean          # remove tmtest-* leftovers of a killed run (never automatic)
    scripts/two-mac/run.sh --self-test      # one Mac, no ssh, no Dropbox (fake cloud)

Needs only bash 3.2 (macOS), ssh, shasum, xxd, perl, git (all shipped with macOS). No `shellcheck` run is part of it.

## One-time setup

1. Both Macs: the SAME commit of this repo, built (`cargo build -p vault-cli`). The preflight compares `git rev-parse HEAD` and the
   vault format version bytes and refuses on a mismatch. A prebuilt binary is recommended: set `CLI_A` / `CLI_B` to its path
   (they are shell syntax, so quote a path with spaces inside the value). The default `cargo run -q -p vault-cli --` also works; the
   script asks a `zsh -l` login shell for PATH once per Mac in the preflight, before any password exists, and adds `~/.cargo/bin`.
2. Mac B: System Settings > General > Sharing > Remote Login on. Mac A: an ssh key that logs in to B with no prompt, and an alias in
   `~/.ssh/config`. Test with `ssh -o BatchMode=yes <alias> true`. No desktop session and no Automation permission are needed:
   the script never controls Dropbox. It reuses one ssh connection (ControlMaster, a socket in `/tmp/vtm.*`, closed on exit); nothing to configure.
3. Both Macs: Dropbox signed in to the same account. Create the folder `vault-two-mac-test` in Dropbox. Its path differs per Mac.
4. `cp scripts/two-mac/config.example scripts/two-mac/config.local` and fill it in. `config.local` must stay out of git (see below).
5. `ssh` to B once by hand so the host key is known.

## Safety

- Creates and deletes only inside `vault-two-mac-test` (its last path component must match exactly, on both Macs; the path must contain
  `Dropbox`), and only packages it named `tmtest-<scenario>-<runid>.vault`. It never opens any other vault.
- `VAULT_BACKUPS_DIR` is a scratch directory on each Mac (`$TMPDIR/vault-two-mac-scratch.*`), so your real backups folder is never written.
- Preflight: ssh works non-interactively, the CLI runs on both sides (probe vault in the scratch dir, outside Dropbox; its stderr is shown
  on failure) with the same format and commit, test folders exist and resolve to a folder really named `vault-two-mac-test` (no symlink,
  no trailing slash), clock skew at most 5 s (printed; the other Mac's reply must be a plain number of seconds, anything else stops the
  run before it is used), leftover `tmtest-*` packages reported (`--clean` removes
  them), and a small marker file written on each Mac must appear in the other Mac's folder within 60 s (proves the folders sync to each
  other, so S1 does not time out for a setup mistake).
- Config: `config.local` may only set the variables listed in `config.example`; anything else is refused, and the file cannot overwrite
  the script's internals. `ORDER_GAP` must be at least 10.
- The script never starts, stops or controls Dropbox (the summary says so). Cleanup on exit, failure and Ctrl-C (a second Ctrl-C is
  ignored while it runs) only removes the scratch dirs and the ssh socket.
- The master password is generated per run (28 random alphanumerics). The script puts it on no command line: the CLI reads it from an
  environment variable (`--password-env`), and it reaches B through ssh STDIN (two lines: master password, item password), which the remote
  script reads with `read -r`. It is never written to a file or echoed. Limit: an environment variable of a process is visible to the same
  user through `ps eww` on that Mac while the process runs. With `cargo run`, cargo (and the build check it does) holds the variable too,
  for the whole run of the CLI; a prebuilt binary keeps this to the CLI process itself, so use one. All data is throwaway, and revealed values are logged as
  `[test data]`. `--self-test` samples `ps` for the password during the whole run and greps the log and every file for it.

## How "offline", "online" and "wait" work

- Why Dropbox is not quit: with Dropbox in File Provider mode, quitting the Dropbox app does NOT pause syncing (the
  `DropboxFileProvider` processes keep running), so an "offline" built on that silently produces sequential edits, not conflicts. The script
  never touches Dropbox.
- Offline = per Mac, the package (`vault.bin`, `attachments/` if present) is copied to that Mac's scratch dir, outside every synced folder.
  Every CLI edit while "offline" runs against that copy (`VAULT_FILE` points at it), so nothing can sync.
- Online = the put-back. Per Mac the edited `vault.bin` is first copied to `.vault.bin.tmp-<8 hex>` inside the synced package. That is the
  temp name the product's own atomic write uses (`vault-sync/src/atomic.rs`, spec 03 section 2), so the provider and the app treat it as
  their own transient file. Then both temp files are renamed over `vault.bin` (atomic rename), as the app would save. For the provider that is
  "both devices changed `vault.bin` from the same parent revision", which is what makes a conflicted copy.
- Simultaneity: both renames are prepared first. B's rename runs in a bash session over ssh (the already open control connection) that
  waits on a fifo, renames ONLY when it reads `go` within 60 s, and otherwise (EOF because A was interrupted, timeout) deletes its temp file; the script sends one byte and renames A's file at once. The script prints the measured window ("renames fired within <= N ms",
  an upper bound: A's rename duration and B's acknowledgement time after the go byte). Expect a few ms to tens of ms.
- Wait for sync = poll until `shasum` of `vault.bin` is equal on both Macs and, together with the SET of conflicted-copy names, unchanged
  for `STABLE_SECS` (15), with `SYNC_TIMEOUT` (300 s). A timeout fails the scenario with both hashes and both directory listings.
- Then the CLI `sync` runs on A, waits, runs on B, waits. Where the script stands in for the app: the checklist's app merges by itself on a
  watcher event; the CLI has no watcher, so `vault sync` is the only place the CLI replaces the app.
- "Later" actions (S3, S4) are `ORDER_GAP` (10 s) apart, on the scratch copies; the output says so each time.

## Result classification

A PASS for every scenario except S1 means: **a conflicted copy was produced (seen at any time, sampled at every poll from the put-back until
after both syncs) and merged correctly**: all assertions hold, hashes equal, clean check ok.

- `PASS (merge exercised)`: as above (S3 adds "history not checked").
- `INCONCLUSIVE`: the script's simultaneous put-back did not produce a conflict (the provider delivered one write before the other was seen).
  It says nothing about the product. Applies whenever no conflicted copy was seen, even if the assertions would hold (a plain overwrite
  can leave the expected content by luck, which tests nothing). The scenario is retried automatically, up to `MAX_ATTEMPTS` (default 6),
  each time with a fresh package, after both Macs are converged and idle. Exit status 3 if nothing failed but something stayed inconclusive.
  A copy that arrives late is not a failure: after the Macs agree the script keeps looking for `STABLE_SECS` more, and the syncs repeat
  (up to 3 rounds) while a copy is present.
- `FAIL`: a conflicted copy WAS seen (or the cause is something else) and an edit is missing, the Macs do not converge, `sync` fails, or a
  copy, tmp/merged file or `backups/` folder is left behind. (A lost edit with no copy and a surviving file equal to one side's offline file
  is INCONCLUSIVE, not FAIL.) Exit status 1.
- `SKIP`: the CLI cannot do it (S6 without `--untag`/`--icon`).
- Exit status: 0 all PASS/SKIP, 1 any FAIL, 3 no FAIL but some INCONCLUSIVE, 2 setup or usage error (config, preflight).

The put-back is a raw rename of the edited file over `vault.bin`. It bypasses the app's own save path, which re-reads the file on disk and
merges before writing, so the script deliberately creates the conflict the hard way. How the real provider reacts to it is UNVERIFIED until the
first real run; if most attempts end INCONCLUSIVE the put-back window is too wide or the provider serialises the renames, which is a finding
about the script, not about the product.

At the end a table lists per scenario the result, the attempts used and the put-back gap in ms of the last attempt.

## Scenarios

| ID | Covers |
|---|---|
| S1 | A creates a vault and an item with a tag; B receives it (fields, tag), adds Login2; A receives it; hashes and format bytes equal |
| S2 | Both "offline"; A edits username, B edits URL; both survive, hashes equal |
| S3 | Same field (password): A first, B 10 s later, B wins; then reversed (3.7), A wins; a conflicted copy is required in both rounds. History is NOT asserted (the CLI cannot show it); the row says "history not checked" |
| S4 | Delete vs edit in both orders (two items, one offline window): later edit keeps the item, later delete removes it; a conflicted copy is required |
| S5 | Rename on A vs favourite on B; both kept |
| S6 | Tag removed and re-added (so it lands last) on A vs icon change on B; order `two, one` and the icon survive. SKIP if the CLI lacks `--untag`/`--icon` |
| S10 | Both edit offline copies and put back at once: a conflicted copy must appear (else INCONCLUSIVE; rerun), `sync` absorbs and deletes it, both edits present, hashes equal |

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
A failed or finally inconclusive scenario keeps its package on both Macs (paths printed); `run.sh --clean` removes `tmtest-*` leftovers (the run's last
lines say so when there are some). `--keep` keeps passed ones too.

## What it leaves behind

Passed scenarios delete their package on both Macs. The scratch dirs, B's background rename session and this run's prepared
`.vault.bin.tmp-*` files (tracked by exact name, only inside `tmtest-*.vault` in the test folder) are removed on every exit path, including Ctrl-C
(best effort if ssh is gone; B's session would then delete its own temp file on EOF or after 60 s). A killed run (kill -9) can leave
`tmtest-*.vault` packages in `vault-two-mac-test` and `vault-two-mac-scratch.*` in `$TMPDIR` (with offline copies); `--clean` removes the former.
Also: the ssh socket folder `/tmp/vtm.*` on A after a kill -9 (delete it by hand); `tmtest-marker-*.txt` files in the test folders after a
Ctrl-C during the marker check (`run.sh --clean` removes them with any `tmtest-*` leftovers). `config.local` is executed as shell (in a subshell,
only the allowed names are taken back): it is your own file, so keep it that way and never use one from someone else.

## Self-test

`run.sh --self-test` runs the same scenario functions with B as a second directory driven through the same script transport (a local `bash`
in place of ssh, same quoting and stdin path), and the fake cloud of `scripts/sync-lab` (`copy_pkg`), same scratch-copy offline model and the same simultaneous put-back. The fake cloud makes a
Dropbox-style conflicted copy when both sides changed since the last sync, and can serialise the writes (A's file delivered before B's rename) to
test INCONCLUSIVE and the retry. It also checks the guards (G1, G2), the timeout report (G3), the offline scratch copy (G4), cleanup on interrupt (G5),
`--clean` with awkward names (G6), serialised then retried -> PASS (G7), serialised three times -> INCONCLUSIVE, not FAIL (G8), S3 serialised with the expected winner last -> still INCONCLUSIVE (G9),
an aborted put-back leaving B's `vault.bin` untouched with no temp file or waiting session (G10),
and password hygiene. What it cannot show: how the real Dropbox behaves.
It needs `cargo build -p vault-cli` (it builds it) or `VAULT_BIN`.

## git

`scripts/two-mac/config.local` is listed in `.gitignore`.
