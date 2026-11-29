---
name: spec-checks-ledger
description: qa/spec-checks regression ledger triage gotchas — retention plants must be "created in the past", header digest needs canon(), clippy not clean upstream, how to tell by-design vs regression
metadata:
  type: project
---

Ledger = standalone crate `qa/spec-checks` (own workspace, own rustfmt.toml); `cargo nextest run --no-fail-fast` there (~65 s, ~400 checks) plus `bash qa/spec-checks/cli/run_all.sh` from the root (needs `cargo build -p vault-cli`).

Gotchas found in the 2026-11-29 triage (security review 2026-11-28 wave):
- Retention checks: since L-30 a holder only displaces a snapshot if its stamps are <= its file name time + 1 day and it is not older (item stamp, slots stamp, count). Copies of the current `vault.bin` planted under past names delete NOTHING, so old checks pass vacuously or fail on "control must prune". Rebuild with `dev::Past` (src/lib.rs: `Past::new(created_secs)`, `.at(secs)`, `.add_at`, `.install(pkg)`), written in increasing time order.
- Splicing a header map for a stamped pre-v3 or v3 file: use `w1129::reseal` (canonicalises before computing the digest). `w1127::seal_file` computes the digest over the header as given, but `join` writes it canonical, so a non-canonical key order gives Tampered(Manifest).
- Raw or hostile CBOR spellings (duplicate keys, a bignum over an indefinite string) go through `w1129::enc_raw` + `raw_entry`, `join_raw`, `seal_raw_items`.
- Pre-v3 unlock now drops plaintext unknown keys, and an unstamped header's opaque slots; `v1-forward.vault` is unstamped v1; `v1-stamped.vault` and `v3-meta.vault` keep the old assertions alive.
- `on_disk_freshness` on a locked handle that is not watching keeps the old verified value; start_watching before lock to see `ChangedWhileLocked` -> None.
- Test id prefixes collide across files (caps_1127 ic01–03 vs icon_catalog ic01–10); grep `fn <prefix>0` before naming new checks.
- `cargo clippy --all-targets -D warnings` in the ledger was NOT clean before 2026-11-29 (field_icon never_loop error, collapsible ifs elsewhere); only fix lints in lines you changed (map diff hunks to clippy short output).
- No spec sentence covers CLI L-43 (exit code with stderr a closed pipe). The harness `{ sleep 0.3; cmd; } 2>&1 | true` closes the pipe reliably.

Format 4 bump (2026-11-30):
- Any check that does `join(3, ...)`/`seal_file(3, ...)` on a core-made file goes VACUOUS after a version bump (relabel -> WrongPassword, "never Ok" asserts still pass). After each bump grep `join(3\|seal_file(3\|, 3)` and use `raw.version`.
- Keep an old-version side alive with a ledger-made file: `core_vault_at(3, ..)` in v3_format_1127.rs / `as_v3_file` in v4_format_1130.rs (rewrap pw slots to 3, w1127::seal_file(3), unlock with core; core then saves at 3). Enclave slots: add with core after unlock.
- `w1130::edit_manifest(bytes, key, |entries| ..)` re-seals any entry shape under the key; `indep::manifest_entry` builds per-version entries.
- `run_all.sh` used a cached `target/debug/item_icons` (independent decoder): stale after a lib.rs change -> fake "--icon" CLI failures. Script now always rebuilds it.
- `fv` is redefined mid-script in run_all.sh (line ~388) as a CLI wrapper; use a fresh helper name.

- W1 (2026-11-30): this build upgrades to 4 before any rotation, so "below-4 LWW" needs an OLDER build's rotation: `older_build_rotation_v3` in v4_format_1130.rs (new key, fresh salt, stamp, re-seal at 3).
- `backups_1127::ba02` flaked when a second boundary fell between its two `past_setup` runs (names differ); now compares by age.

**Why:** the triage verdict hinges on these; a vacuous pass looks green.
**How to apply:** when a ledger retention or format check fails after a wave, check these first before calling it a regression. Related: [[vault-sync-structure]].
