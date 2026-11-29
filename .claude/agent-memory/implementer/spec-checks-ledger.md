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

**Why:** the triage verdict hinges on these; a vacuous pass looks green.
**How to apply:** when a ledger retention or format check fails after a wave, check these first before calling it a regression. Related: [[vault-sync-structure]].
