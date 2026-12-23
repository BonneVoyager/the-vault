# CLAUDE.md — project rules

Native macOS password manager in Rust. Codename: **vault**. Specs live in `specs/`; read `specs/00-overview.md` first, then the spec for the crate you are touching.

## Working rules

- **Never run `git commit`, `git push`, `git rebase`, or anything that rewrites history unless the user explicitly asks in that message.** Stage nothing without being asked. Show a diff summary and wait.
- Do not invent crypto. Use RustCrypto crates (`argon2`, `chacha20poly1305`, `hkdf`, `sha2`) and `rand` with `OsRng`. No custom primitives, no custom padding, no custom MACs.
- `unsafe` is allowed only in `vault-macos`. Any `unsafe` block gets a `// SAFETY:` comment.
- `vault-core` has **no** I/O, no `std::fs`, no platform crates, no `tokio`. Bytes in, bytes out.
- Every change to `vault-core` or `vault-sync` ships with tests. Format changes ship with a test fixture under `vault-core/tests/fixtures/` and a bump of `FORMAT_VERSION`.
- Secrets are `secrecy::SecretString` / `SecretVec` or wrapped in `zeroize::Zeroizing`. Never `String` for passwords, keys, or TOTP secrets. Never log them, never `Debug`-print them.
- Prefer small PR-sized changes. If a task needs more than ~400 lines of diff, stop and outline the split first.
- When a spec is ambiguous, pick the simplest interpretation, implement it, and note the choice in the PR summary. Do not silently expand scope.
- Specs say what holds now, in the present tense, with no dates or sources. When a spec changes, write the new rule as if it had always been so and add one dated entry to `docs/decisions/<spec file name>` saying what changed and why (format in `docs/decisions/README.md`).
- Do not add dependencies without listing them and why; `deny.toml` (licences, sources, bans) must stay clean after any dependency change. Pin versions in `Cargo.toml` (`=x.y.z` for gpui and gpui-component; caret elsewhere).
- After each major wave and before the owner commits it, remind the owner to run the `bug-hunter` agent (`.claude/agents/bug-hunter.md`): an independent spec-derived hunt that writes its checks before reading the code and reports to `docs/qa/`. It is slow and costly, so it never runs automatically; the orchestrator's checkpoint must end with "Bug hunt: run / not yet run for this wave".

## Workspace

```
Cargo.toml            workspace
crates/vault-core     format, crypto, items, merge, TOTP, generator, import/export
crates/vault-sync     file watching, atomic write, backup rotation, conflict handling
crates/vault-macos    Keychain, Touch ID, Secure Enclave, pasteboard, iCloud eviction
crates/vault-cli      thin CLI over core+sync (dev/debug tool, also phase-1 deliverable)
crates/vault-app      gpui app
specs/                the specs
```

## Commands

```
cargo build --workspace
cargo test --workspace
cargo nextest run --workspace --exclude vault-app --exclude vault-macos --no-fail-fast   # ~2× faster for the non-UI crates; vault-macos has harness=false binaries, run it with cargo test
cd qa/spec-checks && cargo nextest run --no-fail-fast   # ledger ~3× faster than cargo test
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo deny check                    # only when Cargo.toml or Cargo.lock changed (~5 s, offline)
cargo audit                         # weekly or before a release build, in the root and in qa/spec-checks (fetches the advisory DB)
cd fuzz && ./seed.sh && cargo +nightly fuzz run <target> -- -max_total_time=120   # only after a change to the vault format, the item decoder or an importer; targets: vault_parse vault_unlock_key vault_unlock_password inner_payload import_1pux import_1pux_json import_csv totp_uri attachment_blob export_csv_roundtrip; merge_pair after a change to the merge
bash scripts/tests/scan_1205_e7.sh  # only after a change to scripts/package.sh or scripts/two-mac/run.sh (seconds, no network)
cargo run -p vault-cli -- --help
cargo run -p vault-app              # dev build: 5–10× slower frames, fine for logic, not for feel
cargo run --release -p vault-app    # use this (or the .app) for eye and performance checks
```

Toolchain: Rust pinned in `rust-toolchain.toml` (gpui-pre needs it), edition 2024. macOS 15+ target. No CI yet (see the testing roadmap in `specs/00-overview.md`); run the four checks (build, test, clippy, fmt) before declaring a task done; the deny/audit/fuzz lines run only on their stated triggers so they never slow a wave. Dev profile: deps at opt-level 1, vault-app without debuginfo (both in the root `Cargo.toml`); keep `target/` tidy — a debug `target/debug/deps` past ~100k files makes every watcher-starting test pay seconds of FSEvents scan, so `cargo clean` when it grows.

## Phases (see 00-overview.md)

1. `vault-core` + `vault-cli` — format, crypto, CRUD, TOTP, round-trip tests
2. `vault-app` skeleton — unlock, list, detail, generator
3. `vault-sync` — watcher, atomic writes, merge, backups, iCloud
4. `vault-macos` — Touch ID, Keychain, pasteboard, signing
5. Polish

Do not start a phase-3 feature while phase-1 acceptance criteria are unmet.
