---
name: search-index-m14
description: vault-core SearchIndex (M-14, 2026-12-24) design, where the app holds it, perf numbers (sha2 slow on arm64, is_nfkc shortcut, SipHash), test/probe recipes
metadata:
  type: project
---

M-14 fix (security review 2026-12-23), done 2026-12-24 in a worktree, uncommitted at report time.

- `vault_core::search::SearchIndex` (search.rs; tests in `src/search/tests.rs` with the old
  search kept as `oracle` mod). Content identity = keyed SipHash (std `RandomState`) over
  title, tags, field kind/name/value. Titles+tags folded at `update`, hosts/users/notes lazily
  in a per-entry `OnceCell`. `pub fn search` = `SearchIndex::new().search` (per-call fold).
- App: `listing::SearchCache(Rc<SearchIndex>)` lives in `Listing.index`; updated in
  `vault_changed` (session.rs), carried by `refresh` through `compute_with`; dropped by
  `clear_session` (Listing::default). `listing::compute` is now `#[cfg(test)]` only.
  Backup viewer builds its own at `opened`. App tests: `state/search_index_tests.rs`
  (declared from session.rs with `#[path]`).

**Why:** keystrokes cost 0.25-1.6 s; now 2-4 ms after the one-time fold.

**How to apply / gotchas:**
- sha2 0.10 on arm64 without the `asm` feature is software: ~330 MB/s. Too slow for
  per-vault-change hashing of all content; std SipHash-1-3 does ~3.3 GB/s, memcmp ~22 GB/s.
- `unicode_normalization::is_nfkc(s)` shortcut before `nfkc().collect()` made folding ~8x
  faster on ASCII text with identical results (differential test).
- Σ-heavy text: `to_lowercase` ~57 ns/char; 60 MB takes ~1.7 s (one-time now).
- Mutant runs of in-crate proptests leave `crates/vault-core/proptest-regressions/`; delete it.
- Release app probe: `cargo test -p vault-app --release --bins -- --ignored --nocapture
  listing::tests::sort_timings` (first release build ~4 min). Core probe:
  `cargo test -p vault-core --release --test search_probe -- --ignored --nocapture`.
- Review follow-up (2026-12-24): test-only `listing::compute` runs BOTH paths (empty cache
  and `SearchCache::build`) and asserts equal items/rows. Real thaw test = `restore_backup`
  task (`backup_now`, `request_restore`, `confirm_restore`); `is_frozen()` true right after.
  Backup viewer test: `forget()` and live-session `lock` both drop its index.
- Staleness tests must assert the index is populated (len == live + trashed), else a
  never-updated index passes them (per-call fold of unseen items is always correct).
