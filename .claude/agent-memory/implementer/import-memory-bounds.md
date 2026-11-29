---
name: import-memory-bounds
description: vault-core CSV/1PUX importer memory-bound design (2026-11-29) - read-time Cost accounting, last-wins duplicate keys, csv scan mirror, serde_json preserve_order trap, probe crate for peak/diff measurements
metadata:
  type: project
---

Design after the 2026-11-29 rework (security review 2026-11-28 M-07/M-08/L-42 follow-up):

- `import/model.rs`: hand-written `lenient_struct!` macro replaces serde derive (derive rejects
  duplicate keys). `read_slot` drops the earlier value + releases its `Cost` before reading a
  repeated key; for `items`/`vaults`/`accounts` it also calls `sink_rollback` (truncate items,
  restore budget). Per-item `Cost` (text, fields, sections, tags) lives in a thread-local `READ`
  Cell; `Items` calls `begin_item()` per element; `sink_item` publishes the budget room and
  "loans" the tree's text to the budget during conversion (tree + new item + converted <= 64 MiB).
- FieldValue uses its own ordered `Node` tree (never `serde_json::Map`): document order, repeated key = first position + last value (what the app build with `preserve_order` did); composites written as compact JSON in that order. Re-review 2026-11-29 required this.
- **serde_json `preserve_order` is ON in workspace builds** (some vault-app dep enables it) but
  OFF under `cargo test -p vault-core` and even under `--workspace --exclude vault-app`; only a full `--workspace` selection (e.g. `cargo nextest run --workspace -E 'binary(onepux)'`) has it on. Anything depending on Map order differs per build.
- CSV: `scan_csv_records` is a port of csv-core's NFA for `csv_reader()`'s settings (BOM strip at
  offset 0, CRLF terminator, empty lines skipped). `records()` clones each record: use
  `read_record(&mut rec)` (saved 64 MiB on a 60 MiB cell). csv buffer doubles: <= 64 MiB.
- Measured peaks (release, counting allocator): CSV worst 128 MiB (60+ MiB mapped cell: buffer +
  copy), 1PUX worst 96 MiB.

**Why:** two review rounds failed on unbounded per-item trees and a BOM scan mismatch.
**How to apply:** probe crate with counting allocator + old-importer differential lives in the
session scratchpad (`probe/tests/mem_new.rs`, `dup_diff.rs`, `pux_diff.rs`); it may be gone, so
rebuild it from this description if needed. Re-run the diff with `preserve_order` both on and off.
