---
name: upgraded-v5-fixtures-decisions
description: 2026-12-22 package 1 of 12 of the removal of formats 1-4 — the v5-from-* and v5-twin-* fixtures, how they were made, the frozen-by-existence guard, the summary-literal permanent tests, the one shape that cannot exist at 5
metadata:
  type: project
---

Owner decided (2026-12-22) to remove formats 1 to 4 from the code (about 2,300 lines); only
format 5 will be read. Package 1 of 12 = the FILES; packages 2 and 3 pin golden bytes and
golden merges on them, so the files must never change. Builds on [[format-5-decisions]].

**Files** (`crates/vault-core/tests/fixtures/`): `v5-from-<old>` for v1-basic, v1-attach (+
`.vault.attachments/` blobs copied byte for byte: a blob binds vault id + ATTACHMENT_VERSION,
not the file version), v1-icon, v2-trash-legacy, v2-field-icon, v3-meta, v4-basic, v4-epoch,
v4-meta; made by unlock, `set_device_id([0x55;16])`, `upgrade_format`, `serialize`.
`v5-twin-base/a/b`: ONE format 4 vault built by the public API on `common::v4_vault()`
(so they share vault id and key with v4-empty and v5-history), saved, unlocked three times
and upgraded apart (devices 0x70 base, 0x7A A, 0x7B B; item ids 0x60-0x64, field ids
0x65-0x6C, attachment 0x6D, stamps `TW = T0 + 300`). A at +21..+24, B at +25..+27 (B's
password edit later than A's; no stamp tie, so no random-rev tie winner).

**Guard:** generators in `tests/fixtures_v5_provenance.rs` go through `write_new`, which
refuses an existing path, so a rerun cannot overwrite (checked: both panic "exists").

**Permanent tests** `tests/fixtures_v5.rs`: no `tests/common` (it embeds pre-5 fixtures
through include_bytes), no fixture below 5, no `upgrade_format`. A `summary()` renders each
file to lines (concealed value `*`, id `D`/`R`, stamps relative to T0) compared with a
literal `EXPECTED` table under `#[rustfmt::skip]`. `is_derived` is pub(crate) in the crate,
so the tests read the UUID version nibble through the public `encode_item_plain_for(5, ..)`
of a probe item carrying the rev (never printed).

**Facts found (keep):**
- None of the nine sources holds a history entry or a legacy `removed_history`: every id
  in a v5-from file is a derived FIELD-form id, no `prior`, no marker. History shapes come
  only from the twins.
- A header at 5 WITHOUT `slots_modified_at`/`slots_device_id` cannot exist (upgrade stamps
  old+1 or 1; a save stamps a never-stamped one). Pinned as an assertion; reported.
- Upgraded never-stamped v1 sources carry stamp 1; A and B tie at stamp T0+1, device decides.
- `fixtures.rs::every_fixture_in_the_directory_opens` decides legacy `kind` and stamp by
  NAME: new fixture names must be added there (done via `v5-from-` prefix strip + `v5-twin-`).
- Size: 1,000 lines of tests against a ~300 estimate (table ~135, rustfmt expansion).
