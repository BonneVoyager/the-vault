---
name: unstamped-v5-fixture-decisions
description: 2026-12-23 — a never-stamped header at 5 is ACCEPTED (v5-unstamped fixture, how built, what core and vault-sync do with it, adopt_password_filtered is a no-op at 5); ledger pb06 moved to 5 and empty_base re-wrap removed
metadata:
  type: project
---

Follow-up of [[gap-tests-5b-decisions]] / [[upgraded-v5-fixtures-decisions]] (whose "cannot
exist at 5" fact is about WRITERS only; the reader accepts the shape).

**Facts measured (keep):**
- Parser: `slots_modified_at`/`slots_device_id` optional at every version (format.rs
  `Header::from_value`). From 3 on `Header::digest` covers the whole header stamp or not, so
  only a vault-key holder can strip/add a stamp (without key: `Tampered(Manifest)`).
- Core's slot drop on a password unlock of a never-stamped header is gated `version < 3`
  (vault.rs unlock step 6): at 5 a password unlock keeps every slot (enclave included).
- First save of it: stamp `(Some(1), Some(device_id))` (`header_for_write`), memory header stays
  unstamped; +52 bytes. Merge never adopts the unstamped peer header; a stamped peer's wins.
- vault-sync at 5: `needs_password_unlock` + `SaveBlocked::PasswordUnlockRequired` live (break
  tests fail); `adopt_password_filtered` is REACHED but changes nothing observable at 5 (call
  skipped by hand: all tests pass) and 03 §3's "the key slot the session came in through is
  thereby dropped" holds only below 3. Reported as owner question 2026-12-23.

**Fixture** `tests/fixtures/v5-unstamped.vault` (sha256 d6a0fbea...2d4c, 2140 bytes): v5-basic
unlocked, `add_enclave_slot(kek=[0x5a;32], 1_700_000_500_000)`, serialize, `common::reseal`
with both stamp keys `None`. Generator + permanent tests in `tests/unstamped_v5.rs` (reads the
fixture at RUN time so the generator compiles before the file exists; `create_new` guard).
v5-basic's attachment ref has NO blob: a full `rotate_key` on it stops `AttachmentsUnavailable`
after phase 1's save. Registered: fixtures_v5 NAMES/EXPECTED + SHAPES "never-stamped header",
pins_v5_codec row (records = v5-basic's) + save pin compares against the header as WRITTEN,
fixtures.rs `unstamped` closure, unknown_keys_v5 carve-out, 01 §9 line, fuzz seed.

**Ledger:** `bounds_1130::pb06_at_5_try_add_fills_the_last_of_256_slots` replaced pb06's part
at 4; `empty_base` now asserts the core version (no re-wrap). Ledger clippy fails in the
staged `hunt_core_1207.rs` (package 5c), not ours.
