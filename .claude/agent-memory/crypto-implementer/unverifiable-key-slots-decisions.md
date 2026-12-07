---
name: unverifiable-key-slots-decisions
description: 2026-12-07 package E2 (security scan 2026-12-05 finding 25, owner option A) in vault-core — a password unlock of a never-stamped file below version 3 also drops every enclave/recovery slot (drop_unverifiable_key_slots, unlock step 6); what stays unchanged per path; test techniques for a full slot list after the rule; the vault-sync in-session password check that still keeps the key-slot header; stale doc lines left outside scope
metadata:
  type: project
---

Settled 2026-12-07, package E2 (security scan 2026-12-05 **finding 25**, owner decision
2026-12-07 option A). No format change, no `FORMAT_VERSION` bump, no fixture touched.
Extends [[verified-slots-reseal-mac-decisions]] (L-52) and [[pre-v3-unlock-drop-decisions]]
(opaque slots); supersedes the "Unchanged, pinned: enclave/recovery slots planted in a
never-stamped pre-3 file survive unlock and saves" paragraph there.

**Rule (one sentence for 01 §2):** an unlock that opened a `password` slot of a file below
version 3 whose header carries no `slots_modified_at` also drops every slot of another known
kind (`enclave`, `recovery`) from the unlocked vault, because a password verifies none of
them and nothing in such a file authenticates them; an unlock through another slot kind or
the vault key, a stamped header, and version 3 and 4 keep them.

**Code:** `UnlockedVault::drop_unverifiable_key_slots(&verified)` in `vault.rs`, called in
unlock step 6 right after `drop_unverified_password_slots`, same condition
(`password_kek.is_some() && header.slots_modified_at.is_none()`, inside `version < 3`).
Retains everything but `Slot::Key` with `kind != Password`; opaque and password slots are
owned by the two older helpers. So after such an unlock the header holds exactly the
verified password slots.

**Per path (unchanged unless noted):**
- `unlock(password)` and `unlock_with_kek` on a `password` slot: NEW drop.
- `unlock_with_kek` on an enclave/recovery slot, `unlock_with_key`: keep all (one of them
  may be the slot in use; nothing could verify the rest).
- Stamped header below 3: kept at unlock (v1.1 digest; two devices must not hold different
  sets under one stamp); `upgrade_format` and rotations drop them as always.
- `change_password`: never touches other kinds (02 guarantee 8), any version.
- An enrolment made through the API on a never-stamped file is NOT lost: `add_enclave_slot`
  stamps the header. Lost is only a slot a file carries with no stamp at all (a build from
  before v1.1), the accepted cost.

**Interpretations (mine):**
- "Known kind that is not password" is written as `kind != Password` on `Slot::Key`, so a
  kind a later build adds is covered without touching this.
- An empty `verified` set is a no-op (same guard as the password-slot helper): slots go only
  from a header in which this unlock verified a password slot. Unreachable from the API;
  pinned by a unit test on a hand-built header.
- Two helpers, not one "keep only verified password slots": each drop keeps one owner.

**Measured:** 255 planted enclave/recovery slots on `v1-basic` = header over 36,000 bytes;
after a password unlock the save is under 400 bytes (one password slot + stamp 1), and
`try_add_enclave_slot` succeeds (header under 600 with the enrolled slot).

**Tests (how to get a FULL slot list in an open vault now):** planting into a never-stamped
file no longer works on the password path. Use `parse_bounds.rs::stamped_v1_with_slots(total,
kind)` (stamped v1 + one item, slots added with `rewrite_with_key`), or any v3/v4 file with
`rewrite_with_key`. `planted_slots.rs`: `with_planted_key_slots(bytes, n)` (enclave/recovery
in turn, ids from 0x9600), `random_slot_of(id, kind)`. In `pre_v3_unknown_keys.rs` the
expected header and the reopen paths are path-dependent for an unstamped file (password
path: password slot only, saved file answers the enclave id with "no such slot").
Mutation check: with the one call removed, 8 tests fail.

**Changed expectations:** `planted_slots::planted_enclave_slots_stay_until_the_upgrade_and_
opaque_ones_go_at_unlock` replaced (flipped); `parse_bounds`: 256-slot test (never-stamped
cases keep 1, stamped case keeps 256), the two slot-cap tests start from a stamped header;
`pre_v3_unknown_keys`: two tests path-dependent. No fixture expectation changed:
`v1-forward` holds a password slot and an opaque slot only.

**Not closed here (separate package):** vault-sync `open_with`, branch "already unlocked,
no key mismatch": a password check opens the file (now filtered), drops that vault, clears
`needs_password_unlock`, and the Touch-ID session keeps its unfiltered never-stamped
header, which the next save stamps. Smallest fix offered: a vault-core method that lets an
open vault of a never-stamped pre-3 header take the slot set of a password-opened vault of
the same key (compare `local_state_tag`, no second Argon2 run), called by vault-sync in
that branch; or vault-sync reusing `adopt_reverified`. Either loses the enclave slot the
session came in through (same accepted cost). Also still true: a stamped peer header with
planted slots (an older build's blind save) is adopted whole by the header merge.

**Residual named by the security review of this fix (2026-12-07, SHIP WITH WARNINGS; 01 §2
"Residuals"):** a session opened through an enclave/recovery slot or the vault key keeps
every planted enclave/recovery slot, and a `change_password` (or a plain save) there stamps
the header with them in it; they then sit under a real stamp until `upgrade_format` or a
rotation. Core-API only today. Never write "after a password unlock none is left" without
this caveat. Doc comments corrected the same day: `drop_unverifiable_key_slots` in
`vault.rs` and the `MAX_SLOTS` doc in `format.rs` (comment-only, coordinator's request).

**Spec lines to keep aligned:** 01 §2 carries the rule sentence; 01 §1 "anyone able to write a never-stamped file can fill it" still holds
for key-slot and vault-key sessions.

**Fuzz note:** `vault_unlock_key` (v3/v4 fixtures, key path) and `vault_parse` (zero-KEK
`unlock_with_kek` and `unlock_with_key` on v2-basic/v4-basic, never Argon2) do not reach
this branch; it needs a password KEK on a never-stamped pre-3 file. Coverage is the
integration tests. Both ran clean for 120 s on 2026-12-07 (126,951 and 451,601 runs).
