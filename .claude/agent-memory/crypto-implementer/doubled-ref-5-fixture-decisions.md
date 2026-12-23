---
name: doubled-ref-5-fixture-decisions
description: 2026-12-23 vault-sync doubled-ref fixture moved to format 5 (tracked doubled-ref-5/), built by upgrade_format; the upgrade and a save at 5 keep a doubled attachment reference
metadata:
  type: project
---

vault-sync `tests/fixtures/doubled-ref-5/` (vault.bin + attachments/ with 2 blobs) replaces the
untracked format 4 `doubled-ref.vault/` (`.gitignore` `*.vault/` ignores package dirs; a fixture
package dir must NOT end in `.vault`). Tests copy it into a temp dir as `doubled-ref.vault`.

- Built by way (a): old package unlocked, device UPGRADER, `upgrade_format`, `serialize`; blobs
  copied byte for byte. Generator `regenerate_doubled_ref_5` (ignored) in vault-core
  `tests/fixtures_v5_provenance.rs`, needs the untracked source; refuses to overwrite.
- Finding: the 4 -> 5 upgrade keeps an item's doubled attachment reference (3 refs, 2 ids),
  key_epoch stays 0, vault.bin stays 1217 bytes. A save at 5 by our code keeps it too.
- Permanent proof: `fixture_holds_the_doubled_reference` in vault-sync `tests/doubled_ref.rs`.
- Break-check: without `repair_doubled_refs` core returns
  `ResealRefused(Duplicate { .. })` on the format 5 fixture.

**Why:** formats 1 to 4 are being removed; the repair rule had no other cover.
**How to apply:** when the old `doubled-ref.vault/` and the provenance file go, keep
`doubled-ref-5/` and the proof test; related [[verified-slots-reseal-mac-decisions]],
[[upgraded-v5-fixtures-decisions]].
