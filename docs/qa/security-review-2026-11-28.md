# The Vault: security review (follow-up)

| | |
|---|---|
| **Date** | 2026-11-28 |
| **Commit reviewed** | `30d3b07` (branch `main`, clean tree before and after) |
| **Previous review** | `docs/qa/security-review-2026-11-26.md` at `29ec705`; about 12,700 lines changed in `crates/` since, almost all of it fixes for that review |
| **Scope** | All five crates, the vendored `keepass` patch, the specs, the packaging scripts, the fuzz targets and the dependency policy |
| **Method** | Two jobs per track: try to break each fix of the previous review, then look for new defects with the new code first. Five parallel source-review tracks with reproductions built outside the repository; the lead reviewer re-ran the reproductions behind the main findings; baseline of tests, lints, `cargo deny`, `cargo audit`, property tests at 2,000 cases and all eight fuzz targets |
| **Prepared by** | Claude Code (AI review). This is not an independent professional audit and does not replace one. |
| **Finding ids** | Continue the previous report's numbering (M-06…, L-26…, I-15…), so an id names one finding across both reports |

## 1. Verdict

**Still no way was found for someone without the vault key to read secrets or forge vault content.** No Critical or High finding. Format version 3 held against every relabel, splice and header edit tried, and the cryptographic core is unchanged and sound.

Most of the 44 earlier findings are closed and stay closed under attack. Four fixes are incomplete, and the fix wave added new local state and new files on disk that bring their own weaknesses. The pattern is the same as last time: the problems are around the cryptography, not in it.

| Severity | New | Nature |
|---|---|---|
| Critical | 0 | |
| High | 0 | |
| Medium | 3 | One integrity guarantee still breakable after a merge; two import paths that exhaust memory from a file of a few kilobytes |
| Low | 21 | Backup and quarantine handling against a writer to the sync folder, the new freshness and Touch ID state, error text on screen, importer mapping, release scripts |
| Informational | 12 | Design limits, assurance gaps, wording |

Fixes of the previous review, by outcome (section 3 has the table):

| Outcome | Findings |
|---|---|
| Holds | M-04, L-02, L-08, L-09, L-14, L-15, L-18, L-19, L-22, L-24, I-03, I-10, I-14 |
| Holds, with a residual listed in this report | M-02, L-01, L-03, L-05, L-06, L-07, L-10, L-12, L-13, L-17, L-20, L-21, L-23, L-25, I-02, I-04 |
| Incomplete | M-01 (see M-06), M-05 (see M-07), L-04 (L-30), L-11 (L-36), L-16 (M-08), I-12 (I-23) |
| Open as before | M-03 (policy state still unauthenticated), I-01 (Touch ID never run on hardware), I-05 to I-09, I-11, I-13 |

### The six things to fix first

1. **M-06: the item-rollback splice of M-01 still works when two devices merge at the same time.** Both devices stamp their merge result `max + 1`; if they merged different versions of each other's file, two different records share one `(id, modified_at)` pair and either can replace the other in a saved file without the key. Reproduced: a password change is silently reverted, everything else stays current.
2. **M-07 and M-08: a 3.8 KB KeePass file or a 1.7 KB 1Password file takes 0.85 GB and 2.1 GB of memory at import**, growing linearly with two attacker-chosen numbers. The KDBX path has no import budget at all; the 1PUX budget does not count section titles. Reproduced.
3. **L-36: file names chosen by a writer to the sync folder still reach a toast unsanitised**, including on the unlock screen, through the free-text error event. L-11 is not closed. Reproduced at the event, traced to the screen.
4. **L-37 to L-39: the rollback warning added for I-02 is weak in three ways.** It is a 3-second toast that the app's own next toast replaces; its anchor can be raised from a file nobody authenticated; and all per-vault security state is keyed by the plaintext vault id, so a different file with that id can reset it.
5. **L-30: an authentic old copy of the vault, planted in `backups/` under a later name, makes the app delete every genuine snapshot older than 24 hours.** L-04 is not closed for authentic files. Reproduced.
6. **M-03 and I-01 remain open.** The Touch ID policy is still an editable settings file (writing the current time passes all three rules), and Touch ID has still never run on a signed build.

### What has not been verified

- **Touch ID, the Keychain and the Secure Enclave on hardware**, and any signed or notarised build. Only the unsigned bundle in `target/package/` was inspected.
- **The GUI was not driven.** Everything about toast order, the main-thread stall in L-40 and the post-sleep gate is from code. `vault-app` tests were run; the app was not.
- **Two real devices and a real sync provider.** M-06 and every sync-folder finding were shown with the libraries on local APFS.
- **The spec-check ledger** (`qa/spec-checks`) was not run in this review.

## 2. Scope and method

### What changed since the previous review

Seven fix waves and one bug hunt landed between `29ec705` and `30d3b07`: format version 3 (the manifest binds the whole header and each record's unknown keys), the symmetric merge restamp, the header merge guard, attachment quarantine, authenticated backup retention, the local Unsaved fallback and package Repair, the freshness anchor, remembered KDF costs, importer caps, a vendored `keepass` with an inflate cap, the non-modal file panel, the sleep-aware idle lock, CLI escaping by Unicode category, and signing groundwork. This review treats that code as the least examined part of the project.

The adversary table and the severity scale are those of the previous report (section 2 there) and are not repeated in full:

| Level | Meaning |
|---|---|
| Critical | An in-scope attacker without the key reads secrets or forges content |
| High | A stated protection fails with realistic prerequisites and exposes secrets, or the whole vault is lost without recovery |
| Medium | A stated guarantee or control is broken or bypassable by an in-scope attacker, with integrity or availability impact or extra preconditions |
| Low | Hardening gap, limited impact, or needs a position the threat model excludes |
| Informational | Design limit, assurance gap or documentation issue |

### Review tracks

| Track | Covered | Reproductions |
|---|---|---|
| A: `vault-core` format, crypto, merge, attachments, generator | All eleven source files in full, specs 01, 02, 03 §5 | Two throwaway crates, eight probe binaries |
| B: `vault-sync` | Every source file, spec 03 | Twelve throwaway integration tests using the crate's `test-support` hooks |
| C: `vault-macos`, packaging, signing | Every source file, every `unsafe` block, all scripts, the built bundle | QR timing and ImageIO probes, the entitlement checker run against ad-hoc signed bundles |
| D: `vault-app` state and policy layer | About 14,000 lines of state code in depth; screens through delegated read passes with the key claims re-checked | A probe against the real `vault-core` and `vault-sync`; the app itself was not built |
| E: `vault-cli`, importers, vendored `keepass`, export, TOTP, fuzz targets, `deny.toml` | All in full, plus the dependency sources a claim rests on | Generators for hostile KDBX, 1PUX, CSV and ZIP inputs, a scratch build of the CLI, a structure-aware mutation loop |

Each finding is marked **Reproduced** (run at least twice), **Traced** (followed in code, not run) or **Plausible** (needs a runtime or hardware check). A dagger (†) means the lead reviewer re-ran the track's reproduction and got the same result.

### Baseline at this commit

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | Exit 0 (only the third-party `block v0.1.6` future-incompatibility notice) |
| `cargo nextest run --workspace --exclude vault-app --exclude vault-macos` | 779 passed, 14 skipped |
| `cargo test -p vault-app` | **694 passed, 1 failed, 2 ignored.** The failing test is intermittent (I-25) |
| `VAULT_SKIP_GUI_TESTS=1 cargo test -p vault-macos` | 78 passed, 2 ignored |
| `cargo deny check` | advisories, bans, licenses, sources all ok |
| `cargo audit` | Root: no vulnerability, 9 unmaintained warnings (`chrono`, `instant`, `paste`, `rustls-pemfile`, `rustybuzz`, `ttf-parser`, and new since yesterday `zbus_names`, `zvariant`, `zvariant_derive`). `qa/spec-checks` and `fuzz`: `chrono` only. The vendored `keepass` is not covered by either tool (L-44) |
| Property tests, `VAULT_PROPTEST_CASES=2000` | `merge_props` 10/10, `record_keys_props` 1/1, `binding_props` 3/3. They pass although M-06 exists: the laws cover one merge at a time |
| Fuzzing, 120 s per target | All eight targets clean, 6.03 million executions in total, no crash, no artifact |
| Repository after review | Unmodified apart from this report |

`target/debug/deps` holds about 413,000 files, four times the size at which `CLAUDE.md` says watcher tests start paying seconds of scan time; the `vault-app` suite took 652 s. A `cargo clean` is due.

## 3. Status of the previous findings

Verdicts are from this review's attempts to bypass each fix, not from the earlier Status column.

| ID | Verdict now | Evidence and residual |
|---|---|---|
| M-01 | Holds for one merge; the guarantee is still breakable | 16 splices across 8 variants refused (tombstones both ways, `created_at` only, own pre-merge record). Two concurrent merges collide: **M-06** |
| M-02 | Holds with residual | Nothing is deleted from `attachments/` any more, moves never replace. Move-back trusts size only: **L-31** |
| M-03 | **Open as before** | A far-future stamp is denied. A stamp of now (or up to now + 300 s) with zero failed attempts passes all three rules after a reboot and after 9 days; another `HOME` works too; **L-39** adds a route that survives the planned Keychain move |
| M-04 | Holds | No `runModal` in the workspace; gpui's own panels and alert use completion handlers; lock cancels the image panel. The "lock flag honoured first" half of the recommendation was not done: **L-40** |
| M-05 | Inflate cap holds; the impact is still reachable | Streaming and inclusive on KDBX3, KDBX4 and compressed binaries (one byte over the cap: refused at 311 MB in 0.05 s). The cap is per stream (8 compressed binaries: 2.4 GB from an 11 KB file, documented in spec 02). Other routes: **M-07** |
| L-01 | Holds for cost edits | Any other header edit still reads as a wrong password: **I-15** |
| L-02 | Holds | Forged stamps 1, 2 and `u64::MAX`, an edit of the saved file, a stripped stamp: all `Tampered(Manifest)` |
| L-03 | By design, hint present | The hint leaves out two facts: **L-29** |
| L-04 | **Incomplete** | Empty, foreign and forged-body plants hold. An authentic stale copy evicts genuine snapshots: **L-30** |
| L-05 | Holds with residual | Fallback folder, modes and Repair behave as specified. Gaps: **L-33**, **L-34** |
| L-06 | Holds with residual | Saves stay under 0.25 s with 200,000 planted names. Side effects of the cap: **L-32**, **I-18** |
| L-07 | Holds | Every profile unwinds, caps run before allocation (an over-cap PNG is refused in 5.7 ms). Decode time is unbounded: **L-35** |
| L-08 | Holds | 11 polyglots with a PNG or JPEG signature in front were all claimed by ImageIO's PNG or JPEG reader on macOS 27.2.1; unprefixed files never reach ImageIO |
| L-09 | Holds | 0600 files, 0700 directory, exclusive random temp, symlink at the final path refused, old modes narrowed |
| L-10 | Holds | Memory-only residual, never drawn while locked: the editor's title and tag draft survive a lock when the item has no field rows |
| L-11 | **Incomplete** | The typed events are sanitised; the free-text error event is not: **L-36** |
| L-12 | Holds with residual | The cloud check misses sync clients with their own folder, network volumes and "Save decrypted copy…" for attachments |
| L-13 | Holds | Menu-bar actions are ungated for under a second after wake (negligible) |
| L-14 | Holds | 38 hostile ZIP shapes, none over the limit accepted |
| L-15 | Holds | 80,000 custom fields in 0.18 s (was 8.6 s); linear to 1.28 million |
| L-16 | **Incomplete** | The row and item caps hold. The byte budget is bypassable (**M-08**), and the real peaks at the caps are 1.62 GB for 1PUX and 1.69 GB for CSV, not the 640 MB the spec states |
| L-17 | Holds | 1,712 adversarial cells round-trip exactly. Password and TOTP cells are now live formula cells: **I-24** |
| L-18, L-19 | Hold | No raw control, format or line-separator character on any print path tried |
| L-20 | Holds | The flag is refused unless `VAULT_DEV_KDF=1` exactly. The app's advice text is wrong: **L-41** |
| L-21 | Holds | Gate clean. Blind spot for the vendored crate: **L-44** |
| L-22 | Holds, now checked on a real bundle | 0 builder-path strings, `VaultGitRevision` present. The script does not pin where cargo writes: **L-45** |
| L-23 | Holds on today's macOS | The script, run unmodified, fails a bundle signed with `get-task-allow`. Weaknesses: **L-46** |
| L-24 | Holds | `dist` only; `--release` builds have no overflow checks |
| L-25 | Holds for write errors | A killed export still leaves plaintext: **I-20** |
| I-01 | **Open** | Groundwork is consistent by reading and nothing fails open on an unsigned build. Still never run on hardware |
| I-02 | Holds with residuals | The bookkeeping is right; the warning and its anchor are weak: **L-37**, **L-38**, **L-39** |
| I-03 | Holds | README corrected |
| I-04 | Holds for version 3 | Relabels in every direction fail; all three unlock paths share one verification. Files still below 3 keep the old holes: **L-26**, **L-27**; one field slips through the upgrade: **I-16** |
| I-05 to I-09, I-11 | Unchanged | No code change in the files concerned |
| I-10 | Holds | The dist binary contains no unconcealed write and no screen-capture call |
| I-12 | **Partly** | Four targets added and all eight run clean, but the KDBX XML path and the 1PUX mapping are still out of reach: **I-23** |
| I-13 | Unchanged | No CI. The intermittent test (I-25) is the visible result this time |
| I-14 | Holds | TOTP period 0 and 301 refused, 300 accepted; reveal escaping is reversible |

Statuses in the previous report that should be amended: M-05, L-04, L-11 and L-16 read "Fixed" and should read "Partly fixed"; I-02 should read "Fixed with residuals".

## 4. New findings summary

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| M-06 | Medium | vault-core | Two concurrent merges save different records under one `(id, modified_at)`; the M-01 splice works again | Reproduced † |
| M-07 | Medium | importers | KDBX import has no item or size budget | Reproduced † |
| M-08 | Medium | importers | 1PUX section titles bypass the import budget | Reproduced † |
| L-26 | Low | vault-core | Pre-v3 file: planted keys equal after canonicalisation make every save fail and the Unsaved copy unreadable | Reproduced † |
| L-27 | Low | vault-core, sync | Pre-v3 file: header ballast past 16 KiB makes every save write a snapshot that is never pruned | Reproduced † |
| L-28 | Low | vault-core | A hostile 64 MiB `vault.bin` costs 2.2 GB and 2 to 3.5 s per parse | Reproduced |
| L-29 | Low | vault-core, app | Key rotation leaves attachment keys unchanged, and only helps if the password is changed first | Reproduced † (order) |
| L-30 | Low | vault-sync | An authentic stale copy under a later name evicts genuine snapshots | Reproduced † |
| L-31 | Low | vault-sync | A planted right-sized file in quarantine is restored instead of the authentic blob, which is then deleted | Reproduced † |
| L-32 | Low | vault-sync | Past the 10,000-entry cap: repeated snapshots, no retention, a partial backup list, no signal | Reproduced † (count varies) |
| L-33 | Low | vault-sync | A planted `.lock` or a directory named `vault.bin` blocks open, save, restore and Repair | Reproduced |
| L-34 | Low | vault-sync | A blocked session's only copy of its edits goes into the sync folder; one planted name defeats the covering rule | Reproduced † |
| L-35 | Low | vault-macos | A small crafted image keeps the QR decoder busy for minutes to hours; the scan button stays dead | Reproduced † |
| L-36 | Low | vault-app | Attacker-named files reach a toast and the status line unsanitised, also on the unlock screen | Reproduced (event), traced (screen) |
| L-37 | Low | vault-app | The stale-file warning is a 3-second toast that the app itself replaces | Traced |
| L-38 | Low | vault-app, sync | The freshness anchor can be raised from a file that was never authenticated | Reproduced (sync API), plausible (app timing) |
| L-39 | Low | vault-app | Touch ID policy, KDF memory, the anchor and the Keychain item are keyed by the plaintext vault id | Traced |
| L-40 | Low | vault-app | The auto-lock tick starts with a main-thread sync poll that can wait 30 s per iCloud file | Traced, stall plausible |
| L-41 | Low | vault-app | The weak-KDF toast recommends an action that does not raise the costs | Traced |
| L-42 | Low | importers | Some imported secrets land in plain, unmasked text fields | Reproduced (synthetic files) |
| L-43 | Low | vault-cli | The CLI exits 0 on any failure when stderr is a closed pipe | Reproduced |
| L-44 | Low | build | The vendored `keepass` is invisible to `cargo audit` and `cargo deny` | Traced in the tools' sources |
| L-45 | Low | build | `package.sh` can sign a stale binary under the current revision | Traced, mechanism reproduced |
| L-46 | Low | build | The entitlement checker relies on a `codesign` form being retired, and its deny-list is gone | Plausible (a), reproduced (b) |
| I-15 to I-26 | Info | various | See section 7 | |

## 5. Medium severity findings

### M-06. Two concurrent merges save different records under the same `(id, modified_at)`

**Component:** `vault-core` · **Status:** Reproduced † · **Location:** `crates/vault-core/src/vault/merge.rs:374-379`, `crates/vault-core/src/vault.rs:376-383`

**What the project claims.** `specs/02-core-api.md` guarantee 6: "`merge_from` never saves a record under a pair that an earlier record with different bytes used". The README says rolled-back items are detected "across merges too". A comment at `merge.rs:176` says both sides of a merge compute the same stamp.

**What happens.** The manifest still identifies a record only by `(id, modified_at)`:

```rust
.any(|(e, p)| (e.id, e.modified_at) != *p)
```

The M-01 fix gives every merge result that is not one of its two inputs the stamp `max(ours, theirs) + 1`. That stamp is deterministic, and it is the same on both devices. The content is the same only if both devices merged the same two versions. When device B merges an older file of A while A, which has edited again, merges B's file, both write `max + 1` with different content. Either record is then a valid substitute for the other.

**Reproduction.** A edits the username at 8 s and saves. B, which has not seen that file, marks the item favourite at 10 s and saves. A changes the password at 9 s. A merges B's file; B merges A's first file.

```
A after merging B's file      item.modified_at=10001 [username=alice@example.com@8000, password=NEW-password@9000]
B after merging A's OLD file  item.modified_at=10001 [username=alice@example.com@8000, password=old-password@1]
record stamps: A's file 10001, B's file 10001
SPLICED FILE UNLOCKS CLEANLY  item.modified_at=10001 [username=alice@example.com@8000, password=old-password@1]
  the rest of A's file is current: other item title = "Unrelated, edited later on A"
```

The last two lines are A's saved file with one record replaced by B's. It unlocks with no error. Source in appendix A. A second route needs no interleaving: an item whose stamp is ahead of both clocks gets `prev + 1` on every local write, so concurrent edits collide at once.

**Impact.** An attacker with write access to the sync folder, and no key, reverts one item to the other device's version while every other item stays current. The realistic harm is a silently lost password change. The freshness anchor cannot notice, because stamps and item count are unchanged. No secret is disclosed.

**Limits on the attack.**

- It needs concurrent edits of one item on two devices plus the stale-file interleaving (ordinary cloud latency provides it), or the clock-ahead precondition.
- The window is the same as for M-01: the splice must land while the merged file is current and its device is locked or closed. One more exchange converges both devices on `max + 2`.
- The same attacker can already replace the whole file with an older copy, which the project accepts. The added power is selectivity.
- Bug hunt 2026-11-27 note N7 saw the three-device form of this as a note. This is two devices, with a working splice.

**Recommendation.** Put something that identifies the record's bytes into its manifest entry: the 16-byte AEAD tag, or SHA-256 of nonce and ciphertext. `serialize` already rebuilds every record and the manifest with fresh nonces on each save, so this is one field per entry and no change to the merge. It also closes N7, the same-millisecond case and `u64::MAX` saturation. It is a format change: a new `FORMAT_VERSION`, a fixture, and the upgrade path. Keep the restamp, which convergence still needs. Add a two-merge law to `merge_props.rs`; the present laws pass at 2,000 cases with this defect in place.

---

### M-07. KDBX import has no item or size budget

**Component:** importers (`vault-core`) · **Status:** Reproduced † · **Location:** `crates/vault-core/src/import/kdbx.rs:118-143`

**What the project claims.** M-05 is recorded as fixed. `specs/02-core-api.md:220` gives CSV and 1PUX a budget of 100,000 items and 64 MiB of imported text; KDBX is absent from that sentence, and the only residual the spec admits is compressed attachments.

**What happens.** `import_kdbx` never uses `ImportBudget`, and it copies the whole group path into every entry and every child group:

```rust
let tag = path.join("/");
if !item.tags.contains(&tag) {
    item.tags.push(tag);
}
…
let mut next = path.clone();
next.push(child.name.clone());
groups.push((child.id(), next));
```

Memory is the group-name length times the number of entries. A highly repetitive name compresses to almost nothing, so the file stays tiny. Separately, a minimal entry costs about 2.3 bytes of file and about 3 KB once built.

| KDBX file | Content | Peak memory | Time |
|---|---|---|---|
| 3,776 bytes | one group with a 1 MiB name, 800 entries | 852 MB | 0.07 s |
| 3,869 bytes | 1 MiB name, 800 empty child groups | 852 MB | 0.08 s |
| 2.26 MB | 1,000,000 minimal entries | 3.0 GB | 3.1 s |
| 1.1 MB | one entry with 400,000 history versions | 615 MB | |

Growth is linear in each factor. A 16 MiB name with 100,000 entries would be a file of about 250 KB asking for 1.6 TB (extrapolated, not run to exhaustion).

**Impact.** The sender of a hostile `.kdbx` with its password: the app imports on a background thread while unlocked, the process is killed or the Mac driven into swap, and unsaved edits are lost. A second effect, traced but not run in the app: an import can also succeed with more than 64 MiB of text, after which the vault is over the save cap and every save refuses.

**Recommendation.** Use `ImportBudget` in `import_kdbx`: reserve per entry, charge the tag after the push, and charge the path before cloning it. For the entry-count cost inside the dependency, add an entry, group and binary count guard to the vendored patch or lower the XML cap. Add both reproductions as tests.

---

### M-08. 1PUX section titles bypass the import budget

**Component:** importers (`vault-core`) · **Status:** Reproduced † · **Location:** `crates/vault-core/src/import.rs:476`, `:147-164`

**What the project claims.** `specs/02-core-api.md:220`: a 1PUX import fails with `TooLarge` "past 100 000 items or 64 MiB of imported text", "before the vault save cap". L-16 is recorded as fixed.

**What happens.** The section title is cloned into every field of the section:

```rust
f.section = section.filter(|s| !s.is_empty()).map(str::to_owned);
```

`ImportBudget::charge` sums the title, field names, field values, history and tags. It does not count `f.section`, and it runs once per item after the item has been built.

```
1,655-byte .1pux, one item, a 1 MiB section title, 2,000 fields:
OK items=1 fields=2000 text_bytes=2097176895     peak 2.12 GB, 0.19 s
```

The import is accepted with 31 times the budget. 800 fields give 853 MB from 1,496 bytes.

**Impact.** The sender of a hostile `.1pux`, with no password needed: memory exhaustion of the unlocked app from a file under 2 KB, or an accepted import that puts the vault over the save cap.

**Recommendation.** Count `f.section` in `charge`, and charge inside the section loop before the copy. Better, store the title once per section. Correct the spec's "about 640 MB" figure: the measured peak without any trick is 1.62 GB (one item with 932,056 fields, an 82 KB file).

## 6. Low severity findings

### vault-core

**L-26. Pre-v3 file: planted keys that are equal after canonicalisation make every save fail and the Unsaved copy unreadable.** *Reproduced †.* `crates/vault-core/src/format.rs:373-378`; `crates/vault-sync/src/synced.rs:761-766`, `:617`.
The duplicate-key check compares map keys as written; the writer canonicalises them. Two unknown keys `{a:1,b:2}` and `{b:2,a:1}` pass the parser, are preserved, and are written as the same key twice, which this build's own parser then rejects. In a version 1 or 2 file such keys can be planted without the key in the header, an item record or the manifest record.

```
open: ok; unlock: Ok(())
save #0: Err("vault file is malformed: header: duplicate map key Map([(Text(\"a\"), …")
lock outcome: Snapshotted
the Unsaved copy (1917 bytes) parses: Err("vault file is malformed: header: duplicate map key …")
```

The file opens normally, every save of the session fails, and at lock the app reports that the changes were kept in a copy nothing can open. Exposure is narrow: only sessions on a pre-v3 file that do not upgrade, which means the CLI and a Touch ID unlock; a password unlock in the app upgrades and drops the keys. Version 3 gives `Tampered(Manifest)`. *Fix:* canonicalise the key before the duplicate check; re-parse the Unsaved copy before reporting `Snapshotted`; add `parse(serialize())` to the `vault_parse` fuzz target.

**L-27. Pre-v3 file: header ballast past 16 KiB makes every save write a snapshot that is never pruned.** *Reproduced †.* `crates/vault-sync/src/backup.rs:53`, `:531`, `:577-591`.
Unknown top-level header keys of a version 1 or 2 file are bound to nothing and rewritten by every save. Once the header passes the 16 KiB read cap, every snapshot of the app's own file fails the header check, so the hourly rule never finds a snapshot and each save writes another one, listed as unknown and never deleted. With 20,000 bytes of ballast three saves left three snapshots; with ballast near the 64 MiB cap, three 64 MiB snapshots. Same exposure limit as L-26. *Fix:* in vault-core, drop unknown plaintext keys of a pre-v3 file at unlock, as `upgrade_format` already does (this closes L-26 as well; no writer of this project ever emitted any); in vault-sync, count a snapshot this process just wrote as validated.

**L-28. A hostile 64 MiB `vault.bin` costs 2.2 GB and 2 to 3.5 s per parse.** *Reproduced.* `crates/vault-core/src/format.rs:286-297`, `:1062-1068`.
Header and body are decoded whole into CBOR value trees before any structural check. The real header followed by an array of one-byte items peaks at 2,219 MB. No key is needed, and vault-sync parses the primary on every external change. Availability only, bounded by the file cap. *Fix:* reject a body array whose declared length exceeds `body_len / 64`, reject indefinite-length containers, and cap the header length.

**L-29. Key rotation leaves attachment keys unchanged, and only helps if the password is changed first.** *Reproduced † (order).* `crates/vault-core/src/vault.rs:1565-1587`; `crates/vault-app/src/screens/security.rs:30-38`; `specs/01-vault-format.md:73`.
Spec 01 describes rotation as "re-encrypt everything" and the app says it "replaces the key that encrypts every item". Each attachment has its own key stored inside the item; rotation carries those references over and never re-seals a blob. And rotation wraps the new key under the password it is given:

```
rotate, then change password: old password + intermediate file opens the current file: Some(2)
change password, then rotate: old password + intermediate file opens the current file: None
```

Someone who knows the old password and holds the file written between the two steps (or its snapshot) can still open the current vault. *Fix:* offer one "change password and rotate" step that never writes the intermediate file; say in the hint and in spec 01 that attachments keep their keys.

### vault-sync

All five are against the compromised cloud account. They stay Low because that adversary can usually delete files directly. What they add is that a one-time plant makes the app do the deleting later, or that a recovery path the fixes promise does not work.

**L-30. An authentic stale copy under a later name evicts genuine snapshots.** *Reproduced †.* `crates/vault-sync/src/backup.rs:324-369`, `:788-799`.
Age and retention bucket come from the file name. Before deleting the other snapshots of a bucket, the code checks only that the bucket's holder authenticates under the vault key. Any old complete file of this vault does. The attacker copies one (the oldest snapshot already in `backups/`, or a `vault.bin` from the provider's history) to a name at 23:59:59 of each day that holds a genuine snapshot.

```
CONTROL (no plants): genuine snapshots after retention = [… true, … true, … true, … true]
ATTACK: genuine snapshots after retention = [… false, … false, … false, … false]
ATTACK: restoring the oldest remaining backup yields items = ["mail"]
```

Every backup older than 24 hours then holds the attacker's chosen old state, and `backups/` is the recovery path for the whole-file rollback the project accepts. Snapshots younger than 24 hours are never touched. *Fix:* before deleting S on the strength of holder H, also require that H's content is not older than S's, by comparing their `Freshness`; it is authenticated for H at that point.

**L-31. A planted right-sized file in quarantine is restored instead of the authentic blob.** *Reproduced †.* `crates/vault-sync/src/attachments.rs:363-412`, expiry `:323-355`.
Move-back from `attachments/orphaned/` picks the lowest copy number whose length matches. Nothing is authenticated. Blob sizes are readable, so a writer plants `orphaned/<id>.bin` with junk of the right size and rolls `vault.bin` back; cleanup then quarantines the real blob as `<id>.bin.1`. When the user restores the newest snapshot, the junk is moved back, the attachment shows as present but corrupt, and the authentic copy is deleted after 30 days.

```
after restore_from(newest): orphaned/ = ["….bin.1"]
attachment_state = Present
open_attachment -> attachment … is corrupt or tampered
31+ days later: orphaned/ = []
```

This is M-02's scenario plus one planted file per blob. *Fix:* authenticate each candidate before moving it back, as the conflict-package copy already does; never expire a quarantined copy whose id is referenced while the in-place blob is absent or does not verify.

**L-32. Past the 10,000-entry cap: repeated snapshots, no retention, a partial backup list, no signal.** *Reproduced †, count varies by run.* `crates/vault-sync/src/backup.rs:577-652`, `:772-780`.
The listing stops after the first 10,000 directory entries in directory order. A genuine snapshot counts for the hourly rule only if it falls inside that window. With 200,000 planted empty files, 30 dirty saves inside one hour wrote 3 snapshots in the lead reviewer's run and 30, 30, 21 and 1 in four runs of the track, depending on where APFS placed the new names. The expected rate is about N/10,000 extra snapshots per hour of editing. Retention is off for as long as the directory is over the cap, the Settings list shows only the entries inside the window, and the only trace is a log line. A comment at `backup.rs:575` says planted names "at worst cause one extra snapshot". *Fix:* emit one event per session when a listing is truncated; for the hourly rule, remember the time of the last snapshot this session wrote.

**L-33. A planted `.lock` or a directory named `vault.bin` blocks the vault, and Repair does not cover either.** *Reproduced.* `crates/vault-sync/src/lock.rs:120-147`; `crates/vault-sync/src/synced.rs:1087-1106`.
A directory or symlink named `.lock` inside the package makes every save, every restore, `repair_package` and `SyncedVault::open` fail, so after a restart neither the app nor the CLI opens the vault. Repair takes the lock first and handles only `backups` and `attachments`. A directory in place of `vault.bin` blocks saves the same way and Repair returns "nothing to repair". Edits are still preserved at lock. Whether a real provider delivers a dot-entry or a directory as planted was not tested. *Fix:* let Repair handle a non-regular `.lock` or `vault.bin`, without needing the lock to repair the lock.

**L-34. A blocked session's only copy of its edits goes into the sync folder.** *Reproduced †.* `crates/vault-sync/src/synced.rs:613-669`.
The local fallback added for L-05 is used only when the Unsaved write into `backups/` fails. An attacker who blocks saving with a newer-version stub and leaves `backups/` alone gets the copy written where they can remove it. Separately, the rule that avoids writing the same Unsaved copy twice looks at one entry, the newest by name; a planted `<name>-2099-…-unsaved.vault.bin` is always that entry and never opens, so each lock writes another full copy that retention never prunes (5 copies for 5 locks, against 1 in the control). *Fix:* when the reason to preserve is a blocked save, a key mismatch or a missing primary, also write the copy to the local folder; let the covering check try the newest few entries that authenticate.

### vault-macos

**L-35. A small crafted image keeps the QR decoder busy for minutes to hours.** *Reproduced †.* `crates/vault-macos/src/qr.rs:118-144`; `crates/vault-app/src/state/qr.rs:154-170`.
The `catch_unwind` added for L-07 contains panics; nothing bounds work. `rqrr` keeps every finder pattern it sees and copies the whole image for every candidate triple, so an image that is a lattice of finder patterns costs roughly the cube of their number.

| Image | Result |
|---|---|
| 5,549-byte PNG, 400 × 400 | 19 to 32 s (19.1 s in the lead reviewer's run) |
| 600 × 600 lattice | 359 s |
| 13,838-byte PNG, 1000 × 1000 | Not finished after 580 s |

The pixel cap allows fifty times more. One core is pinned, and because the scanning flag is cleared only when the task returns, "Scan QR from image…" stays disabled for the rest of the process, across lock and unlock. The UI, auto-lock and saving are unaffected. *Fix:* give the scan a deadline in the app and reset the flag on lock; cap the number of finder patterns in a vendored `rqrr`, as was done for `keepass`, and report upstream.

### vault-app

**L-36. Attacker-named files reach a toast and the status line unsanitised.** *Reproduced at the event, traced to the screen.* `crates/vault-app/src/state/sync.rs:566-582`; text built at `crates/vault-sync/src/synced/reconcile.rs:567-569`, `:611`, `:807`.
Spec 05 §2.3 says every file name read from disk that reaches a toast goes through `disk_name`. The typed events do. `SyncEvent::Error` carries free text with the full path, and the app shows it as it is:

```rust
SyncEvent::Error(message) => self.sync_error(message, cx),
```

Any file named `vault*.bin` inside the package is a conflict candidate, so the rest of the name is free. A candidate over 64 MiB is reported before the locked check, so the text appears while the unlock screen is showing:

```
[locked] Error event text: /…/My.vault/vault \u{202e}kcolnu ot drowssap ruoy retne-eR.bin is too large to be a vault file
```

That is attacker-chosen text with a right-to-left override, uncapped, in a toast under the master password prompt. A copy of the vault with one flipped bit produces the same through "could not merge …". The `Malformed` error text of vault-core adds to this: it embeds attacker data without a length bound (I-17). Display only: no secret is exposed. *Fix:* sanitise at the sink, with one function for every sync error text before it becomes a toast or status line; better, typed events that carry a path.

**L-37. The stale-file warning is a 3-second toast that the app itself replaces.** *Traced.* `crates/vault-app/src/state.rs:1137-1145`, `:910-923`; `crates/vault-app/src/state/sync.rs:245-260`.
The rollback warning added for I-02 is an ordinary toast, and only danger toasts are protected from replacement. Three ways it disappears:

1. In the same unlock, the Touch ID clean-up toast is set unconditionally after it (`this.stale_cleaned(cleaned)`). A file rolled back to a copy from before Touch ID was enrolled produces exactly this sequence, so the warning is replaced before a frame is drawn.
2. One tick later, queued sync events are handled. A planted garbage `vault 2.bin` is re-reported after every unlock and its toast displaces the warning each time.
3. The same file opened again in the same app session shows nothing, and the flag behind the warning is never drawn anywhere.

The anchor is the only signal for the rollback the project accepts as a limit. *Fix:* show a stale file as a strip, like the save-blocked strip, for as long as the flag is set; pass `stale` into `stale_cleaned`.

**L-38. The freshness anchor can be raised from a file that was never authenticated.** *Reproduced at the vault-sync API; the timing inside the app is plausible.* `crates/vault-app/src/state/sync.rs:455`; `crates/vault-sync/src/synced.rs:1442-1444`.
`on_disk_freshness()` reads plaintext stamps from whatever file vault-sync last adopted, including one that does not open with the vault key. The app's `Merged` handler raises the anchor from that live value, not from the authenticated `peer` it was handed. A forged same-id file with a rewritten stamp arriving between a queued merge and its handling leaves the anchor near `u64::MAX`:

```
on_disk_freshness() now: Some(Freshness { max_item_modified_at: Some(18446744073709551360), … })
```

After that every authentic file is "older than the version last seen on this Mac" on every unlock, and only a restore resets it. The user learns to ignore the one rollback signal. It is a race the attacker cannot time through a sync client, but attempts are free. *Fix:* raise from `peer`; return `None` from `on_disk_freshness()` while the adopted file is unverified; refuse stamps more than a day ahead of the clock.

**L-39. Per-vault security state is keyed by the plaintext vault id.** *Traced; no impostor file was built.* `crates/vault-app/src/state.rs:1581`; `crates/vault-app/src/state/touch_id.rs:116-125`, `:248-258`; `crates/vault-app/src/state/security.rs:119-125`.
The Touch ID policy, the remembered KDF costs, the freshness anchor, the Touch ID Keychain item and the local Unsaved folder are all looked up by the vault id from the plaintext header. A different file carrying that id, unlocked with its own password, is treated as the same vault:

- `password_unlocked` resets the real vault's policy clock and failed-attempt count. This route outlives the planned move of the policy into the Keychain (M-03). Whether the impostor must also carry a copy of the real enclave slot record to avoid the slot-gone clean-up was not established.
- The remembered KDF costs are overwritten, so the L-01 hint can be suppressed or made to fire on an untouched file.
- The anchor rises to stamps the impostor's author chose: the false alarm of L-38 without a race.
- A failed Touch ID attempt on the impostor marks the real enrolment stale, and the next password unlock deletes the real Keychain item and enclave key.

The adversaries are the person with the login session and an enrolled finger, and the sender of a vault package the user opens with a supplied password. No secret is exposed. *Fix:* keep a tag derived from the vault key beside each local entry and honour or update the entry only when the unlocked vault reproduces it.

**L-40. The auto-lock tick starts with a main-thread sync poll that can wait 30 s per iCloud file.** *Traced; the stall needs iCloud to confirm.* `crates/vault-app/src/state.rs:1486-1503`; `crates/vault-macos/src/icloud.rs:88-107`.
The one-second tick calls `poll_sync` before it decides whether to lock. `poll` reads the primary and up to 8 conflict candidates, and each read first waits, sleeping on the main thread, for an iCloud placeholder to download, for up to 30 s. While it waits, the idle check, the sleep and screen-lock signals and the clipboard clear do not run. Locking is delayed, not skipped. This is the unimplemented half of the M-04 recommendation. *Fix:* decide the lock first in `tick` and poll afterwards; move the download wait off the main thread; let the AppKit observers set a flag that the tick and the input gates check first.

**L-41. The weak-KDF toast recommends an action that does not raise the costs.** *Traced.* `crates/vault-app/src/state.rs:1623-1624`; `crates/vault-app/src/state/security.rs:241-246`.
The toast says "Change the master password to re-calibrate." Changing the password keeps the header's costs and draws only a new salt:

```rust
let kdf = KdfParams { salt: KdfParams::recommended().salt, ..v.header().kdf.clone() };
```

Only Settings ▸ Security ▸ Re-calibrate raises them. A user who follows the advice ends with a new password under the same weak costs. Spec 05 §2.2 has the same wording. *Fix:* point the text at Re-calibrate, or calibrate on a password change when the costs are below the floor.

### Importers and CLI

**L-42. Some imported secrets land in plain, unmasked text fields.** *Reproduced on synthetic files; no real export was available.* `crates/vault-core/src/import/kdbx.rs:444-451`, `:519-547`; `crates/vault-core/src/import.rs:523-542`, `:584-610`.
KeePass OTP seeds are folded into a TOTP field only for two shapes with supported settings. Otherwise the raw field keeps the source's protection flag, so an unprotected `TimeOtp-Secret-Hex`, `HmacOtp-Secret-Base32`, or a seed with a period over 300 becomes ordinary visible text. A 1PUX `sshKey` becomes a text field holding the private key. Two fidelity losses were seen as well: `details.password` of a Password-category item is not read, and login fields other than the designated pair are dropped. *Fix:* treat unfolded OTP secret fields and `sshKey` as Password; read `details.password`.

**L-43. The CLI exits 0 on any failure when stderr is a closed pipe.** *Reproduced.* `crates/vault-cli/src/main.rs:29-35`, `:1238`, `:1251`.
The helper that ends the program quietly on a broken pipe also serves the error path, and `main` prints the error through it before returning the failure code. A wrong password, a missing item and a failed export all gave exit status 0 with `2>&1 | true`; the control with `2>/dev/null` gave 1 and 2. A script with a reader that stops early reads a failed command as success. *Fix:* ignore the write error on stderr and keep the real exit code.

### Build and supply chain

**L-44. The vendored `keepass` is invisible to `cargo audit` and `cargo deny`.** *Traced in rustsec 0.34.0 and cargo-deny 0.21.0; consistent with this review's tool runs.* Root `Cargo.toml:40-41`, `Cargo.lock`.
A patched path crate has no `source` in the lock file, and both tools skip packages without a registry source. An advisory against `keepass` ≤ 0.17.0, including the one the owner submitted, will never fail the gate. The previous report's verified control "no patches" is out of date. *Fix:* a small watch manifest depending on crates.io `keepass = "=0.17.0"`, audited in the same routine; note the blind spot in `VAULT-PATCH.md`.

**L-45. `package.sh` can sign a stale binary under the current revision.** *Traced; mechanism reproduced on a toy crate.* `scripts/package.sh:227-241`.
The script builds, then copies `target/dist/vault-app`. Nothing tells cargo where to write. With `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET` or a cargo config on the build machine, the fresh binary goes elsewhere and the file left by an earlier run is signed, notarised and shipped under an `Info.plist` naming the current git revision. No such setting exists on this machine today. *Fix:* pass `--target-dir target`, or delete the old binary before building so a misdirected build fails at the copy.

**L-46. The entitlement checker relies on a `codesign` form that is being retired, and its deny-list is gone.** *(a) Plausible, simulated; (b) reproduced.* `scripts/check-entitlements.sh:93-131`; `specs/04-macos.md:170`.
(a) The script extracts entitlements with `codesign -d --entitlements :-` and treats "exit 0 with empty output" as no entitlements. `codesign` warns that this form "will not work in a future release". If the prefix simply loses its meaning, the output goes to a file named `:-`, the script sees empty output, and a bundle carrying `get-task-allow` passes; this was shown with a shim. Today the script is correct. (b) The equality check compares against the same file the build signs with, and the list of forbidden keys that spec 04 still describes is no longer in the script. A key added to `entitlements.plist` by mistake ships with a passing check. *Fix:* extract with `--entitlements - --xml` only; keep the equality check and restore the deny-list as a second, independent test.

## 7. Informational findings

**I-15. Any header edit other than the costs still reads as "Wrong password".** *Reproduced.*
The L-01 hint compares remembered KDF costs. One flipped bit in the salt, the slot nonce, the wrapped key or the vault id, or a version relabel from 3 to 2, gives `WrongPassword` with the correct password and equal costs, so the hint cannot fire. vault-sync keeps the last verified copy of the file but consults it only on `Tampered`, never on `WrongPassword` (`crates/vault-sync/src/synced.rs:455-478`). Trying the password against that copy would let the app say "the file changed".

**I-16. A header `created_at` planted in a version 2 file passes through the upgrade into the version 3 binding.** *Reproduced.*
Spec 01 §9 says the upgrade drops everything a writer without the key could have planted. `created_at` is kept, and two version 3 devices never reconcile it. Nothing reads the field today.

**I-17. `Malformed` error text carries attacker-chosen data of unbounded length.** *Measured.*
`crates/vault-core/src/format.rs:376`, `:870`, `:1021` format a CBOR value into the message. A 2.1 MB file gives a 5.2 MB error string. The text is debug-escaped, so no raw control character survives, but it reaches the paths described in L-36. Cut the quoted value at about 64 characters.

**I-18. Missing attachments cost a directory listing on the render path.** *Measured.*
`attachment_state` lists up to 10,000 quarantine entries per call and the app calls it per attachment row: about 30 to 45 ms per render of a pane with five missing attachments. The walk of a conflict package's `attachments/` has no cap (0.28 s per poll for 200,000 names).

**I-19. Evicted (cloud-only) snapshots list as "Unknown file" and are never pruned.** *Reproduced with test hooks.*
A side effect of the L-04 fix, safe in direction, with no attacker needed: 60 of 60 evicted snapshots were kept against 10 of 60 local ones. Give them their own state so the app can say "not downloaded".

**I-20. An interrupted export leaves plaintext behind.** *Traced (app), reproduced (CLI).*
A crash or kill between create and rename leaves `.vault-export-*.tmp` or `.vault-save-*.tmp` (app) or a partial `--out` file or hidden temp (CLI). Nothing sweeps them, and they are dotfiles that a cloud folder may upload.

**I-21. The backup Delete confirmation sits under the pointer and survives closing the sheet.** *Plausible; needs a runtime check.*
The confirm button replaces the trash button in place, so the second click of a double-click deletes with no undo; the armed confirm is still armed when Settings reopens.

**I-22. The notary password is on a command line for a network round trip.**
`notarytool store-credentials` validates over the network by default, so the "milliseconds" stated in `scripts/package.sh:162` and `scripts/README.md:37` is seconds. Add `--no-validate` or document the keychain profile as the only release path.

**I-23. Fuzzing still does not reach the importer mapping code, and the targets lag the format.** *Reproduced.*
0 of 2,534 single-bit mutants of the KDBX seed reach the XML code, and the KDBX3 seed does not open with the target's password. A structure-aware loop found four panic sites in the vendored `keepass` and `chrono` within 2,000 iterations (`timestamp.rs:78-79`, `entry.rs:692`, `chrono` `TimeDelta::seconds`), all contained by `catch_unwind` at run time. In the core targets, `inner_payload` decodes as versions 1 and 2 only, and `vault_parse` never re-parses its own `serialize()` output, which is why L-26 is invisible to it. No panic was found in vault-core's own import, CSV or TOTP code over 5 million mutants.

**I-24. Export says less than it does.**
The CSV holds six columns; custom fields, extra secrets, tags, history, attachments and the trash are omitted without a count. Since the L-17 fix, password and TOTP cells are deliberately not guarded, so a hostile import can plant a formula that runs when the user opens their own export in a spreadsheet. Neither is stated in the help or the warnings.

**I-25. One `vault-app` test of the freshness anchor fails intermittently.** *Reproduced: 2 failures in 17 runs.*
`state::tests::merge_flags_only_a_file_that_brought_nothing_in` (`crates/vault-app/src/state_tests.rs:1295`) creates its "offline peer" as `peer.vault` beside the vault under test. Any sibling `*.vault` with the same vault id is a conflict candidate (`crates/vault-sync/src/watch.rs:75-83`), so the watcher sometimes absorbs it first; the planted primary then brings nothing in and is flagged stale, and the assertion at line 1322 fails. The cause is traced, not instrumented. It also shows the design limit behind the warning: a peer state that arrives twice is indistinguishable from a rollback. Create the peer package outside the watched folder.

**I-26. Smaller items.**

- `get --reveal` still prints variation selectors, Hangul fillers and unassigned default-ignorable code points raw; the help promises only control and format characters, which is met.
- The Touch ID system prompt uses the raw package file stem (`state/touch_id.rs:350`), without the L-11 sanitiser.
- Opening an enrolled vault once with an unsigned or dev build turns Touch ID off for the signed build too (accepted in a code comment; it fails closed).
- gpui's own save and open panels are not closed by a lock; their results are discarded.
- The lock toast says "kept in the backups folder" when the copy went to the local fallback folder.
- `m_cost < 8 × p_cost` passes the parser and is refused at unlock, not before Argon2 as spec 01 says.
- `--release` builds, the documented path for eye checks and any release build of the CLI, have no overflow checks.
- `zip = "^9.6.1"` is a caret requirement while the 1PUX guard mirrors that version's search window as a literal.
- `.gitignore` does not cover `*.p8` or `*.pem`.
- `docs/signing.md` uses the deprecated `codesign --entitlements :-` form in two places.
- Whether the clipboard history of recent macOS honours the concealed type and the auto-clear was not tested and deserves one manual check.

## 8. Controls verified as correct

Only what this review checked again or checked for the first time. The controls listed in section 7 of the previous report were not found broken except where a finding says so.

### Cryptography and format

- **One verification path** for password, KEK and cached-key unlock (`vault.rs:310-412`); the manifest AAD always carries the header digest and it is never absent in version 3.
- **Version relabels fail in every direction:** 3 to 1 or 2, 2 to 1 or 3, 1 to 2 or 3 give `WrongPassword`; 3 to 4 gives `UnsupportedVersion`.
- **Version 3 binding:** a reordered header opens (content-neutral); a tagged twin of `created_at` and planted map keys give `Tampered(Manifest)`; a record digest in a version 1 or 2 manifest is `Malformed`.
- **Header merge guard:** an unstamped peer header is never adopted; forged stamps do not survive the manifest check.
- **Nonces:** fresh `OsRng` nonce for every record and the manifest on every serialize, and for every slot wrap.
- **No panic from file bytes** in the parse and unlock paths under overflow checks; about one million fuzz executions each on `vault_parse` and `inner_payload`.

### Storage and sync

- **Memory is never replaced by unauthenticated disk content.** While unlocked the file is opened with the current key and merged; a pre-rotation file planted while unlocked does not undo the rotation.
- **Quarantine never deletes from `attachments/` and never replaces;** a symlinked or non-directory `orphaned/` stops the pass; age cannot be forged old through a sync client.
- **Retention deletes only validated snapshots whose holders authenticate,** never while locked and never past a truncated listing.
- **Restore and delete path handling:** the parent is canonicalised and compared; the entry is never followed; a symlinked vault-id folder is refused.
- **Every new open since `29ec705` avoids following links,** and every new file and directory is 0600 or 0700.

### macOS integration and packaging

- **No error path in `biometric.rs` yields a key;** key and Keychain attributes match spec 04 §2; a fresh `LAContext` per unlock.
- **Every `unsafe` block was checked against the binding signatures** (58 `SAFETY` comments, no `unsafe impl`, no `transmute`), including the new block-based panel code.
- **Pasteboard ordering:** host-only option, concealed marker, then text; the first failure clears.
- **The built bundle** contains only `Info.plist`, the binary and the icon, links system libraries only, and has no builder paths.
- **A planted file carrying another vault's id cannot extract its key through Touch ID:** the unwrapped KEK goes only into the planted file's unlock and is dropped.

### Application, CLI, importers

- **One lock path** that cancels the panel, closes windows, clears caches and prompts, and re-locks any result a background task returns later.
- **Settings defaults fail safe:** a missing or unparsable `settings.json` gives auto-lock at 5 minutes, lock-on-sleep on, and no Touch ID.
- **Every value copy is concealed;** nothing is copied while locked; lock and quit clear the pasteboard if it is still the app's.
- **Only `http` and `https` URLs are opened.**
- **The vendored `keepass` differs from crates.io 0.17.0 in exactly the four files `VAULT-PATCH.md` names,** and the recorded tarball checksum matches.
- **1PUX container handling** held against 38 hostile ZIP shapes; XML entity expansion and external entities are refused; legacy KDB is unreachable.
- **CLI output** is sanitised on every path tried; created files are 0600 and final symlinks are not followed; the master password never appears on a command line.

## 9. Threat model claims against the evidence

| Claim (`specs/00-overview.md`) | Assessment |
|---|---|
| Stolen or lost laptop | **Holds.** The Touch ID path is still unverified on hardware (I-01). |
| Compromised cloud storage, confidentiality | **Holds.** |
| Compromised cloud storage, integrity and availability | **Partly.** Beyond the documented whole-file rollback: one item can be reverted after concurrent merges (M-06); backups and quarantined attachments can be displaced by planted files (L-30, L-31); several plants block or bloat the package (L-26, L-27, L-32 to L-34); the rollback warning is easy to lose (L-37 to L-39). |
| Offline brute force | **Holds.** The floor warning exists; its advice is wrong (L-41). |
| Tampering with the file | **Holds for version 3 with one gap** (M-06). Files below version 3 keep unauthenticated plaintext (L-26, L-27). |
| Casual clipboard snooping | **Holds by code.** Universal Clipboard and the system clipboard history were not tested. |
| Hostile import or image file | **Partly.** Inflate, ZIP and row caps hold; memory exhaustion is still reachable from tiny KDBX and 1PUX files (M-07, M-08), and a crafted image pins a core (L-35). |
| Controls for the unlocked window | Auto-lock has no modal gap any more; a main-thread stall remains plausible on iCloud (L-40). The Touch ID policy is still unauthenticated (M-03, L-39). |

### Statements that need correcting

| Where | Statement | Issue |
|---|---|---|
| `specs/02-core-api.md` guarantee 6, README "across merges too" | A record is never saved under a pair another record used | True for the two inputs of one merge only (M-06) |
| `specs/02-core-api.md:220`, `:224` | Import budget "before the vault save cap"; peak "about 640 MB" | KDBX has no budget, section titles are not counted, measured peak is 1.62 GB (M-07, M-08) |
| `specs/01-vault-format.md:73`, app rotation text | Rotation re-encrypts everything | Attachment keys and blobs are unchanged (L-29) |
| `specs/01-vault-format.md` §9 | The upgrade drops all plaintext a key-less writer could plant | Not `created_at` (I-16) |
| `specs/03-sync.md:107`, `:109` | Residual of an authentic stale copy is the hourly hold-off; "the way out is `repair_package()`"; "growth is bounded by the covering rule" | L-30, L-33, L-34 |
| `specs/05-ui.md` §2.2, §2.3 | "Change the master password to re-calibrate"; every disk-derived name is sanitised; the stale toast takes priority | L-41, L-36, L-37 |
| `specs/04-macos.md:170` | The entitlement script refuses six named keys | The deny-list is gone (L-46) |
| `crates/vault-core/src/format.rs:10` | "Parsers reject maps with duplicate keys" | Not keys equal after canonicalisation (L-26) |
| `crates/vault-sync/src/backup.rs:575` | Planted names "at worst cause one extra snapshot" | L-32 |
| `crates/vault-app/src/state/sync.rs:262` | The anchor is raised only from authenticated or self-written files | L-38 |

## 10. Remediation plan

### Before anyone stores real secrets

| Item | Effort |
|---|---|
| M-07, M-08: put KDBX under `ImportBudget`, count section titles, add both reproductions as tests | Small |
| L-36: one sanitising function for every sync error text shown on screen | Small |
| L-37: show a stale file as a strip; do not let the Touch ID clean-up toast replace it | Small |
| L-30: compare `Freshness` before retention deletes on a holder's authority | Small |
| L-41: correct the weak-KDF advice | Trivial |
| M-06: bind each record's AEAD tag in its manifest entry (format version 4, fixture, upgrade path, two-merge property test) | Medium; needs the owner's decision on a format bump |
| M-03 and L-39: bind local security state to the vault key, hold the Touch ID policy in the Keychain, compare a boot session id | Medium |
| I-01: the signing session and the Touch ID checklist in `docs/signing.md` | Medium, needs the signing identity |

### Next

- **Pre-v3 files:** drop unknown plaintext keys at unlock, canonicalise before the duplicate check (L-26, L-27, I-16).
- **Storage:** authenticate before a quarantine move-back (L-31); signal a truncated listing (L-32); extend Repair to `.lock` and `vault.bin` (L-33); write blocked-session copies to the local folder too (L-34).
- **Freshness:** raise the anchor from the authenticated peer, refuse far-future stamps (L-38).
- **Auto-lock:** decide the lock before polling; move the iCloud wait off the main thread (L-40).
- **QR:** a scan deadline and a finder-pattern cap (L-35).
- **Importers and CLI:** secret kinds for unfolded OTP fields and SSH keys (L-42); keep the exit code on a closed stderr (L-43); a parse-size guard for `vault.bin` (L-28).
- **Rotation:** one "change password and rotate" step; document attachment keys (L-29).
- **Build:** audit the upstream `keepass` version separately (L-44); pin the target directory (L-45); `--xml` extraction and the deny-list back (L-46).

### Structural

- Continuous integration running the four checks, both dependency tools and a fuzz budget. This review found an intermittent test and a 413,000-file target directory by running things once.
- Structure-aware fuzz targets for the KDBX XML and the 1PUX JSON, a re-parse step in `vault_parse`, and version 3 in `inner_payload` (I-23).
- Correct the spec and comment statements in section 9, and the five status lines of the previous report named in section 3.
- An independent audit before any public release. This review does not replace one.

## 11. Limits of this review

- **Static analysis with targeted reproductions.** The GUI was not driven. No signed or notarised build exists to examine.
- **No hardware tests.** Secure Enclave, Keychain access control, Universal Clipboard, the system clipboard history and screen-capture exclusion were assessed from code only.
- **Local APFS only.** No real iCloud, Dropbox or NAS. Whether a provider delivers planted dot-entries, directories and symlinks as written was not tested, and several vault-sync findings depend on it.
- **Depth varied.** `vault-core`, `vault-sync` and `vault-macos` were read in full. In `vault-app` the state layer was read in depth; screen code was read through delegated passes, with the claims findings rest on re-checked. Parts of the vendored `keepass` off the import path were not read.
- **Independent verification is partial.** The lead reviewer re-ran the reproductions behind M-06, M-07, M-08, L-26, L-27, L-29 to L-32, L-34 and L-35 and read the code behind L-36, L-37 and L-41. The remaining findings rest on one track each.
- **Memory exhaustion was shown by linear scaling** up to about 3 GB, not run to the point of failure.
- **Reproductions were built outside the repository** in a session scratch directory and are not committed. Appendix A gives the source for M-06; appendix B describes the others closely enough to rebuild.
- **An AI review misses things a human specialist would catch**, and can be wrong about platform behaviour it could not test. Findings marked Plausible or Traced should be confirmed before they drive design changes.

## Appendix A. Reproduction for M-06

A standalone binary depending on `vault-core` by path. It uses only public API.

```rust
use vault_core::format::VaultFile;
use vault_core::{ExposeSecret, Field, FieldKind, Item, KdfParams, LockedVault,
                 SecretString, UnlockedVault, Uuid};

fn s(v: &str) -> SecretString { SecretString::new(v.to_owned()) }
fn pw() -> SecretString { s("correct horse battery staple") }
fn open(b: &[u8]) -> UnlockedVault { LockedVault::parse(b).unwrap().unlock(&pw()).unwrap() }

fn main() {
    let (dev_a, dev_b) = (Uuid::from_u128(0x0A), Uuid::from_u128(0x0B));

    // Common ancestor.
    let mut a = UnlockedVault::create(&pw(), KdfParams::for_tests(), dev_a);
    let mut item = Item::new("Bank", dev_a, 1);
    item.fields.push(Field::new("username", FieldKind::Text, s("alice"), 1));
    item.fields.push(Field::new("password", FieldKind::Password, s("old-password"), 1));
    let id = a.insert(item, 1);
    let base = a.serialize();
    let mut b = open(&base);
    b.set_device_id(dev_b);
    let user = a.get(id).unwrap().field("username").unwrap().id;
    let pass = a.get(id).unwrap().field("password").unwrap().id;

    // t=8   A edits the username and saves (F_A1 reaches the sync folder).
    a.set_field(id, user, s("alice@example.com"), 8_000).unwrap();
    let f_a1 = a.serialize();
    // t=10  B, which has received nothing from A yet, marks the item favourite and saves.
    b.update(id, 10_000, |i| i.favorite = true).unwrap();
    let f_b1 = b.serialize();
    // t=9   A changes the password.
    a.set_field(id, pass, s("NEW-password"), 9_000).unwrap();

    // A merges B's file; B merges A's FIRST file (the newer one is in transit).
    a.merge_from(&open(&f_b1)).unwrap();
    let f_a2 = a.serialize();
    b.merge_from(&open(&f_a1)).unwrap();
    let f_b2 = b.serialize();

    // Attacker, no key: A's current file with that one record taken from B's file.
    let mut spliced = VaultFile::parse(&f_a2).unwrap();
    let donor = VaultFile::parse(&f_b2).unwrap();
    let victim = spliced.items.iter_mut().find(|r| r.id == id).unwrap();
    let from = donor.items.iter().find(|r| r.id == id).unwrap();
    assert_eq!(victim.modified_at, from.modified_at);          // both 10001
    *victim = from.clone();

    let v = LockedVault::parse(&spliced.to_bytes()).unwrap().unlock(&pw())
        .expect("expected Tampered(Manifest); the spliced file unlocks instead");
    let f = v.get(id).unwrap().field("password").unwrap();
    assert_eq!(f.value.expose_secret(), "old-password");
}
```

## Appendix B. Other reproductions in brief

| Finding | How it was shown |
|---|---|
| M-07 | A KDBX4 container written with the vendored crate around hand-built XML: one group whose name is 1 MiB of one repeated character holding 800 minimal entries (or 800 empty child groups); `import_kdbx` timed with `/usr/bin/time -l` in a release build. |
| M-08 | A `.1pux` whose `export.data` holds one item with one section, a 1 MiB title and 2,000 fields; `import_1pux` timed the same way. |
| L-26 | `v2-basic.vault` with two unknown header keys `{a:1,b:2}` and `{b:2,a:1}` added through `VaultFile`; opened through `SyncedVault`, edited, saved, locked; the Unsaved copy parsed. |
| L-27 | The same fixture with one unknown header key holding 20,000 bytes; three edits and saves; `backups()` listed. |
| L-28 | The real header followed by a 64 MiB array of one-byte items; `LockedVault::parse` timed in a release build. |
| L-29 | `rotate_vault_key` then `change_password`, and the reverse; the old password tried against the file serialized between the two steps. |
| L-30, L-31, L-32, L-34 | Throwaway integration tests against `vault-sync` with its `test-support` hooks: snapshots written under chosen names; a right-sized junk file in `orphaned/` before a rollback and restore; 200,000 empty files in `backups/`; a planted `-2099-…-unsaved` name across five locks. |
| L-33 | A directory, then a symlink, named `.lock` inside the package; a directory named `vault.bin`; save, `repair_package`, `restore_from`, lock and reopen called in turn. |
| L-35 | A probe calling `scan_qr_from_image_file` on a PNG that is a lattice of 7 × 7-pixel finder patterns at a 9-pixel pitch. |
| L-36, L-38 | A probe against `vault-sync`: a candidate named `vault <RLO>….bin` over 64 MiB, with the event text printed; an authentic older file, a save, then a same-id file under another key with a rewritten item stamp, with `on_disk_freshness()` printed when the queued event would be handled. |
| L-43 | `{ vault … get does-not-exist; echo "rc=$?" > rc.txt; } 2>&1 \| true` against a throwaway vault. |
| L-45, L-46 | A toy crate named `vault-app` built twice with and without `CARGO_TARGET_DIR`; the repository's `check-entitlements.sh` run unmodified against ad-hoc signed bundles, once with a `codesign` shim on `PATH`. |
| I-23 | A loop that mutates the XML or JSON and re-wraps it in a valid container before calling the importer, 300,000 to 2,000,000 iterations per format. |
| I-25 | `cargo test -p vault-app --bin vault-app -- state::tests::merge_flags_only_a_file_that_brought_nothing_in`, repeated. |
