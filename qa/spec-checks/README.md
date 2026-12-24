# spec-checks

Independent checks written from `specs/` and the README only, before reading the source. Outside
the workspace (own `[workspace]`). Every test names the spec sentence it checks. Keep every
existing check; add new ones. This is the regression ledger.

```sh
cargo build -p vault-cli                       # from the repo root, for the CLI checks
cd qa/spec-checks
cargo build --bins                             # child-process harnesses for hostile inputs
cargo test --no-fail-fast
./cli/run_all.sh                               # black-box CLI against target/debug/vault
cargo fmt --all -- --check                     # formatting is part of the manual check set
```

- `src/lib.rs`: an independent decoder and independent crypto (Argon2id, HKDF, XChaCha20-Poly1305 with the spec AADs), sync helpers, and a child-process runner with time and RSS limits.
- `src/bin/`: `open_file` and `open_1pux` harnesses, so aborts or OOM in hostile-input cases are observable.
- `tests/`: `format`, `corruption`, `keys`, `merge`, `sync`, `sync_edge`, `sync_cloud`, `attachments`, `retention`, `totp_gen`, `import`, `modes`, `cli_bridge`, since 2026-10-31 `field_ids`, `merge_ids`, `upgrade`, and since 2026-11-01 `merge_laws`, `hostile_stamps`, `sync_nfc`.
- `src/lib.rs` also has an independent file writer (`build_file`) and UUIDv5 (`uuid5`, `derived_field_id`) for hand-made version 1 and version 2 files.
- 2026-10-31 port to format version 2: by-name `set_field` calls became `set_field_named`; rebuilt files keep the source file's version; "newer version" simulations use version 3; `snap_item` includes field ids, `removed_fields`, `created_at` and icons.
- 2026-11-01 additions: `merge_laws` (00 roadmap item 2 merge laws with this ledger's own seeded
  generator, decrypting every ItemPlain independently; `removed_attachments` merge-only cap),
  `hostile_stamps` (sweeps over a file with attribute stamps and attachment markers, hostile types,
  stamps at `u64::MAX`), `sync_nfc` (03 §3 NFC path comparisons, §6 case/normalisation-insensitive
  conflict names, §8 `delete_backup` paths, `WaitingForBlobs` semantics), `cli_bridge` b10-b11
  (`VAULT_DEVICE_ID`, `edit`), and `cli/run_all.sh` sections for `edit`, `sync` and concurrent editors.
- 2026-11-06 additions: `trash` (Recently Deleted: delete/recover/delete_permanently/expire_deleted,
  strip rules incl. extras from the v1-forward fixture, both-tombstone LWW and ties, recover-vs-strip
  race, backups not scrubbed, trashed attachments, two handles, a corruption sweep, CLI `rm`),
  `review_fixes` (03 §2 D-1 symlinks and FIFOs for `.lock`/`vault.bin`/conflict sources/blobs/dirs,
  64 MiB caps vs the write path, 70 MB attachments end to end, D-6 blob publication, D-11 watcher
  bounds and `vault sync` drain with 300 copies and 10 waiting packages, D-9 header tie-break,
  D-2 same-bytes inode renumbering and a tight two-handle save loop), and a `run_all.sh` section for `sanitize_line`,
  the sync drain, a 70 MB attachment, a symlinked `.lock` and `rm`. `run_child` picks
  `target/release` when built with `--release`.
- 2026-11-08 additions: `field_icon` (01 §4/§9 `Field.icon`: fixture shape, writer omits none,
  `""`/`Some("")` = none, hostile types Malformed, unknown names kept through edits, merge, key
  operations and trash, icon-only restamp, whole-field merge with 2 and 3 devices, cloned-device
  tie, `Some("")` settling, version 1 + `upgrade_format`, no carry through CSV/1PUX, cut and
  bit-flip sweeps, both conflict-copy shapes, CLI get/edit/export/rm/upgrade/sync, field reorder
  propagation), `before_write` (03 §2 hook: dirty vs clean saves, lock before the Unsaved backup,
  never while locked or on `restore_from`, after the pre-write merge, merge write-backs and
  absorption, expired trash from a peer never reaching disk, before the 64 MiB size check, pre-hook
  `Merged` reports, survives lock/unlock), `src/bin/field_icons` and a `run_all.sh` field-icon
  section (fixture vault through the CLI, 12 concurrent field adds).
- 2026-11-15 additions: `field_order` (03 §5 "Field order": winner's order then the loser's
  extras in the loser's order, reorder restamps the item but no field, later edit elsewhere wins
  the order, device-id and cloned-device payload ties, three devices with markers, reorder vs
  delete, markers filtering loser extras, the merge laws on random scripts with shuffles and
  moves, two handles on one folder, both conflict-copy shapes via `vault sync`, and the 03 §5
  concurrent CLI edit rules: same attribute keeps one, different attributes all survive),
  `host_facts` (04 §1b `os_version`/`model_identifier` against `sw_vers`/`sysctl`, thread safety,
  no identity; 04 §5d `launched_as_login_item` false off the main thread). `Cargo.toml` gains a
  macOS-only path dependency on `vault-macos` for these plain functions; the rest of vault-macos
  stays code read only. `run_all.sh` gains concurrent attribute edits (3 reps), concurrent
  `--tag`, and a docs/help.md shortcut table vs 05 §4 consistency check.
- 2026-11-17 additions: `lock_hook` (03 §2 save-lock wait and the `test-support` hook
  `shorten_lock_timeout_for_tests`: 10 s default, lowers, "can only lower it" both above the
  default and after a lower call, zero, 17 concurrent callers keep the minimum, the production
  CLI waits 10 s with override-looking env vars set, and the shipping feature graph of vault-app
  and vault-cli has no `test-support`; every library case runs in its own `src/bin/lock_hook`
  child because the override is process-wide, and the lock is held by a perl `flock`),
  `icon_catalog` (01 §4 item and field icons with any strings after the 2026-11-16 Lucide catalog
  change: round trip with odd kinds/identifiers/colours, two- and three-device merge,
  cloned-device ties, the legacy kind "logo" from `v1-icon.vault` through edits and merges, a
  65 MiB icon refused by the 64 MiB save cap, every fixture opens and round-trips, the CLI
  `--icon symbol:<name>[:#RRGGBB]` storing odd identifiers verbatim and refusing bad shapes,
  hostile icons from a peer through get/list/export/edit/sync of both conflict-copy shapes, and
  the CLI on the icon fixture incl. `upgrade`), `src/bin/item_icons` (item icons via the
  independent decoder), and a `run_all.sh` section for the held-lock wait, `--icon` identifiers,
  control bytes in an icon value and six concurrent `--icon` edits.
- 2026-11-21 additions: `realign_1121` (sentences the 2026-11-19 realignment now asserts about
  core and sync: version 0 = `UnsupportedVersion(0)`, empty body / misplaced or doubled manifest =
  `Malformed`, KDF range boundaries at parse and at creation, passkey slot kept opaque,
  `Tampered(Header|ItemCount)` never produced over header flips and every cut, unknown keys kept or
  dropped per struct (01 §9), Argon2 once per unlock with 8 password slots, mutation stamps past
  `previous` and `deleted_at`, generator clamp and lowercase fallback, pool sizes 83/88 vs the
  observed alphabet, the 05 §2.1 bucket sentence, zxcvbn claims, CSV injection guard round trip,
  import `created_at`, `unlock_with_key` error mapping per record and its
  vault-sync event, `open`'s shared lock, `ForeignVault` once per sibling, per-file conflict names
  incl. a forced same-second clash, every backup openable, named fixtures), `exports_1119` (02 "Also
  exported" names and constants, isolated so a missing name fails only that file), and a
  `run_all.sh` section (no-op and failing `vault sync`, `list` waiting on a held save lock, a
  version-0 file, dependency lists in 02/03/04 vs `cargo tree`, `docs/help.md` and specs vs the
  removed Move…).
- 2026-11-21b additions: `conflicts_1121` (03 §6 step 1 and the §8 `UnreadableConflict` sentence
  dated 2026-11-21: random-bytes, truncated, version 0/3/0xFFFF per-file copies and sibling
  packages each reported once and left in place; same bytes under a new mtime silent, other bytes
  reported again; reported again after absorption, disappearance, lock/unlock and stop/start
  watching; two paths with the same bytes; non-candidate paths silent; a copy whose download
  fails waits (`CloudUnavailable`); `ForeignVault`, `WaitingForBlobs` and `UnreadableConflict`
  side by side; a sibling that is unreadable, then waiting, then absorbed; a sibling directory
  before its `vault.bin`; restore with an unreadable copy present; 03 §3 version 0 vs newer
  primary, unlocked and locked; 03 §8 `restore_from` over a version-0 and a version-3 primary;
  oversize and symlinked copies recorded; 40 copies drain; D-1 symlink/FIFO per-file copies and
  symlinked sibling packages not silent; `SaveBlocked` counts across lock/unlock; 05 §2.3 danger
  pill contrast arithmetic; 01 §4 fixture stamp sentence), and a `run_all.sh` 2026-11-21b section
  (`vault sync` with unreadable copies of both shapes and all versions: rc 1, named, kept,
  primary untouched; readable beside unreadable; 20 copies; concurrent adds and syncs; symlink,
  FIFO and symlinked-sibling copies; a 65 MiB copy; `docs/help.md` ⌥ sentence).
- 2026-11-22 additions: `backups_1122` (03 §4 retention at 0.5/1/2/4x against the 05 Settings
  days and hint, multiplier clamp/NaN/±inf/-0 equivalence, same-second `-N` suffixes, hostile and
  future-dated snapshot names, the hourly policy, backups disabled vs `backup_now`/pre-restore/
  Unsaved-on-lock, names and modes; `restore_from` on every listed kind, while dirty (INFO), a
  cut-and-bit-flip sweep of the backup, special entries, three handles converging after a restore,
  across a password change; 03 §1.1 trash expiry vs a restored snapshot with the app's sweep hook
  and a peer; `save_blocked()` across lock/unlock for newer and foreign primaries, locked and
  unlocked; 03 §6 special conflict entries (socket, directory, dangling/looping links, links to
  /dev/zero and a FIFO, FIFO sibling, sibling whose vault.bin is a FIFO/directory/link) reported
  once and left, replaced by a regular copy, re-reported after lock/unlock, a sibling with a
  symlinked `attachments/`; `delete_backup` on links; `backups()` and the viewer's no-follow
  reader with FIFOs and links; a symlinked `backups/` on the policy snapshot; a vault named
  `conflict` (bk10/bk11, added after the source read)), and a `run_all.sh` 2026-11-22 section
  (`vault sync` with each special entry, 10 concurrent adds vs backups openable and 0600, a
  symlinked `backups/` reported by `add`).
- 2026-11-27 additions (format 3 and the 2026-11-26 security-review waves): `v3_format_1127`
  (an independent v3 writer with record-level unknown keys; SHA-256 of the raw header bytes; the
  01 §4 tamper map on both unlock paths; duplicate header keys; relabels to 1/2/4/0xFFFF; entry
  shapes incl. a three-element entry in a v2 file; record order; every-bit flips on the key path
  and header flips on the password path; every cut of v3 files; `upgrade_format` no-op on v3 and
  v2 → 3 dropping opaque slots; hostile KDF in a v3 header), `merge_g6_1127` (02 guarantee 6 per
  merge over 60 random 2-/3-device scripts with a coarse shared clock, a per-device pair ledger,
  equal-stamp conflicts in both directions, the `created_at` carry, the 03 §5 header merge guard
  with unstamped v3 vs stamped v2 headers, L-02 stamp-on-save, guarantee 11), `backups_1127`
  (Unsaved fallback copies: path, modes, event, listing, restore, delete, path rules, symlinked
  vault-id folder; `repair_package` cases incl. links, FIFOs, name collisions and a newer stub;
  authenticated retention: unvalidated entries, forged-body holders, rotated-key snapshots,
  >10,000 entries), `freshness_1127` (`Freshness::of`, `on_disk_freshness`, the `Merged` event's
  `peer`, a stale primary written back), `quarantine_1127` (restore from `attachments/orphaned/`
  at unlock, `attachment_state` and `open_attachment`; copy selection by size; existing blob wins;
  symlinked `orphaned/`; fresh orphans stay), `caps_1127` (CSV/1PUX 100 000-item and 64 MiB text
  caps, 10 000 zip entries, a hand-made ZIP64 directory, a 17 MiB and a lying `export.data`, a
  `below_recommended` edges, TOTP period spellings), `sync_v3_1127` (record
  unknown keys through a merge, a v2 per-file copy, a header-tampered v3 sibling, a v2 rollback and
  a relabelled primary under an unlocked device), `src/lib.rs` `w1127` (writer, slot re-wrap, fast
  record decryptor), and a `run_all.sh` 2026-11-27 section (reveal escaping against `vault get
  --help` incl. every Cf code point, C1/bidi titles, the `VAULT_DEV_KDF` gate and one-line
  warning, the TOTP period cap through `add`, `vault list`/`upgrade` on a v2 file, a planted
  `backups` file).
- 2026-11-29 (security review 2026-11-28 wave): re-expected by design with dated comments:
  `f14` (pre-v3 plaintext unknown keys and an unstamped header's opaque slot dropped at unlock; the
  old assertions now run on `v3-meta.vault`), `f15` and `u01` (opaque slot kept under a stamped
  pre-v3 header and in v3, dropped from an unstamped one), `fr02` (`on_disk_freshness` is `None`
  until the file opened with the key), `qa01`/`qa02` (`attachment_state` only reports; restore
  authenticates), `ic01` (per-element import budget: title-only rows for the item cap); rebuilt on
  vaults "created in the past" (`dev::Past`) so planted snapshots are plausible under the L-30
  holder rule: `bk01`–`bk04`, `bk11`, `ba02`–`ba05`, `r01`. Restored `kh03` (1PUX, from the deleted
  `kdbx_hostile.rs`) into `import`. New: `review_1128` `pv01`–`pv05` (canonical duplicate keys,
  write-and-reread rule with a bignum over an indefinite string, pre-v3 unknown keys on the
  password/key/kek paths, opaque slots stamped vs unstamped, 64-character `Malformed` quotes),
  `retention` `rt02` (authentic stale and current copies under past names evict nothing) and `rt03`
  (own snapshot with a header past 16 KiB satisfies the hourly rule), `quarantine_1127` `qa05`,
  `freshness_1127` `fr04`, `caps_1127` `ib01`–`ib04` (per-element charge, section titles per field,
  per-item caps, `otpauth://`/name/`sshKey`/`details.password` masking), `src/lib.rs` `w1129`
  (re-seal after a header edit, raw CBOR writer, raw-plaintext sealer) and `dev::Past`, and a
  `run_all.sh` section for the exit code with stderr a closed pipe (L-43).
- 2026-11-30 (format 4; security review 2026-11-28 M-06, owner decision): the independent opener
  and writers in `src/lib.rs` read and write v4 entries (`[id, modified_at, record_hash(,
  extras_digest)]`, `indep::manifest_entry`, `OpenError::RecordHash`) and now also check the
  `(id, modified_at)` pairs; `empty_base(2|3)` re-wraps a fresh v4 vault; `w1130` re-seals a
  manifest under a known key and computes `local_state_tag`. Re-expected by design with dated
  comments: "new vault / upgrade target is 3" (now 4), "a newer build's file" (now
  `FORMAT_VERSION + 1`), `f06` (another serialize's manifest is `Tampered(Manifest)` at v4; the old
  rule kept on a v3 file); `v3_format_1127` and `binding_v3` pin each rule on a ledger-made v3 file
  and on a v4 file. New: `v4_format_1130` `v4a`–`v4k` (entry shapes, record_hash, M-06 splice,
  relabels, upgrades 1/2/3→4, plain save, `key_epoch` counting/Malformed/tamper/ratchet/below-4
  LWW, `local_state_tag`) and `run_all.sh` `c4-01`–`c4-04` (init writes 4, upgrade hint, upgrade
  2/3→4).
- 2026-11-30 (bug hunt on format 4, baseline 58195c6): `bounds_1130` (01 §1 parse bounds: header
  length vs `Truncated`, indefinite top levels and inner indefinite containers, the record-count
  bound, per-map and whole-file unknown-entry caps, the 256-slot cap with `try_add_enclave_slot` /
  `add_enclave_slot`, the header margin edge searched per shape with every named call run on the
  largest header that parses, `m_cost >= 8 x p_cost`, the "no usable slot would remain" exception,
  and `pb09` repeated known record keys measured in a child), `api_1130`
  (`change_password_and_rotate`, `attachment_refs`, `replace_attachment_refs` success and
  all-or-nothing refusals, `replace_attachment_refs_and_rotate`, `key_epoch` as an unknown key in a
  v3 file), `sync_1130` (`rotate_key` re-seal, cancel, refusals, quarantined copies, password
  change, a v3 package; Repair of a non-regular `.lock` / `vault.bin` and `repair_package_at`
  refusals; the in-session recreate; the local Unsaved copy when saving is blocked;
  `backups_truncated`; `on_disk_freshness` after a foreign-key file and a missing primary),
  `sweep_1130` (every cut and every key-path bit of v4 files, header bits on the password path,
  hostile KDF in a v4 header, record order and duplicates, N7 and `u64::MAX` splices),
  `import_1130` (CSV column cap and the quoting mirror, `TooLarge` texts, the widened masking rules,
  the shared 10 000 field cap, counted non-object elements, repeated JSON keys, first value entry),
  and a `run_all.sh` 2026-11-30 section (`c30-01`..`c30-15`: export no-replace publish and
  leftovers, `vault upgrade` from 1 and on 4, no KeePass, a directory `.lock`, hostile files,
  concurrent adds on v4, a conflict copy with repeated record keys).
- 2026-12-05 (bug hunt on the waves since 2026-11-30, baseline 326948f): `hunt_core_1205`
  (`restore_content_from` as a change made now: stamps past both vaults, revive, trash, report
  counts, header/key/epoch untouched, convergence with the pre-restore state both ways; typed
  refusals `OtherVault`/`OtherKey`/`StampExhausted` changing nothing, an item at `u64::MAX` the
  backup lacks; removed and re-sealed attachment references and the image icon under `SameKey`
  and `OtherKey`; restored trash beating an earlier permanent delete with a new window; question 3:
  every fixture's manifest ids increasing and every writer path (inserts, 3-device merges, restore,
  expiry, rotation, password change with rotation, upgrades of every fixture and an old peer
  adopting them) emitting increasing ids; reordered and duplicate-id manifests refused in every
  version; `hc10_slot_holding_another_key_…` pins a password slot holding another key as
  `Tampered(Item)` (`Tampered(Manifest)` when empty; 01 §2 aligned to code); `hc11_…_note` pins the 3 → 4 upgrade re-wrapping
  a second password slot under the upgrading password), `hunt_sync_1205` (`PasswordChangedElsewhere`
  once after `Merged`, not for Touch ID slots or own changes, on re-calibration and from a
  conflicted copy; `FileChangedSinceVerified`; locked healing by slot bit, salt, lower version and
  slot id; `-damaged` copies capped at 5, deduplicated, unlisted, 0600; `unlock_with_kek_checked`
  refusal touching nothing; the hourly rule; an old-key snapshot not holding off the hour (L-50);
  the L-49 holder rule; `backup_now` own state only; a never-saved Mac listing no backup with an old
  package `backups/` ignored; the discard rule by name incl. `vault 1.bin` / `<name> 1.vault`;
  hidden `.merged-` leftovers put back; `AttachmentsChanged` rules; question 1 (a), (b), (c):
  `ReplaceUnopenable` on one Mac against a second handle unlocked, locked, and after a key
  replacement), and a `run_all.sh` 2026-12-05 section (`c5-01`..`c5-07`: hourly snapshots through
  the CLI, local folder modes, the discard rule through `vault sync`, a fresh process over a slot
  flip, concurrent adds and syncs with every local backup opening, a 230-character package name, a
  symlinked local backups folder).
- 2026-12-07 bug hunt (`docs/qa/bug-hunt-2026-12-07.md`): `hunt_core_1207` (01 §2 enclave and
  recovery slots dropped by a password unlock of a never-stamped pre-3 file, kept by the other
  paths; 1PUX `fieldType` "P" usernames, typed card numbers outside the card rule, clamped source
  times and the restore they protect; CSV export's visible columns skipping masked fields;
  `serialized_len` / `serialized_len_with` against `serialize` / `try_insert`; the card-rule truth
  table; 03 §5 conflict losers and deleted history (46b, B1, B2, B3, a genuine loser, three
  devices, two random-script properties, the all-operations merge laws, no spin near `u64::MAX`)),
  `hunt_sync_1207` (`disk_format` incl. an evicted file never downloaded; `open_user_file` /
  `read_user_file_capped`; package folder identity against an empty folder, a copy, a symlink back
  and a file, for save, attachments, restore, rotation and repair, quiet while replaced, no
  descriptor leak; the first snapshot at unlock and its arming rules; the finding-79 holder rule; the
  Unsaved covering rule; `RestoreFromLaterKey`; `ReplaceUnopenable` over an openable file; blob
  repair from a conflict package; the backlog bounds; history deletion against a conflict copy;
  `hs7_23_finding_l1_…`, failing by design), `macos_1207` (`strip_acl`, the iCloud pin), and a
  `run_all.sh` 2026-12-07 section (`c7-01`..`c7-15`).
- 2026-12-22 format 5 (package 7b): `v5_format_1222`, 46 checks `f5_01`..`f5_46` from
  `docs/format-5-design.md` (rev. 3), 01, 02, 03 and the owner decisions of packages 3 to 6,
  public APIs and the CLI only, no tie winner asserted: creation at 5, v4 files kept at 4 until
  `upgrade_format` or a merge with a copy at 5 (adoption equals the upgrade, derived ids agree,
  nothing restamped), versions above 5 refused; value ids (`rev` changes exactly with the value,
  no carried id kept, `is_current_value`, no id in exports or CLI output, read back with the
  ledger's own decoder, imports start new lineages); history at 5 (by-rev deletion of one of two
  entries at one stamp, the current value never deleted, deletions surviving both directions,
  three devices and pre-upgrade files incl. the §6 rule of 2026-12-19, ten per field); twins at 5
  of m03, m05, hc7_11..15, 17, 18, 20, 21 (random scripts with reach counters printed as INFO);
  merge (ties agree in both orders, idempotence, two tombstones to the later `deleted_at`,
  attachments following the item winner, insert over a held id refused); restore across
  versions; `StaleKeyEpoch` in both documented cases, the later key after the older side's
  upgrade, the upgrade stamp `s + 1`; vault-sync R1/R2, `SessionUpgraded`, conflict copies at
  the other version, restore refusal before any write; CLI `upgrade` and add/edit/import/list/
  get/export at 5. Ledger total 560 → 606.
- 2026-12-22 bug hunt (`docs/qa/bug-hunt-2026-12-22.md`): `hunt_1222` (derived ids on upgrade
  against this ledger's own UUIDv5, incl. an entry without `field_id` and one stamped after its
  item; upgrade no-op, wrong password, enclave slots dropped; key operations from every version;
  `Rev`/`Item` debug and refusal texts with no id; a hostile version 5 file sealed under the real
  key: missing or bad ids `Malformed`, the read normal form (prior cap, own rev, duplicates,
  clamps, markers, ten per field) and its cost on 20,000 entries and markers; v4 unknown keys
  named `rev`, `prior`, `removed_history_ids` through save, upgrade and both merge directions;
  importers at 4 and 5; the imported tag limit; clear/remove/purge at 5; cut and flip sweeps over
  the three v5 fixtures; hostile KDF at 5; a long-lived v4 device against an upgraded one; three
  devices with two upgrades; attachments across an upgrade and `rotate_key` from 3, 4 and 5; a
  v4 sibling package into a v5 primary; a rotation at 4 against a stale upgrade as the file and as
  a conflicted copy (library and CLI); restores across versions incl. `OtherKey`; L-59 special
  entries at our blob path; L-60 a file landing inside a restore; legacy stamps and field-form
  markers at 5; the upgrade at a header stamp of `u64::MAX`; a second restore; every older fixture
  upgraded; a v4 session saving over a v5 file; a refused watcher merge; CLI at 5: no id in any
  output, hint and upgrade from 1 to 4, import by version, concurrent writers, upgrade racing
  adds, `vault sync` with a copy under another key (`h22_s15`, fails by design: finding)), and
  `cli/hunt_1222.sh` (`k01`..`k07`: init at 5, the 256-byte tag limit, `--set-env` warning and
  non-UTF-8 refusals, the v4 hint and upgrade, v4/v5 conflict copies of both shapes, an
  attachment across `vault upgrade`).
- 2026-12-23 removal of formats 1 to 4, package 4g: every rule format 5 inherits that a check
  ran only below 5 now has a check at 5, before anything below 5 is deleted. New `_at_5` checks
  beside their originals (originals untouched): `binding_v3` bd06, `v4_format_1130` v4g and v4k,
  `upgrade` u11, `v5_format_1222` f5_09, `bounds_1130` pb03, pb04, pb05, pb09, `realign_1121`
  ra05, ra07, ra08, ra09, ra21, `field_ids` fi04, fi09, fi10, `field_icon` fi01 to fi05, `format`
  f14, f17, `review_1128` pv02 (accepted half), pv03, pv05, `mac_1205` mac_02, `corruption` c03,
  c11, `sweep_1130` sw03, sw04, `icon_catalog` ic04, ic10, `hostile_stamps` hs02, hs03, `trash`
  tr04; rows at 5 in `bounds_1130` pb02, pb06, pb07, kd01, `l52_1205` l52_05, l52_06,
  `review_1128` pv01, pv02 (its `build` writes a `rev` at 5 only), `freshness_1127` fr01,
  `mac_1205` mac_01. `src/lib.rs`: `V5_FIXTURES`, `field5`, `hentry5`. `run_all.sh`: `c5f-01..05`
  (`v5-from-v1-basic` through the CLI), `c5i-01..06` (field icons on `v5-from-v2-field-icon`),
  `c5h-01` (hostile files from `v5-basic`); `hunt_1222.sh`: `k04a5..c5`. No check passes only
  below 5 any more without a twin, except those whose subject goes with formats 1 to 4.
- 2026-12-23: exception to "Keep every existing check" (removal of formats 1 to 4, package 5c).
  Owner, 2026-12-22: "We don't need to support old format nor keep legacy code. App will just say
  previous version is not supported." Deleted, by group (130 checks, 691 → 561; `cli/run_all.sh`
  30, `cli/hunt_1222.sh` 12): the upgrade and `vault upgrade` (`upgrade` u01–u04; `cli_bridge`
  b02–b04, b09; `hunt_1222` c01–c04, c17, c21, k02, k05, s01, s08; `v5_format_1222` f5_02–f5_04,
  f5_39, f5_45; `v3_format_1127` v3j; `v4_format_1130` v4f; `field_icon` fi08, fi14; `api_1130`
  ap06; `binding_v3` bd05; `hunt_core_1205` hc11; `l52_1205` l52_02); mixed fleets, merges and
  restores between versions and key epochs across versions (`hunt_1222` m01, m02, s03–s07, s09,
  s10, s13, s14, s16, s17, c09, c10; `v5_format_1222` f5_15, f5_16, f5_34, f5_35, f5_37, f5_38,
  f5_40–f5_44; `upgrade` u05–u09, u06b; `sync_v3_1127` sv02, sv04; `v4_format_1130` v4l–v4n); format 4
  rules format 5 replaced by design (`field_order` fo04, `merge` m03, m05, `hunt_core_1207` hc7_11
  to hc7_18, hc7_22); never-stamped headers and the pre-3 slot rules (`merge_g6_1127` hg01–hg03,
  `hunt_core_1207` hc7_01–hc7_03, `hunt_sync_1207` hs7_16, `l52_1205` l52_01, l52_03, l52_04,
  `bounds_1130` pb08, `review_1128` pv03); checks of a file below 5 whose rule has a check at 5
  (`binding_v3` bd06, `bounds_1130` pb03–pb05, pb09, `corruption` c10, c11, `field_icon` fi01–fi05,
  `field_ids` fi01–fi04, fi11, `format` f13, f14, f17, `hostile_stamps` hs02, hs03, `icon_catalog`
  ic04, ic10, `mac_1205` mac_02, `realign_1121` ra05, ra07, ra08, ra21, `review_1128` pv05,
  `sweep_1130` sw03_v4, sw04_v4, `trash` tr04, `upgrade` u11, `v3_format_1127` v3f, `v4_format_1130`
  v4e, v4g, `v5_format_1222` f5_09). Each inherited rule is now checked at 5 by the 4g `…_at_5`
  sibling of the same name, or as follows: created_at tamper `binding_v3` bd01; every fixture
  opens `v4_format_1130` v4g_at_5, `binding_v3` bd06_at_5; cuts and flips `hunt_1222` c14,
  `corruption` c01/c02; entry shapes `v4_format_1130` v4b; field ids required `field_ids`
  fi04_at_5; concurrent CLI writers `hunt_1222` k04; history at 5 `v5_format_1222` f5_13, f5_14,
  f5_19–f5_29; field-form markers `hunt_1222` c16; restore at 5 `v5_format_1222` f5_36,
  `hunt_core_1205` hc01–hc05; first snapshot and password-change events at 5 `hunt_sync_1207`,
  `hunt_sync_1205`; a removed blob not published again `hunt_sync_1207` hs7_23; a stale primary
  written back `freshness_1127` fr03; per-attribute merge through two handles `upgrade` u10;
  enclave slots kept at a password unlock `keys` k01/k03; CLI at 5 `v5_format_1222` f5_46,
  `cli_bridge` b07, `run_all.sh` c5f, c5i, c5h. Trimmed (rows or branches below 5 removed, the
  part at 5 unchanged): 51 checks, each marked with a dated comment. Kept for the flip (they
  relabel a file at 5 below 5 and their verdict changes when the minimum version becomes 5):
  `v3_format_1127` v3d, v3h, `field_ids` fi12, `sync_v3_1127` sv05, `l47_1205` l47_01,
  `hunt_sync_1205` hs04 (LowerVersion row), `hunt_sync_1207` hs7_15 and hs7_01 (its `v1-basic` row), `sync_nfc` sn05, `modes` m01,
  `corruption` c02, c04, `format` f08, `realign_1121` ra06, `sweep_1130` sw02, sw03_at_5. Kept
  although at 4: `bounds_1130` pb06's 255-slot part (no check of that rule at 5). `src/lib.rs`:
  `v4_vault`, `derived_field_id` and the version 1 base of `empty_base` removed.
- 2026-12-23: `bounds_1130` pb06's 255-slot part at 4 replaced by
  `pb06_at_5_try_add_fills_the_last_of_256_slots` (both pad kinds, the new slot opens, a further
  add is refused; shown failing with 256 slots already present). `empty_base` no longer re-wraps
  below 5 (no caller asks for another version). It was the last check that built a file at 4
  (the flip checks above only relabel files at 5).
- 2026-12-23 the switch (removal of formats 1 to 4, package 7c; owner, 2026-12-22: "I want to leave
  just format 5, the 1-4 needs to be gone"): this build reads format 5 only, a label 1 to 4 is
  refused at parse with the label the file claims, and an older main file is a save block, never
  damage (01 §1 "Versions read", 03 §3 "An older main file", 03 §4, 03 §6 step 1, 05 §2.2, all dated
  2026-12-23). Written from those sentences. New `older_1223` (13 checks incl. `c02b`; `o01` the
  accepted range is exactly {5} over all 65,536 labels, `o01b` the label is refused before the
  rest is read, `o02`/`o03` every committed fixture labelled 1 to 4 and a format 5 file relabelled
  0 to 4, 6, 0xFFFF through the library and `open` / the CLI line and exit 1, `o04` to `o07` an older
  main file under an unlocked watching device and without a watcher: reported once, never damage,
  save, password change, `rotate_key`, every restore path and `lock` write nothing to it, the
  block lifts with the valid file, locked handles, `o08` label 0 stays damage, `o09` backups
  labelled 1 to 4 are unvalidated, unrestorable and survive a retention that prunes 115 of 120
  planted snapshots, `o10` they never cover (hourly rule, Unsaved copy), `o11` conflicted copies
  and siblings labelled 1 to 4 are reported once and left); `cli/run_all.sh` "older file" block (11
  checks, 15 commands per file over four relabelled and four committed files); `corruption`
  `c02b`. Retargeted, each from the new sentence (old verdict -> new): `v3_format_1127` v3d (a
  relabel to 1 to 4 gave `WrongPassword` -> `UnsupportedVersion(label)` at parse on both paths) and
  v3h (flips in the version bytes), `field_ids` fi12 (parse accepted label 1 -> refused with 1),
  `sync_v3_1127` sv05 (a relabelled primary "healed" by the next save -> one
  `SaveBlocked(OlderVersion(2))`, save refused, bytes unchanged, lifts), `l47_1205` l47_01
  ("healed", relabelled file kept as `-damaged` -> blocked, no heal, no `-damaged`, no restore even
  with `ReplaceUnopenable`, lifts), `hunt_sync_1205` hs04 LowerVersion row (healed, one
  `-damaged` copy -> last verified copy opens save-blocked, no rewrite, no damage copy),
  `hunt_sync_1207` hs7_15 (junk copies labelled 4 now also asserted reported and all 300 left in
  place) and hs7_01 (rows for labels 2 to 4 as read), `sync_nfc` sn05 and `modes` m01 (the save is
  refused first, one Unsaved copy at 0600, primary unchanged; m01 now looks in the local backups
  folder), `corruption` c02 (a flip that leaves the label other than 5 must be
  `UnsupportedVersion(label)`) and c04 (written at 5: indefinite header `Malformed`, at 1 the label
  decides), `format` f08, `realign_1121` ra06, `sweep_1130` sw02 and sw03_at_5 (flips of the
  version bytes are `UnsupportedVersion(flipped label)`). No check deleted; no fixture deleted.
- 2026-12-23 (security review of packages 6 and 7, W1 and W2): `older_1223` gains `o12` (a main file
  one byte past the 64 MiB cap labelled 1, 4 or 6 blocks the save and every restore with its
  label, no `CorruptOnDisk`, bytes unchanged; label 5 past the cap is still rewritten as damage)
  and `o13` (`add_attachment` returns the version block, labels 3 and 6, and the package gains no
  blob), from the two sentences of 03 §3 "An older main file" dated 2026-12-23.
- 2026-12-23 (removal of formats 1 to 4, package 9): `vault upgrade` and the CLI's "upgrade
  available" hint are gone (no session below format 5 exists since `MIN_FORMAT_VERSION = 5`), so
  `cli/run_all.sh` loses c4-01b (no hint on a current vault) and the `upgrade` row of the older-file
  command loop, and c5f-02 no longer greps for the hint; `cli/hunt_1222.sh` k04a5 no longer greps
  for the hint. The rest of each check is unchanged.
- 2026-12-23 (removal of formats 1 to 4, package 11a): `UnlockedVault::upgrade_format` is gone from
  vault-core, with the unlock step that dropped unverified slots and unbound plaintext keys of a
  file below version 3. No check called either any more (packages 5c and 7c removed the calls;
  `upgrade.rs`, `bounds_1130.rs`, `hunt_core_1207.rs`, `l52_1205.rs` and `v5_format_1222.rs` name
  the function in comments only), so no check was deleted, rebased or edited, and no fixture
  changed. The upgraded format 5 files (`v5-from-*`, `v5-twin-*`) can no longer be made again from
  the old ones: the committed bytes are the source of truth, and the last build that can
  regenerate them is commit `bc31ec9`.
- 2026-12-23 (removal of formats 1 to 4, package 12c): the 17 committed fixtures of formats 1 to 4
  (`v1-*` to `v4-*` under `crates/vault-core/tests/fixtures/`, with the attachment folder of
  `v1-attach`) were deleted; every fixture is at 5 (01 §9 "Fixtures"). Checks that used an old
  file as "a file labelled 1 to 4" now relabel a format 5 file: `older_1223` o02 and o03 (every
  committed fixture relabelled 1, 2, 3 and 4; each fixture must be labelled 5), `hunt_sync_1207`
  hs7_01 (its two fixture rows: `v5-from-v1-basic` relabelled 1 and 4), `cli/run_all.sh` the
  older-file loop (`v5-from-v1-basic`, `v5-from-v2-field-icon`, `v5-from-v3-meta`,
  `v5-from-v4-basic` relabelled 1 to 4). Deleted: `conflicts_1121` cf20, whose subject was the
  header stamp of nine fixtures of formats 1 and 2 (the stamps of the files at 5 stay checked by
  `realign_1121` ra21). Comments that cited spec headings removed in the rewrite of the specs
  (01 §4 "Version 3", "Version 4", 01 §9 "Version 2" to "Version 5", 01 §2 "Other known kinds in a
  never-stamped file", 03 §5 "Two passwords", "Upgrade stamp", 05 §2.2 "no Touch ID below the
  current format") now point to the headings that hold the rules ("What the manifest binds",
  "Version 5 is the only format", "Fixtures", "Formats 1 to 4", "Touch ID needs a known current
  format") or drop the cite where the rule is gone; quoted sentences quote the current text
  (`binding_v3` bd06, `v4_format_1130` v4a to v4d, `realign_1121` ra21, `hunt_1222`, `format`).
  The dated ledger files keep their names; their skips of fixtures below 5 now skip nothing.
- Temp files go under `tmp/` (git-ignored) and are removed by each test.

A passing check shows the behaviour on those inputs only. It is not a proof.
- 2026-12-24 (bug hunt, written from the specs at `1309c7d` before reading the source):
  `hunt_1224` adds 37 checks. Key offers (03 §6 "Key offers", §8): `ko01` a replacing copy
  offered, not merged, in both shapes; `ko02` a keep-key copy offered and not listed as
  replacing; `ko03` a copy seen while unlocked is unmergeable, then offered at the next password
  unlock; `ka01`..`ka07` `accept_key_from_copies` (both shapes, both kinds, locked, wrong
  password, bytes changed since the offer, lock ends offers, Touch ID offers nothing, an offer
  goes with its file, the cost bound at accept time); `kc01`..`kc03` the KDF cost bound rows, a
  1 GiB / 16-pass copy not derived, a costlier copy offered once the file costs as much; `ko04`,
  `ko05`, `ko06` (failed at `1309c7d`: the finding), `ko06b` (controls) the order and turns of the copies a
  password step takes; `kr01`..`kr03` the re-entry after a key mismatch, a restore from locked,
  a `ReplaceUnopenable` restore during a mismatch; `kd01` damaged copies with another label never
  pruned; `ks01` damaged copies under another key never merged or offered; `k3d01` three devices.
  Search index (02 "search"): `si01`..`si08`. Generator bits against an observed pool: `gb01`.
  CLI: `cl01` the format label before the password for every command, `cl02`, `cl03` the offer
  lines and `--accept-key`, `cl04` a hostile KDF copy through `vault sync`, `cl05` concurrent
  writers with an offer pending. `cli/hunt_1224.sh` (`l01`..`l08`, 15 cases): label first,
  nothing written over a label-4 file, UUID item arguments, the 1 000-column CSV limit, the CSV
  injection guard and its round trip, an idle sync, a foreign copy, concurrent edits and syncs.
  After the hunt the builders fixed the finding (`ko06` passes; the project's own test is
  `review_1223::l1_first_group_copies_rotate_after_unreadable_ones_filled_the_turn_memory`) and
  made six lint rewrites in `hunt_1224.rs` so that `cargo clippy --all-targets -- -D warnings`
  stays clean here: one collapsed `if let`, four `% n == 0` to `is_multiple_of(n)`, one
  `len() != 0` through a binding. No assertion changed.
