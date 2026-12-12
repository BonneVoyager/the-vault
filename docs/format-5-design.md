# Format 5: design proposal

Status: PROPOSAL, revision 3 of 2026-12-12 (revision 2 plus the text changes of the second security review: GO WITH CHANGES, no critical finding, four warnings settled in §3, §4, §6 and §8; the changed rules were then run in the prototype as variant "p4": every law revision 3 states passes, 40 of 40 probes pass in every merge order, and the one failing check became a stated limit in §8). History of the first two revisions: Revision 1 was attacked by the security reviewer (own model, 10 schedules, 44,000 random scripts) and prototyped by the crypto implementer (scratch crate, 17 laws at 6,000 cases each, 30 probes in every merge order). Revision 1 as written FAILED: it was not idempotent and did not close finding 46. This revision carries the changes both asked for; the prototype's last variant ("P3") is this text and passes every law except the two stated in §8. Nothing is built in the repository. It becomes spec text (01 §4, §9; 02; 03 §5; 05) only after the owner's go.

Owner decisions of 2026-12-12, on revision 1: history limit ten per field; lineage window 32; the format 4 merge stays frozen beside the new one; the transitional limit accepted; nothing else rides on this bump. New points for the owner are in §9.

## 1. What it has to fix

All four are in the merge of password and PIN history (03 §5). None lets someone without the vault key read or forge anything; they lose or resurrect values among key holders.

| # | Problem | Where it is recorded |
|---|---|---|
| P1 | A deleted history value can come back, or a genuine conflict loser can be lost, because deletion markers are keyed by a timestamp and "is this old copy an ancestor?" is guessed (rules B1 to B3) | scan 2026-12-05 finding 46, 46b; 03 §5 "Conflict losers and deleted history" (frozen 2026-12-06) |
| P2 | A conflict loser is ranked by when it was written, so ten later history entries on the item cut it in the same merge; the same for the value a restore replaces | review 2026-12-11 L-58, L-63 residual; two fixes inside format 4 rejected on 2026-12-11 |
| P3 | Two copies with the same stamp are tie-broken by the owning item's device id, which the merge itself changes, so a repeated merge can change a tied field again | 03 §5 "Equal stamps and repeated merges" (2026-12-06) |
| P4 | History entries are unioned by (value, stamp), ignoring the field, so equal entries of two fields collapse into one | found 2026-12-11 |

The common cause: a value of a field and a history entry have no identity. Everything is inferred from timestamps.

## 2. Design in one paragraph

Every VALUE a field has held gets a random id (`rev`): a new one when the value changes, the same one through a rename, an icon, a section or a kind change. A history entry carries the `rev` of the value it preserves, and that is the entry's identity. Every field carries a short list of the revs it descends from (`prior`). With that, "ancestor or concurrent?" is a lookup, deletion markers name an entry exactly, entries are unioned by id, the history limit is ten per field ranked by when a value was superseded, and ties are broken by the rev, never by a device id. No new cryptography: the same AEAD, HKDF and manifest as format 4, with the version number 5 in every AAD as for each earlier bump; new ids are random v4 UUIDs from `OsRng`; ids for data written before format 5 are derived with UUIDv5, which the format already uses for version 1 field ids (01 §9). Nothing rests on UUIDv5's collision resistance: only a key holder can write an id.

## 3. Format changes (inside the encrypted ItemPlain only)

```
Field = { …as today…,
  "rev":   bytes(16)                    required in version 5: id of the field's current VALUE
  "prior": [[bytes(16), u64], …]        optional, any kind: (rev, stamp) of the values this one descends from or has beaten, newest first by (stamp, rev), at most 32
}
HistoryEntry = { "rev": bytes(16)       required in version 5: the value's id; the entry's identity
                 "value": tstr, "replaced_at": u64, "field_id": bytes(16) }
ItemPlain  += "removed_history_ids": [{ "rev": bytes(16), "removed_at": u64 }]   optional; cap in §4
```

- `removed_history` (timestamps) stays readable as a legacy list. It applies ONLY to entries whose `rev` was derived from a format 4 history entry (§6), never to a field's value: a legacy stamp `s` removes an entry only if the entry's `rev` equals the history-form id derived from (namespace, `s`, value). Nothing new is written to it.
- Plaintext layout, header, key slots, manifest, record hashes, attachments: unchanged. Nothing derived from a value becomes plaintext (checked by the reviewer against records, manifest and hashes).
- A `rev` is never printed, logged, exported or shown: a derived one is a hash of a secret value, and a short PIN could be guessed from it.
- Size: 16 bytes per field and per entry; `prior` up to about 870 bytes per field that has been rewritten 32 times. The ciphertext length therefore reveals how often a field was written, up to 32, where today it reveals only the content size. The upgrade checks the 64 MiB limit before it writes.

## 4. Rules

**Writes.** A write that changes a field's VALUE gives the field a new random `rev` and adds the old `(rev, stamp)` to `prior`; for a password or PIN (the kind before the write decides) the history gains `{rev: old rev, value: old value, field_id, replaced_at: the new stamp}`. A write that changes anything else (name, kind, section, icon) restamps the field and keeps `rev` and `prior`. If the old `rev` is under a deletion marker on this item (the value became current again after its record was deleted), the entry is recorded under a fresh random `rev`, so the value just replaced is not swallowed by that marker; a restore that replaces such a value does the same. Setting the value a field already has restamps the field and changes nothing in `rev`. A field new to the item gets a fresh `rev` and an empty `prior`. `update` takes `rev` and `prior` from the item as it was before the call, never from the closure. The "next free stamp" bump of format 4 is gone: nothing is keyed by a stamp.

**Field merge.** Greater `modified_at` wins the whole field, as today.
- Same `rev` on both sides: it is the same value. The `prior` lists are unioned; no loser exists. If the two copies differ in anything else at one stamp (a name edited on both), the greater canonical CBOR bytes of the field, computed without `prior`, win.
- Different `rev`, equal stamp: the greater `rev` wins.
- The kept field's `prior` is the union of both lists plus the dropped copy's `(rev, stamp)` when its `rev` differs, cut to the 32 greatest by (stamp, rev). `prior` holds one pair per `rev`, with the greatest stamp seen for it. A `rev` is never in its own `prior`.

**Ancestor or loser (replaces clauses (i), (ii), B1, B2, B3 and the `at` rule).** For a field held by both sides with different `rev`, where the DROPPED copy's kind is password or PIN: the dropped copy is an ancestor if its `rev` is in the kept copy's `prior`; an ancestor records nothing. Otherwise it is a concurrent loser and is recorded as `{rev: dropped rev, value, field_id, replaced_at}`, unless that `rev` is in `removed_history_ids` or the two values are equal (two devices set the same new value: nothing to keep). `replaced_at` is the kept copy's stamp, except for a dropped copy older than every entry of a FULL `prior` (it is beyond the window): that one is recorded at its own stamp, so files older than the window cannot push out recent entries.

**History merge.** Union by `rev`; two entries of one `rev` become one with the greater `replaced_at`. Entries under a marker are dropped. Then, per field, the ten greatest by (`replaced_at`, `rev`) stay; entries whose field is not live, or that have no `field_id`, share one group of ten, so the history of an item is bounded. A function of the union alone.

**Deletion.** Deleting an entry adds `{rev, removed_at}` to `removed_history_ids`. An entry whose `rev` AND value are the current ones of its live field cannot be deleted (it is the current value, which a rename-wins merge can leave in the history too): `remove_history_entry` refuses it and `clear_history` leaves it. Markers are unioned, greatest `removed_at` per `rev`, and capped at max(64, 10 × (password and PIN fields + 1)) by dropping, oldest first, only markers whose `rev` neither side holds as an entry or as a field's current value.

**Restamp.** As today (02 guarantee 6), with one change: when two different records of one item carry the same `modified_at`, BOTH sides stamp the result `max + 1`, so the two merge directions give the same bytes.

**Attributes, item winner, tombstones.** Every tie that today falls to the device id falls to canonical CBOR bytes: title, favorite, tags, icon; the item winner; two tombstones. The merged item still shows the winner's `device_id`; it no longer decides anything. The whole-item rules of 03 §5 (a tombstone against a live item, strip) are unchanged and still take one side's item whole, history, `prior` and markers included.

**Restore.** A restored field whose value differs from the current one gets a fresh `rev`, its `prior` is the current `prior` plus the current `rev`, and the value it replaces is recorded at the restore stamp; a field whose value is unchanged keeps its `rev` and `prior`; a field the vault does not hold gets a fresh `rev` and an empty `prior`; entries and markers are unioned. One invariant makes that entry the newest: `replaced_at ≤ item.modified_at` for every entry, kept by `insert`, `update`, merge and restore, and established by clamping when a pre-5 file is read (ids are derived first, then stamps are clamped). It also removes the `u64::MAX` history stamps of L-63.

## 5. What the two runs showed

| Case | Revision 1 | This revision (prototype "P3") |
|---|---|---|
| A stale device holds a value the user deleted (46) | failed when the other device had only renamed the field | passes, renames and kind changes included |
| Loser lands on another entry's deletion marker (46b) | failed across the upgrade | passes |
| Both L-58 schedules; a third stale device | pass | pass |
| An earlier saved state of any device merged again | changed and restamped the item | no-op, restamps nothing (inside the window) |
| Merging the same file twice | not idempotent (68 to 98 % of random scripts) | idempotent, ties included |
| 11 and 15 devices losing on one field | failed | ten kept, repeat merges quiet |
| Same-stamp ties in every merge order | winner depended on order | same current values and attributes in all six orders |
| Equal entries of two fields | pass | pass |
| Restore's record of the replaced value | pass once specified | pass |
| Two upgrades of one state; different states upgraded then merged | first passes, second failed | both pass |

Laws the implementation must be property-tested against (prototype wording): commutativity with byte equality; idempotence with no tie exemption; convergence of N devices in N rounds and silence afterwards; a replay of any earlier saved state is a no-op; no value lost unless ten other entries of its field rank above it by (`replaced_at`, `rev`), or the whole-item, field-removal or kind rules of 03 §5 took it, or a user deleted it; a deleted entry never returns, under any rev; the invariants of §4; upgrade laws (two upgrades of one state are byte-equal; `up(S1) ⊔ up(S2) = up(S1) ⊔ S2 read as format 4`; adoption by merge equals `upgrade_format`); guarantee 6 on format 5.

## 6. Upgrade from format 4 and mixed fleets

- `upgrade_format` moves a vault to 5 as it moved vaults to 3 and 4: on the next password unlock in the app, by `vault upgrade` in the CLI; non-password slots are dropped, so Touch ID is enabled again on each Mac. A build without format 5 shows "created by a newer version" until it is updated (release note). The upgrade restamps nothing.
- Ids for existing data are DERIVED, so two Macs upgrading independently agree: a field's `rev` = UUIDv5(namespace = field id, name = "v" ‖ value); a history entry's `rev` = UUIDv5(namespace = field id, or the item id when the entry has none, name = "h" ‖ replaced_at ‖ value). The two forms are distinguishable from each other and from new ids. A reader derives the same ids when a format 4 peer file is merged into a format 5 vault. `prior` starts empty.
- Deleting an entry with a derived id also marks the field-form id of that value, unless that value is the field's current one (compared by value, for both derived forms), so a value deleted after the upgrade does not return from a pre-upgrade file.
- A dropped copy with a derived `rev` is recorded at its OWN stamp, not the kept copy's, and not at all if the same field's history already holds its value (second review, replacing a rule that raised the old entry's stamp: `prior` starts empty at the upgrade, so pre-upgrade files are never "beyond the window", and five replayed old files had pushed four genuine entries out). Proposed by the reviewer and run in the prototype (p4): the replay law for 1 to 8 pre-upgrade files passes with it and fails without it. "Already holds" is read on the merged history after markers and the limit, over entries of the same field or without `field_id`.
- The names hashed are exact and pinned by a fixture vector: the history form is "h" ‖ `replaced_at` as u64 big-endian ‖ value; the field form is "v" ‖ value.
- A format 5 file that breaks the invariant of §4 is clamped on read, not refused.
- Transitional limit, accepted: a value deleted from history BEFORE the upgrade can return once from a device, or from any pre-upgrade file, that was not synced across the upgrade. A pre-upgrade file can also restamp an item once, through `prior` alone.
- Rules by version: two format 4 copies merge by today's code, untouched; as soon as either side is format 5 the format 5 rules apply and the result is format 5.

## 7. What changes outside the format

| Crate | Change |
|---|---|
| vault-core | types and codec for 5; derive-on-read; `upgrade_format` to 5; a second merge module for format 5 (the format 4 one frozen); restore for 5; `remove_history_entry` refusal; fixtures `v5-basic`, `v5-history`, `v5-meta`; every older fixture kept |
| vault-sync | no rule of its own changes; tests for a format 4 conflict copy absorbed into a format 5 vault and for the restore |
| vault-app | history reveal and copy keyed by the entry's `rev`; an entry that is the field's current value is not listed (§9); the upgrade toast's number comes from the constant |
| vault-cli | `vault upgrade` to 5; the "upgrade available" line |
| importers | imported fields and history get fresh ids |
| tests | the laws of §5 as property tests; the 30 probes as plain tests; fuzz `merge_pair` and `vault_unlock_password` on format 5; ledger and bug hunt afterwards |
| specs, docs | 01 §1, §4, §9; 02; 03 §5 rewritten for 5 with the format 4 text kept as frozen; 05 history; README; traceability |

## 8. Limits that remain, stated

- A value leaves the history when ten other entries of its own field rank above it. With two clocks far apart, the ten can all come from the device whose clock runs ahead.
- An edit to a field made on a device that was offline while that field's value changed more than 32 times elsewhere is not kept: it is beyond the lineage window and is recorded at its own old stamp, where the limit cuts it. (Keeping it instead would let files older than the window evict recent entries.)
- When more than ten values lose to one version, ten are kept and every device ends with the same ten, but which ten depends on the order of merges.
- Merge orders agree on current values and attributes; on recorded values only for values none of whose records was deleted and which are not the field's current value (two devices set it independently: one order records it, another does not), and only for items with no tombstone and no field removal in any input; never on item stamps or on an entry's `replaced_at`.
- A value whose record was deleted on one device and which another device replaced before syncing is not recorded.
- A password turned into a text field and then edited, or losing a conflict as text, is kept nowhere (text has no history).
- Entries of a removed field fall into the shared group of ten.
- A restamp with unchanged content can lift a live item past a tombstone at an exact three-way tie.
- A replay of an earlier file is not a no-op after a field removal: a value another device set on a field that was removed, and that the removal dropped without a record, is recorded (and the item restamped) when that device's earlier file is merged after the field came back by a re-add or a rename. Found by the prototype (p4); closing it would mean recording a value at removal.
- An edit after a delete brings the item back and drops the deleter's unsynced change (the whole-item rule of 03 §5), not only delete, sync, recover.
- Two devices that each replace the same value under a deletion marker leave two entries of that value.
- Several pre-upgrade files that each bring a value the vault has no record of can push derived (pre-upgrade) entries out of the ten; genuine entries are not pushed out.
- An entry the limit cut can come back from an older file after a deletion made room for it.
- Delete, sync, then recover still loses the other device's change (the whole-item rule, as today).
- Clock skew still decides who wins a true conflict; the loser is in history.
- The transitional limit of §6.
- Who wins an exact tie changes (the greater id, not the device id).

## 9. New points for the owner

Decided 2026-12-12: (1) `prior` on every field; (2) an entry that is the field's current value is not shown in the history list; (3) the second limit of §8 is accepted. As they were put:

1. `prior` on every field, not only passwords and PINs (the prototype needed it: a password turned into a text field and edited is otherwise unknown to the lineage). Cost: up to about 870 bytes on any field rewritten 32 times.
2. (Second review: hide and protect an entry only when BOTH its `rev` and its value equal the field's current ones; a key holder could otherwise plant a hidden, undeletable entry.) A history entry that is the field's current value cannot be deleted and, proposed, is not shown in the history list at all (it would show the current password as a "previous" one). Alternative: show it without a delete control.
3. The second limit of §8 (an offline edit lost after 32 value changes elsewhere).

Owner decisions of 2026-12-12, on revision 3: the field-removal replay limit of §8 is accepted as stated; the prototype is not kept, it is removed once format 5 is built (until then it stays in the session scratchpad as the seed for the property tests). Building waits for the owner's go.

## 10. Proposed order of work

0. Done: design attack and prototype (this revision). Optional before building: a short second look by the security reviewer at the four rules the prototype added after its review (`prior` on every field, no extra marker on a current value, no deletion of a current value, both sides restamp).
1. vault-core: types, codec, derive-on-read, upgrade, fixtures (`crypto-implementer`, `security-reviewer`).
2. vault-core: format 5 merge and restore with the laws of §5 (`crypto-implementer`, `security-reviewer`); split if over 400 lines.
3. Importers and write API (`routine-implementer`, `security-reviewer`).
4. vault-sync tests and call sites (`implementer`, `code-reviewer`).
5. vault-app history keys, vault-cli upgrade (`gpui-implementer`, `routine-implementer`, `code-reviewer`).
6. Fuzz, ledger cases, specs, README release note, traceability; then the bug hunt and a two-Mac run with one Mac upgraded first.
