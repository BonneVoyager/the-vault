---
name: prescan-known-key-decisions
description: 2026-11-30 bug hunt F1 in vault-core's parse pre-scan (format.rs mod scan) — a known key twice in one map is Malformed in the walk, in a record only `ct` is exempt at any size, exact message texts and why they were worded that way, how walk and typed parser agree on "known key", class audit per map, measured before/after, what was deliberately left
metadata:
  type: project
---

Settled 2026-11-30 fixing bug hunt 2026-11-30 **F1** (docs/qa/bug-hunt-2026-11-30.md). No
format change, no `FORMAT_VERSION` bump, no fixture regenerated. Extends the parse-bounds
part of [[pre-v3-unlock-drop-decisions]] ("What counts as unknown") and [[v4-format-decisions]]
(header margin); supersedes there: "record {t, id, modified_at, nonce, ct}" exempt at any size.

**Rule A, a known key once per map (`scan::Scanner::map`, `seen` bitmask, bit = index in
the site's table):** the second entry under a known name of that site is `Malformed` at
that entry, before its value is looked at, in the header, `kdf`, each slot, each record
(item and manifest), definite or indefinite map. `kdf` and `slots` are in the header table
too (a repeated `"kdf": 0` used to start a fresh per-map count each time).
- Message: `"<ctx>: duplicate map key \"t\""` (bare name). The typed parser's is
  `"<ctx>: duplicate map key Text(\"t\")"`. **Worded on purpose** to keep the prefix
  `": duplicate map key"`: `pre_v3_unknown_keys.rs::is_expected_rejection` whitelists that
  substring (its generators plant `"id"`/`"t"`), and `key_epoch.rs` asserts
  `contains("duplicate")`. A different wording breaks both at 4000 cases. Tests tell walk
  from parser by exact text.
- Agreement guarantee: `MapReader::take` matches `Value::Text(s) == name`; ciborium yields
  `Value::Text` only for a major-3 head (any width, or indefinite with chunks joined, also
  a run inside a run). `short_text` reads exactly those and joins the same chunks. So walk
  says "known" iff the parser will; anything else (byte string of the same letters, tag
  around the name, text > 24 bytes) is unknown to both and counted. Walk-refused repeat is
  therefore always a parser-refused duplicate. Pinned by unit test
  `the_pre_scan_and_the_typed_parser_agree_on_what_a_known_key_is` (22 names x 10
  spellings x 10 spellings x definite/indefinite map, plus three near-miss keys).

**Rule B, in a record only `ct` is exempt at any size:** `Site::Record` table now has
written sizes: `t` 2+9, `id` 3+17, `modified_at` 12+9, `nonce` 6+26 (entry = key + value),
`ct` `usize::MAX`. An entry longer than that (wide key spelling counts too) is charged as
an unknown entry of the record: bytes, items (key + value), file total. Header sites
unchanged (over-long known value -> `MAX_HEADER_FOREIGN_BYTES`).
- Why: the manifest record's typed parser does not take `id`/`modified_at`, so they were
  exempt AND preserved: a 57 MiB `id` there was ACCEPTED at 242 MiB peak. In an item
  record the value is one the parser refuses or a wide spelling of a valid one.
- Consequence (interpretation, mine, stricter): a valid record whose `nonce`/`id` is
  spelled in more than 64 KiB (e.g. tens of thousands of empty chunks) is now `Malformed`.
  No build wrote one. A wide spelling inside the caps still opens (tested).
- Count never grows under our own save (we write those keys at written size).

**Class audit, what bounds each shape before decode:** unknown keys of any map: per-map
caps + file cap; known key holding array/map: counted; known key repeated: Rule A; known
scalar huge: header maps <= 1 MiB header, record non-`ct`: Rule B; body element not a map:
counted whole (non-map branch of `map`); tags under a known key: depth cap 16 applies to
known values too, content is one scalar/string decoded 1:1. **Left on purpose:** `ct`
under tags or as text (refused by the parser after a 1:1 copy, same 96 MiB/8 ms as an
honest 57 MiB `ct`); `Vec::with_capacity(declared)` reserves up to 1.5 x body (96 MiB for
64 MiB, untouched pages) before the first record is read.

**Measured (release, counting allocator that books realloc as old+new; scratch probe with
`before/` = `git archive 58195c6` and `after/` copies, own target dirs):** 57 MiB files,
before -> after: record of 20M `"t": 0` 2.1-3.3 s / 3,088 MiB (max RSS 1,704 MiB) ->
0.000 s / 0; same in manifest record 2.2 s / 3,088 -> 0; intact record + 15M `"ct": h''`
2.4 s / 1,552 -> 0; header/kdf/slot repeats (1 MiB header) 10-28 ms / 12-24 MiB -> 0;
item `id` 57 MiB 12 ms / 96 MiB -> 0; `t` 57 MiB text 53 ms / 96 -> 0; `nonce` in 28M
chunks 0.84 s / 48 -> 0.17 s / 0; manifest `id` 57 MiB ACCEPTED 70 ms / 242 MiB -> refused
0. Accepted 64 MiB shapes (unchanged by the fix): one `ct` 13 ms / 96 MiB; 871k minimal
77-byte records 1.0-1.3 s / 80 MiB; `ct` in 32M one-byte chunks 0.75 s / 48; `ct` of 64M
empty chunks 0.87 s / 0; minimal records + unknown entries at the file cap 1.2-1.4 s /
110 MiB; header at its margin (239 opaque slots x 4096 items) + minimal records 1.1 s /
109 MiB. **So 01 §1 "about 1 s at under 100 MiB" is off for the combined worst: about
1.2-1.4 s and 110 MiB** (reported, spec not mine to edit).

**Tests:** unit test above; `tests/parse_bounds.rs`
`a_known_key_a_second_time_in_its_map_is_refused_by_the_walk_in_every_fixture`,
`the_same_name_in_two_different_maps_is_not_a_repeat`,
`a_map_of_repeated_known_keys_is_refused_by_the_walk_before_anything_is_decoded`,
`a_body_element_that_is_not_a_map_is_counted_whole_as_unknown_data`,
`in_a_record_only_the_ciphertext_is_exempt_at_any_size`. Verified against the baseline
source: three fail there, the different-maps one passes on both (a boundary test).
`tests/parser.rs::malformed_text_quotes_at_most_64_characters_of_a_file_value`: the
`record.t` probe is now 30,000 chars (100,000 is the walk's byte-cap refusal).

**How to apply:** a new known key of any plaintext map goes into the site's table with its
written size (tables hold at most 32 names: `seen` is a `u32`); a new record key that may
be large needs `usize::MAX` like `ct`; never reword the walk's duplicate text without
updating the whitelists named above; ledger check `bounds_1130::pb09` is the hunter's file.
