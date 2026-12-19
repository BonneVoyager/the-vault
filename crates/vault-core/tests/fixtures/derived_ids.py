#!/usr/bin/env python3
"""Format 5 derived value ids, computed outside the crate from the design text only.

docs/format-5-design.md, section 6 ("Ids for existing data are DERIVED"):
  - a field's rev        = UUIDv5(namespace = field id, name = "v" || value)
  - a history entry's rev = UUIDv5(namespace = field id, or the item id when the entry
    has none, name = "h" || replaced_at || value), replaced_at as u64 big-endian;
  - value = the exact UTF-8 bytes stored, no normalisation.

Uses only the standard library (`uuid.uuid5` with a bytes name, Python 3.12+). Test values
only, obviously fake. Prints one line per vector; the outputs are pinned as constants in
`crates/vault-core/src/item.rs`, test `derived_ids_match_the_python_script_vectors`.
Run: python3 -I crates/vault-core/tests/fixtures/derived_ids.py
"""

import struct
import uuid

FIELD_ID = uuid.UUID("5eed0000-0000-4000-8000-00000000f1e1")
ITEM_ID = uuid.UUID("5eed0000-0000-4000-8000-0000000017e3")
STAMP = 1_700_000_000_123  # replaced_at, milliseconds
VALUE = "correct horse"
HIGH = 0x0102_0304_0506_0708  # replaced_at >= 2**56: all eight bytes count, in order
MULTI = "pässwörd 鍵 \U0001f510"  # "pässwörd 鍵 🔐", 2-, 3- and 4-byte UTF-8


def field_form(field_id: uuid.UUID, value: str) -> uuid.UUID:
    return uuid.uuid5(field_id, b"v" + value.encode("utf-8"))


def history_form(namespace: uuid.UUID, replaced_at: int, value: str) -> uuid.UUID:
    return uuid.uuid5(namespace, b"h" + struct.pack(">Q", replaced_at) + value.encode("utf-8"))


VECTORS = [
    ("field form", field_form(FIELD_ID, VALUE)),
    ("history form, field id", history_form(FIELD_ID, STAMP, VALUE)),
    ("history form, item id", history_form(ITEM_ID, STAMP, VALUE)),
    ("field form, empty value", field_form(FIELD_ID, "")),
    ("history form, empty value", history_form(FIELD_ID, STAMP, "")),
    ("field form, multi-byte", field_form(FIELD_ID, MULTI)),
    ("history form, multi-byte", history_form(FIELD_ID, STAMP, MULTI)),
    ("history form, replaced_at 0", history_form(FIELD_ID, 0, VALUE)),
    ("history form, replaced_at >= 2^56", history_form(FIELD_ID, HIGH, VALUE)),
]

assert HIGH >= 2**56

if __name__ == "__main__":
    print(f"multi-byte value UTF-8: {MULTI.encode('utf-8').hex()}")
    for name, rev in VECTORS:
        assert rev.version == 5 and rev.variant == uuid.RFC_4122
        print(f"{name}: {rev}")
