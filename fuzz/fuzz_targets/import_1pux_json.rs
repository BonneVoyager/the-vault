//! `import_1pux` on the `export.data` JSON itself: the input is wrapped as that entry of a
//! well-formed, stored zip (correct CRC and sizes, plus `export.attributes`), so the typed
//! JSON reader (`import/model.rs`) is reached on almost every input instead of stopping in the
//! zip layer (`import_1pux` mutates the archive bytes; security review 2026-12-04 I-36).
//!
//! Oracle: no panic. On `Ok`: item count within the importer's cap, per-item field and tag
//! counts within their caps, at most 10 history entries, every item stamped with the given
//! device id, `now` and unique ids, and the retained text within the importer's 64 MiB budget.
#![no_main]

use std::collections::HashSet;
use std::io::Write;

use libfuzzer_sys::fuzz_target;
use vault_core::{ExposeSecret, Item, Uuid, import_1pux};

const NOW: u64 = 1_700_000_000_000;
const DEVICE: Uuid = Uuid::nil();
/// The importer's own cap on `export.data` (16 MiB): larger inputs are not built into a zip.
const MAX_JSON: usize = 16 * 1024 * 1024;
const MAX_ITEMS: usize = 100_000;
const MAX_FIELDS: usize = 10_000;
const MAX_TAGS: usize = 1_000;
const MAX_HISTORY: usize = 10;
const MAX_TEXT: usize = 64 * 1024 * 1024;

fn archive(json: &[u8]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::with_capacity(json.len() + 512)));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in [("export.attributes", &b"{}"[..]), ("export.data", json)] {
        w.start_file(name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn check(items: &[Item]) {
    assert!(items.len() <= MAX_ITEMS, "item count over the cap");
    let mut ids = HashSet::new();
    let mut text = 0usize;
    for it in items {
        assert!(ids.insert(it.id), "duplicate imported id");
        assert_eq!(it.device_id, DEVICE);
        assert!(it.fields.len() <= MAX_FIELDS, "field count over the cap");
        assert!(it.tags.len() <= MAX_TAGS, "tag count over the cap");
        assert!(it.history.len() <= MAX_HISTORY, "history over the cap");
        assert!(it.deleted_at.is_none());
        text += it.title.len() + it.tags.iter().map(String::len).sum::<usize>();
        for f in &it.fields {
            assert_eq!(f.modified_at, NOW);
            text += f.name.len() + f.value.expose_secret().len();
        }
        text += it
            .history
            .iter()
            .map(|h| h.value.expose_secret().len())
            .sum::<usize>();
    }
    assert!(text <= MAX_TEXT, "retained text over the import budget");
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_JSON {
        return;
    }
    if let Ok(items) = import_1pux(&archive(data), DEVICE, NOW) {
        check(&items);
    }
});
