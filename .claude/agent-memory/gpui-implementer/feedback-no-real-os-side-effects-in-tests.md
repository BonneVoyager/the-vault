---
name: feedback-no-real-os-side-effects-in-tests
description: vault-app tests must never call vault-macos APIs that persist outside the temp dir (quarantine marks, Keychain, pasteboard); use a cfg(test) record-and-return hook
metadata:
  type: feedback
---

Under `#[cfg(test)]`, a vault-app wrapper around a vault-macos call with persistent side effects records the
call and returns Ok (or an injected failure) WITHOUT calling vault-macos. Example: `PlainTemp::mark_quarantined`
(plain_temps.rs, `test_hooks::MARKED` / `fail_mark`), like the save-panel and pasteboard hooks.

**Why:** each real `vault_macos::mark_quarantined` call adds a row to the developer's
`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`; the coordinator caught my test doing it
(2026-12-11). vault-macos's own tests for such APIs are opt-in (`--ignored`).

**How to apply:** before adding any vault-macos call, check if it touches state outside the test's temp dir;
if so add the hook, and verify with a before/after count (e.g. `sqlite3 <db> "select count(*) from
LSQuarantineEvent"`) around a full `cargo nextest run -p vault-app`.
