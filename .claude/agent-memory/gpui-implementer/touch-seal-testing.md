---
name: touch-seal-testing
description: How to arrange "another Mac's password change adopted inside one operation" in vault-app tests, and the L-57 ProofWatch rule for Touch ID seals
metadata:
  type: project
---

Touch ID policy seals (state/touch_seal.rs) are written only for the header the password proof was made
against (security review 2026-12-11 L-57, fixed 2026-12-11): `ProofWatch` subscribes before the operation
and `holds()` after (no `PasswordChangedElsewhere`, same password slot ids / salt). Unlock uses
`locked_summary()` slots (salt is not exposed while locked); deferred changes keep `TouchUi::pending_header`.

**Why:** a merge inside the same operation can adopt another Mac's header; sealing it lets a deleted
`password_changed` mark (settings.json, outside the MAC) bypass the password.

**How to apply (tests):** the header merge picks the side with the greater `slots_modified_at` WHOLE (03 §5),
so stamp the other Mac's `change_password(.., stamp)` in the future (now + 1 h) before the operation and its
save's pre-write merge adopts it. The same merge drops a slot this Mac just added (enable Touch ID), so a
Touch ID unlock cannot follow that path; assert the stored seal instead. Helpers live in
`touch_seal_tests.rs` (`with_conflicted_copy`, `other_mac_changes_password_to`, `mark_deleted_then_touch_refused`).
Related: [[gpui-api-facts]].
