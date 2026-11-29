---
name: vault-app-local-state-tags
description: L-39 per-vault local state ownership in vault-app (state/local.rs) as redesigned by the owner 2026-11-30: Tagged{tag,epoch}, claim rules, foreign strip + "Use this vault on this Mac", impostor test recipe, gotchas
metadata:
  type: project
---
Per-vault settings.json stores (`touch_id`, `kdf_seen`, `freshness_seen`, `stale_vaults`) are
`BTreeMap<Uuid, Tagged<T>>` (state/local.rs): `tag` (hex of `local_state_tag`, Debug redacted)
and `epoch` (key epoch) come together or the entry drops (serde `try_from = RawTagged`);
content `#[serde(flatten)]`. No timestamps (owner removed `seen_at` and the 90-day takeover).

Rules: `claim()` = Mine / Adopt (untagged) / Reclaim (password unlock, same open session's
previous `AppState.local` tag, epoch not lower) / Foreign. `claim_local` runs after every
unlock path before remember_kdf/unlocked_from; writes settings only on an owner change.
Foreign session: `write_owner()` None (writes nothing), fallback `<unsaved>/other`, main
window shows the foreign strip (`foreign_strip()`, rollback wording if stored epoch > session
epoch). Only way out besides own rotation (`rekey_local`) and in-session reclaim: "Use this
vault on this Mac" = `request_use_this_vault` -> Settings Security form
`SecurityForm::UseThisVault` (danger confirm if rollback, then the shared PROMPTS password
prompt) -> `use_this_vault` via security_task -> `adopt_local_state`. security_task now runs
`done` BEFORE remember_kdf/record_save so the action's fresh entries get the KDF/anchor.

**Why:** security review 2026-11-28 L-39 + owner decision 2026-11-30 (rollback past a
rotation must not be silent).
**How to apply:** any new per-vault store must be a Tagged map, claimed in `claim_local`,
cleared in `adopt_local_state`, written via `local::put(map, id, owner, v)` with
`write_owner()`.

Gotchas: tests inserting entries while unlocked use `Tagged::new(s.local_session().unwrap(),
..)`; a synthetic foreign entry = `Tagged::new(LocalSession{tag: LocalTag([0x5a;32]), epoch},
..)`. Impostor recipe: copy vault.bin, `change_password_and_rotate` via SyncedVault::edit
(rotation also upgrades sub-4 files to 4, so for a sub-4 "impostor" swap roles). Strip links
track MainScreen.foreign_focus handles; gpui-component Button activates on KeyDown+KeyUp
(simulate_keystrokes("space") did not click it). vault-sync `edit` marks dirty even when the
closure returns Err. Name clash: rotation.rs `old` is the password.
