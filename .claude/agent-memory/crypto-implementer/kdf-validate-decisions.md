---
name: kdf-validate-decisions
description: Security review 2026-11-28 I-26 (2026-11-29) — KdfParams::validate also requires m_cost >= 8 x p_cost (argon2 0.5.3 Params::new), so parse/create refuse exactly what derivation would; what the argon2 crate checks and which test pins the equivalence
metadata:
  type: project
---

`KdfParams::validate` (01 §2 acceptance range) = every cost non-zero, `m_cost <= 1 GiB`,
`t_cost <= 16`, `p_cost <= 64`, **and `m_cost_kib >= 8 * p_cost`**
(`kdf::MIN_M_COST_KIB_PER_LANE = 8`). Error text for the new rule: `Malformed("kdf.m_cost: less
than 8 KiB per p_cost lane")` (contains `m_cost`, like the range message).

**Why:** a header with `m_cost < 8 * p_cost` passed the parser and was refused only at unlock by
the argon2 crate, while 01 §2 says every out-of-range parameter is `Malformed` at parse, before
any Argon2 run.

**What `argon2::Params::new` requires in the pinned 0.5.3** (read from the crate source, not
recalled): `m_cost >= 8` (`2 * SYNC_POINTS`), `m_cost >= p_cost * 8`, `t_cost >= 1`,
`1 <= p_cost <= 0xFFFFFF`, `output_len` in `4..=0xFFFFFFFF`. Only the per-lane rule was not
already implied by our ranges (the absolute 8 KiB follows from it with `p >= 1`). Output length
(32) and salt length (32, crate minimum 8) are constants of this crate, not parameters, so they
add no rule. At derivation time the crate additionally checks only output/salt/password length.

**How to apply:** the parser needed no change (it already calls `validate`), nor did
`derive_kek` (validates first; its `Params::new` error arm is now unreachable but stays).
`create` still panics on invalid params; `change_password*` return `Malformed`. On an argon2
version bump re-read `Params::new`: `tests/kdf.rs::validate_ok_implies_argon2_accepts_on_every_boundary`
and `..._sampled` (4000 proptest cases, no derivation) assert `validate Ok == in ranges &&
Params::new Ok` and will catch drift in either direction. `tests/tamper.rs` used to pin
"`m_cost = 1` parses, fails at unlock"; it now pins `Malformed` at parse. The doc comments of
`derive_kek`, `create` (`# Panics`, and its `expect` text) and `change_password` no longer say
"or rejected by Argon2" (fixed the same day): after `validate` the only thing the derivation
can still refuse is a password longer than `u32::MAX` bytes.
