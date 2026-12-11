#!/usr/bin/env bash
# Rebuilds fuzz/corpus/ (gitignored) from the committed fixtures and the committed seeds/.
# Idempotent. The seeder also rewrites seeds/ (deterministic: no diff when nothing changed).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fixtures="$here/../crates/vault-core/tests/fixtures"
corpus="$here/corpus"
seeds="$here/seeds"
targets="vault_parse vault_unlock_key vault_unlock_password merge_pair inner_payload import_1pux import_1pux_json import_csv totp_uri attachment_blob export_csv_roundtrip"
for t in $targets; do mkdir -p "$corpus/$t"; done
# The vault fixtures are also kept as committed seeds (encrypted, no plaintext).
mkdir -p "$seeds/vault_parse"
cp "$fixtures"/*.vault "$seeds/vault_parse/"
cd "$here"
cargo +nightly run --quiet --release --bin seed -- "$fixtures" "$corpus" "$seeds"
cp "$seeds/vault_parse"/*.vault "$corpus/vault_parse/"
for t in vault_unlock_key vault_unlock_password merge_pair import_1pux_json import_csv totp_uri attachment_blob export_csv_roundtrip; do
  cp "$seeds/$t"/* "$corpus/$t/"
done
for t in $targets; do
  echo "$t: $(ls "$corpus/$t" | wc -l | tr -d ' ') seeds"
done
