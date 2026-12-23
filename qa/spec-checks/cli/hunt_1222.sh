#!/usr/bin/env bash
# Bug hunt 2026-12-22: black-box CLI checks at format 5 and for the CLI parts of the commits since
# the 2026-12-07 hunt (tag limit, --set-env warning, non-UTF-8 variables). Written from specs/00
# (Phase 1 CLI paragraph), 01 §1 and §9, 03 §6 before reading the source.
# Usage: qa/spec-checks/cli/hunt_1222.sh   (after `cargo build -p vault-cli`)
# A passing line shows the behaviour on these inputs only.
set -u
export VAULT_CLI_SKIP_QUARANTINE_MARK=1
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
V="$ROOT/target/debug/vault"
FX="$ROOT/crates/vault-core/tests/fixtures"
TMPROOT="$ROOT/qa/spec-checks/tmp"
mkdir -p "$TMPROOT"
T="$(mktemp -d "$TMPROOT/h1222-XXXXXX")"
trap 'rm -rf "$T"' EXIT
export VAULT_BACKUPS_DIR="$T/bkroot"
export VAULT_DEV_KDF=1
export VAULT_DEVICE_ID="11111111-2222-4333-8444-555555555555"
export FPW="correct horse battery staple"
unset VAULT_FILE
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $1"; shift; for l in "$@"; do echo "     $l"; done; }
fv()  { xxd -s 4 -l 2 -p "$1"; }                       # format_version as 4 hex digits
pk()  { mkdir -p "$1/attachments"; chmod 700 "$1"; cp "$FX/$2" "$1/vault.bin"; }   # package from fixture
vf()  { "$V" --vault "$1" --password-env FPW "${@:2}"; }
sum() { shasum "$1" | cut -d' ' -f1; }

# ---- k01 01 §1: "new vaults are written as 5 since 2026-12-19" ---------------------------------
vf "$T/n.vault" init >"$T/o" 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(fv "$T/n.vault/vault.bin")" = "0005" ] && ok "k01 init writes version 5" || bad "k01 init" "rc=$rc v=$(fv "$T/n.vault/vault.bin" 2>/dev/null) $(head -2 "$T/o")"

# ---- k02 00 Phase 1: "`add` and `edit` refuse a tag longer than 256 bytes (`tag is longer than 256
# bytes`) before any change" ------------------------------------------------------------------
T256=$(printf 'a%.0s' $(seq 1 256)); T257=$(printf 'b%.0s' $(seq 1 257))
b0=$(sum "$T/n.vault/vault.bin")
vf "$T/n.vault" add --title Long --tag "$T257" >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && grep -q "tag is longer than 256 bytes" "$T/o" && [ "$(sum "$T/n.vault/vault.bin")" = "$b0" ]; then ok "k02a add --tag of 257 bytes refused, file unchanged"; else bad "k02a add 257-byte tag" "rc=$rc $(tail -1 "$T/o")"; fi
vf "$T/n.vault" add --title Long --tag "$T256" >"$T/o" 2>&1 && ok "k02b add --tag of 256 bytes accepted" || bad "k02b add 256-byte tag" "$(tail -1 "$T/o")"
b0=$(sum "$T/n.vault/vault.bin")
vf "$T/n.vault" edit Long --tag "$T257" --title Renamed >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && grep -q "tag is longer than 256 bytes" "$T/o" && [ "$(sum "$T/n.vault/vault.bin")" = "$b0" ]; then ok "k02c edit --tag of 257 bytes refused before the title change"; else bad "k02c edit 257-byte tag" "rc=$rc $(tail -1 "$T/o")"; fi
# multi-byte: 128 two-byte characters = 256 bytes accepted, one more refused (bytes, not chars)
U128=$(printf 'é%.0s' $(seq 1 128)); U129=$(printf 'é%.0s' $(seq 1 129))
vf "$T/n.vault" edit Long --tag "$U128" >"$T/o" 2>&1 && ok "k02d 256-byte UTF-8 tag (128 chars) accepted" || bad "k02d 128 x é" "$(tail -1 "$T/o")"
vf "$T/n.vault" edit Long --tag "$U129" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "tag is longer than 256 bytes" "$T/o" && ok "k02e 258-byte UTF-8 tag (129 chars) refused" || bad "k02e 129 x é" "rc=$rc $(tail -1 "$T/o")"

# ---- k03 00 Phase 1 `--set-env`: "a `--set-env` into an existing or declared field that is not a
# password field is carried out and prints `warning: field "<name>" is not a password field; its
# value will be shown` on stderr after the save"; "a new field it names is created as a password
# field"; "a `--set` and a `--set-env` naming one field in one command are refused before any
# change"; "a variable whose value is not valid UTF-8 is refused by name, for `--set-env` and
# `--password-env`" -----------------------------------------------------------------------------
vf "$T/n.vault" add --title Env --username visible-user >"$T/o" 2>&1
export SECRETV="env-secret-value-1"
vf "$T/n.vault" edit Env --set-env username=SECRETV >"$T/o.out" 2>"$T/o.err"; rc=$?
if [ $rc -eq 0 ] && grep -qF 'warning: field "username" is not a password field; its value will be shown' "$T/o.err" && ! grep -q "env-secret-value-1" "$T/o.err" "$T/o.out"; then ok "k03a --set-env into a text field: done, warning on stderr, value not echoed"; else bad "k03a --set-env warning" "rc=$rc err=$(head -2 "$T/o.err")"; fi
vf "$T/n.vault" get Env >"$T/o" 2>&1
grep -q "env-secret-value-1" "$T/o" && ok "k03b the text field now shows the value (as warned)" || bad "k03b value set" "$(cat "$T/o" | head -5)"
vf "$T/n.vault" edit Env --set-env pin2=SECRETV >"$T/o.out" 2>"$T/o.err"; rc=$?
vf "$T/n.vault" get Env >"$T/o" 2>&1
if [ $rc -eq 0 ] && ! grep -q "not a password field" "$T/o.err" && ! grep -q "env-secret-value-1.*pin2\|pin2.*env-secret-value-1" "$T/o"; then ok "k03c --set-env of a new name makes a masked password field, no warning"; else bad "k03c new field via --set-env" "rc=$rc $(head -2 "$T/o.err") / $(grep pin2 "$T/o")"; fi
b0=$(sum "$T/n.vault/vault.bin")
vf "$T/n.vault" edit Env --set username=plain --set-env username=SECRETV --title Changed >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ "$(sum "$T/n.vault/vault.bin")" = "$b0" ]; then ok "k03d --set and --set-env on one field refused before any change"; else bad "k03d --set + --set-env" "rc=$rc $(tail -1 "$T/o")"; fi
export BADUTF=$'\xff\xfe-not-utf8'
b0=$(sum "$T/n.vault/vault.bin")
vf "$T/n.vault" edit Env --set-env password=BADUTF >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && grep -q "BADUTF" "$T/o" && [ "$(sum "$T/n.vault/vault.bin")" = "$b0" ]; then ok "k03e non-UTF-8 --set-env refused by name, file unchanged"; else bad "k03e non-UTF-8 --set-env" "rc=$rc $(tail -1 "$T/o")"; fi
"$V" --vault "$T/n.vault" --password-env BADUTF list >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && grep -q "BADUTF" "$T/o" && ! LC_ALL=C grep -q $'\xff' "$T/o"; then ok "k03f non-UTF-8 --password-env refused by name"; else bad "k03f non-UTF-8 --password-env" "rc=$rc $(tail -1 "$T/o")"; fi

# ---- k04 (`vault upgrade` and the upgrade hint on `v4-basic.vault`) removed 2026-12-23 (removal of
# formats 1 to 4, package 5c); its rules at 5 follow.
# ---- k04 at 5 (2026-12-23, removal of formats 1 to 4, package 4g): 01 §9 "A plain save keeps the
# file's version" on the committed `v5-basic.vault`: no hint, add and rm keep 5 ------------------
pk "$T/f5.vault" v5-basic.vault
b0=$(sum "$T/f5.vault/vault.bin")
vf "$T/f5.vault" list >"$T/o" 2>&1; rc=$?
if [ $rc -eq 0 ] && ! grep -q "upgrade available" "$T/o" && [ "$(sum "$T/f5.vault/vault.bin")" = "$b0" ]; then ok "k04a5 list on v5: no hint, file unchanged"; else bad "k04a5 list on v5" "rc=$rc $(head -2 "$T/o")"; fi
vf "$T/f5.vault" add --title AddedAt5 >"$T/o" 2>&1
[ "$(fv "$T/f5.vault/vault.bin")" = "0005" ] && vf "$T/f5.vault" list 2>/dev/null | grep -q AddedAt5 && ok "k04b5 add on v5 keeps 5" || bad "k04b5 add on v5" "v=$(fv "$T/f5.vault/vault.bin") $(tail -1 "$T/o")"
vf "$T/f5.vault" rm AddedAt5 >"$T/o" 2>&1
[ "$(fv "$T/f5.vault/vault.bin")" = "0005" ] && ok "k04c5 rm on v5 keeps 5" || bad "k04c5 rm on v5" "v=$(fv "$T/f5.vault/vault.bin")"

# ---- k05 (copies at 4 into a primary at 5 and the reverse) and k06 (an attachment across `vault
# upgrade`) removed 2026-12-23 (removal of formats 1 to 4, package 5c).

# ---- k07 informational: what `get --reveal` shows of password history at 5 (05 "Not offered by the
# CLI" is ambiguous about history) --------------------------------------------------------------
export NP1="hist-one-1"; export NP2="hist-two-2"
vf "$T/n.vault" add --title Hist --password-field >"$T/o" 2>&1 <<<"" ; VAULT_ITEM_PASSWORD=hist-zero-0 vf "$T/n.vault" add --title Hist2 --password-field >"$T/o" 2>&1
vf "$T/n.vault" edit Hist2 --set-env password=NP1 >"$T/o" 2>&1
vf "$T/n.vault" edit Hist2 --set-env password=NP2 >"$T/o" 2>&1
vf "$T/n.vault" get Hist2 --reveal >"$T/o" 2>&1
echo "INFO k07 get --reveal shows old values: $(grep -c -e hist-zero-0 -e hist-one-1 "$T/o") line(s)"

echo
echo "hunt_1222 CLI checks: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
