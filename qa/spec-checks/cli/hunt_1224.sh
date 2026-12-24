#!/usr/bin/env bash
# Bug hunt 2026-12-24: black-box CLI checks written from specs/00 "CLI rules", 01 §1, 02 "Import limits",
# 03 §3 "An older main file" and §6 before reading the source. Never touches a real vault: every vault
# lives under qa/spec-checks/tmp, and VAULT_BACKUPS_DIR points there too.
# Usage: qa/spec-checks/cli/hunt_1224.sh   (after `cargo build -p vault-cli`)
# A passing line shows the behaviour on these inputs only.
set -u
export VAULT_CLI_SKIP_QUARANTINE_MARK=1
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
V="$ROOT/target/debug/vault"
TMPROOT="$ROOT/qa/spec-checks/tmp"
mkdir -p "$TMPROOT"
T="$(mktemp -d "$TMPROOT/h1224-XXXXXX")"
trap 'rm -rf "$T"' EXIT
export VAULT_BACKUPS_DIR="$T/bkroot"
export VAULT_DEV_KDF=1
export VAULT_DEVICE_ID="11111111-2222-4333-8444-555555555555"
export QPW="hunt 1224 master password"
unset VAULT_FILE
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $1"; shift; for l in "$@"; do echo "     $l"; done; }
vf()  { "$V" --vault "$1" --password-env QPW "${@:2}" </dev/null; }
vn()  { "$V" --vault "$1" "${@:2}" </dev/null; }          # no password source at all
sum() { shasum "$1" | cut -d' ' -f1; }
relabel() { printf "$(printf '\\x%02x\\x%02x' $(( $2 >> 8 )) $(( $2 & 255 )))" | dd of="$1" bs=1 seek=4 conv=notrunc 2>/dev/null; }
# run with a hard limit (no coreutils `timeout` on macOS)
lim() { perl -e 'alarm shift; exec @ARGV' "$@"; }

vf "$T/a.vault" init --kdf-test-params --allow-weak >"$T/o" 2>&1 || { echo "setup init failed: $(cat "$T/o")"; exit 1; }
vf "$T/a.vault" add --title Mine --template note >"$T/o" 2>&1
cp "$T/a.vault/vault.bin" "$T/good.bin"

# ---- l01 00 "Format label first": "a file labelled with a previous or a newer format version is refused
# with the same text as after a password, and no password is asked for." stdin is /dev/null and no
# --password-env: if the CLI asked first it would fail on the password, not on the label. -----------------
for lab in 1 3 4 6 65535; do
  cp "$T/good.bin" "$T/a.vault/vault.bin"; relabel "$T/a.vault/vault.bin" $lab; b0=$(sum "$T/a.vault/vault.bin")
  lim 20 "$V" --vault "$T/a.vault" list </dev/null >"$T/o1" 2>"$T/e1"; r1=$?
  lim 20 "$V" --vault "$T/a.vault" --password-env QPW list </dev/null >"$T/o2" 2>"$T/e2"; r2=$?
  if [ $lab -le 4 ]; then
    want="this vault uses format version $lab, which is no longer supported (this build reads version 5)"
    if [ $r1 -eq 1 ] && grep -qF "$want" "$T/e1" && cmp -s "$T/e1" "$T/e2" && [ $r2 -eq 1 ] && [ "$(sum "$T/a.vault/vault.bin")" = "$b0" ]; then ok "l01 label $lab: refused before the password, same text, exit 1, unchanged"; else bad "l01 label $lab" "no-pw rc=$r1 '$(head -1 "$T/e1")'" "pw rc=$r2 '$(head -1 "$T/e2")'"; fi
  else
    if [ $r1 -ne 0 ] && cmp -s "$T/e1" "$T/e2" && [ $r1 -eq $r2 ] && [ "$(sum "$T/a.vault/vault.bin")" = "$b0" ]; then ok "l01 label $lab (newer): same text with and without a password ($(head -1 "$T/e1" | cut -c1-80))"; else bad "l01 label $lab (newer)" "no-pw rc=$r1 '$(head -1 "$T/e1")'" "pw rc=$r2 '$(head -1 "$T/e2")'"; fi
  fi
done
# label 0 is damage, not a version (01 §9): informational only
cp "$T/good.bin" "$T/a.vault/vault.bin"; relabel "$T/a.vault/vault.bin" 0
lim 20 "$V" --vault "$T/a.vault" list </dev/null >"$T/o1" 2>"$T/e1"; r1=$?
echo "INFO l01 label 0 without a password: rc=$r1 '$(head -1 "$T/e1" | sed "s|$T|<tmp>|g")'"
cp "$T/good.bin" "$T/a.vault/vault.bin"

# ---- l02 03 §3 "Fresh open ... `vault.bin` is left as it is (the empty `.lock` ... may appear)": a
# sync, an add and an import over a label-4 file write nothing into the package but `.lock` ------------
cp "$T/good.bin" "$T/a.vault/vault.bin"; relabel "$T/a.vault/vault.bin" 4
printf 'title,username,password,url,notes,totp\nx,u,p,,,\n' >"$T/in.csv"
before=$(ls -A "$T/a.vault" | grep -v '^\.lock$' | sort | tr '\n' ' ')
for c in "sync" "add --title N" "import --format csv --in $T/in.csv" "sync --accept-key"; do vf "$T/a.vault" $c >/dev/null 2>&1; done
after=$(ls -A "$T/a.vault" | grep -v '^\.lock$' | sort | tr '\n' ' ')
[ "$before" = "$after" ] && ok "l02 commands over a label-4 file leave the package as it was" || bad "l02 package changed" "before: $before" "after: $after"
cp "$T/good.bin" "$T/a.vault/vault.bin"

# ---- l03 00 "Item arguments": "An item argument that parses as a full UUID is only ever an id: ... an
# unknown one the not-found error, never a title lookup." An item TITLED with a UUID string. -------------
U="0b9d3c2e-6f1a-4c55-9a77-1e2d3c4b5a69"
vf "$T/a.vault" add --title "$U" --template note >"$T/o" 2>&1
vf "$T/a.vault" get "$U" >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && ! grep -q "Title.*$U\|^$U" "$T/o"; then ok "l03 a UUID-shaped argument is not looked up as a title"; else bad "l03 UUID argument matched a title" "rc=$rc $(head -2 "$T/o")"; fi
ID=$(vf "$T/a.vault" get Mine 2>/dev/null | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
if [ -n "$ID" ]; then
  vf "$T/a.vault" rm "$ID" >/dev/null 2>&1
  vf "$T/a.vault" get "$ID" >"$T/o" 2>&1; rc=$?
  [ $rc -ne 0 ] && grep -q "item $ID is deleted" "$T/o" && ok "l03b a deleted item's full id gives 'item <uuid> is deleted'" || bad "l03b deleted id" "rc=$rc $(head -1 "$T/o")"
else
  echo "INFO l03b skipped: \`get\` prints no item id ($(vf "$T/a.vault" get Mine 2>&1 | grep -v below | head -2 | tr '\n' ' '))"
fi

# ---- l04 02 "Import limits": "A CSV record, header row included, may hold at most 1 000 columns"; "a CSV
# row has more than 1000 columns"; "never file content". 1001 columns refused, file unchanged. ---------
b0=$(sum "$T/a.vault/vault.bin")
{ printf 'title'; for k in $(seq 1 1000); do printf ',c%d' $k; done; printf '\nSECRETCELL'; for k in $(seq 1 1000); do printf ',x'; done; printf '\n'; } >"$T/wide.csv"
vf "$T/a.vault" import --format csv --in "$T/wide.csv" >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && grep -q "more than 1000 columns" "$T/o" && ! grep -q SECRETCELL "$T/o" && [ "$(sum "$T/a.vault/vault.bin")" = "$b0" ]; then ok "l04 1001-column CSV refused by name of the limit, no content, file unchanged"; else bad "l04 wide CSV" "rc=$rc $(head -2 "$T/o")"; fi
{ printf 'title,username,password,url,notes,totp'; for k in $(seq 1 994); do printf ',c%d' $k; done; printf '\nWideOK,,,,,'; for k in $(seq 1 994); do printf ',x'; done; printf '\n'; } >"$T/wide2.csv"
vf "$T/a.vault" import --format csv --in "$T/wide2.csv" >"$T/o" 2>&1; rc=$?
[ $rc -eq 0 ] && vf "$T/a.vault" list 2>/dev/null | grep -q WideOK && ok "l04b 1000-column CSV accepted" || bad "l04b 1000 columns" "rc=$rc $(head -2 "$T/o")"

# ---- l05 02 "CSV cells": "`export_csv` prefixes a `'` to any cell starting with `=`, `+`, `-`, `@`, tab or
# carriage return"; "Password and TOTP cells are never guarded"; round trip through import. ---------------
printf 'title,username,password,url,notes,totp\n=HYPERLINK(1),@user,=pw-secret,,+note,\n' >"$T/f.csv"
vf "$T/a.vault" import --format csv --in "$T/f.csv" >"$T/o" 2>&1
vf "$T/a.vault" export --yes --out "$T/x.csv" >"$T/o" 2>&1; rc=$?
if [ $rc -eq 0 ] && grep -q "^'=HYPERLINK(1),'@user,=pw-secret,,'+note" "$T/x.csv"; then ok "l05 export guards title, username and notes, not the password"; else bad "l05 export guard" "rc=$rc $(grep -i hyperlink "$T/x.csv" | sed 's/pw-secret/<pw>/')"; fi
vf "$T/b.vault" init --kdf-test-params --allow-weak >/dev/null 2>&1
vf "$T/b.vault" import --format csv --in "$T/x.csv" >/dev/null 2>&1
vf "$T/b.vault" get "=HYPERLINK(1)" >"$T/o" 2>&1 && grep -q "@user" "$T/o" && ok "l05b the export re-imports to the original cells" || bad "l05b round trip" "$(head -3 "$T/o")"
rm -f "$T/x.csv"

# ---- l06 00 `sync`: "saves only if something changed": a sync with nothing to do leaves vault.bin alone --
b0=$(sum "$T/a.vault/vault.bin"); i0=$(stat -f %i "$T/a.vault/vault.bin")
vf "$T/a.vault" sync >"$T/o" 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(sum "$T/a.vault/vault.bin")" = "$b0" ] && [ "$(stat -f %i "$T/a.vault/vault.bin")" = "$i0" ] && ok "l06 an idle sync converges and writes nothing" || bad "l06 idle sync" "rc=$rc $(head -2 "$T/o")"

# ---- l07 03 §6 step 1 / §9: "Drop a `*.vault` with a different `vault_id` → `ForeignVault`, untouched";
# also as an in-package `vault 2.bin` (a Generic candidate whose header vault_id differs). ------------------
QPW="another password entirely 1224" "$V" --vault "$T/c.vault" --password-env QPW init --kdf-test-params --allow-weak >/dev/null 2>&1
cp "$T/c.vault/vault.bin" "$T/foreign.bin"
cp "$T/foreign.bin" "$T/a.vault/vault 2.bin"
b0=$(sum "$T/a.vault/vault.bin")
vf "$T/a.vault" sync >"$T/o" 2>&1; rc=$?
if cmp -s "$T/foreign.bin" "$T/a.vault/vault 2.bin" && [ "$(sum "$T/a.vault/vault.bin")" = "$b0" ]; then ok "l07 a foreign-vault copy is left alone (rc=$rc: $(grep -v below "$T/o" | head -1 | sed "s|$T|<tmp>|g" | cut -c1-80))"; else bad "l07 foreign copy" "rc=$rc $(sed "s|$T|<tmp>|g" "$T/o" | head -2 | tr '\n' ' ')"; fi
rm -f "$T/a.vault/vault 2.bin"

# ---- l08 00 "Concurrent edits" / 03 §2 lock: three syncs and four edits of different items at once -------
for k in 1 2 3 4; do vf "$T/a.vault" add --title "P$k" --template note >/dev/null 2>&1; done
pids=""
for k in 1 2 3 4; do vf "$T/a.vault" edit "P$k" --tag "t$k" >"$T/e$k" 2>&1 & pids="$pids $!"; done
for k in 1 2 3; do vf "$T/a.vault" sync >"$T/s$k" 2>&1 & pids="$pids $!"; done
okc=0; for p in $pids; do wait $p && okc=$((okc+1)); done
lost=""; for k in 1 2 3 4; do vf "$T/a.vault" get "P$k" 2>/dev/null | grep -q "t$k" || lost="$lost P$k"; done
[ -z "$lost" ] && [ $okc -eq 7 ] && ok "l08 concurrent edits of four items and three syncs: all succeed, nothing lost" || bad "l08 concurrent" "exited ok: $okc/7 lost:$lost $(cat "$T"/e* "$T"/s* | grep -v '^$' | head -3 | tr '\n' ' ')"

echo
echo "hunt_1224 CLI checks: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
