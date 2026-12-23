#!/usr/bin/env bash
# Black-box CLI checks against target/debug/vault (README "CLI quick example", 02/03 specs).
# Usage: qa/spec-checks/cli/run_all.sh   (after `cargo build -p vault-cli`)
set -u
export VAULT_CLI_SKIP_QUARANTINE_MARK=1  # the debug binary skips the macOS quarantine mark; the mark writes a row into the user's LaunchServices database (04 §4c)
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
V="$ROOT/target/debug/vault"
TMPROOT="$ROOT/qa/spec-checks/tmp"
mkdir -p "$TMPROOT"
T="$(mktemp -d "$TMPROOT/cli-XXXXXX")"
trap 'rm -rf "$T"' EXIT
export MPW="tidy-Walrus-orbit-Velvet-42"
export VAULT_FILE="$T/main.vault"
# Backups root (2026-12-01): the CLI reads VAULT_BACKUPS_DIR; never the user's real folder. `bkd` is the
# folder of the one vault that has written to the current root (`<root>/<vault id>`).
export VAULT_BACKUPS_DIR="$T/bkroot"
bkd() { ls -d "$VAULT_BACKUPS_DIR"/*/ 2>/dev/null | head -1 | sed 's:/$::'; }
# `init --kdf-test-params` is gated behind this since security review 2026-11-26 L-20.
export VAULT_DEV_KDF=1
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "PASS $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL $1"; shift; for l in "$@"; do echo "     $l"; done; }
v()    { "$V" --password-env MPW "$@"; }
mode() { stat -f %Lp "$1"; }

# ---- init -------------------------------------------------------------------------------
# README: "`init` refuses a master password under 50 bits unless `--allow-weak` is given."
WEAK=password1 "$V" --vault "$T/weak.vault" --password-env WEAK init --kdf-test-params >"$T/o" 2>&1
rc=$?
if [ $rc -ne 0 ] && [ ! -e "$T/weak.vault/vault.bin" ]; then ok "init refuses weak master password"; else bad "init refuses weak master password" "rc=$rc $(cat "$T/o")"; fi
WEAK=password1 "$V" --vault "$T/weak.vault" --password-env WEAK init --kdf-test-params --allow-weak >"$T/o" 2>&1 \
  && ok "init --allow-weak accepts weak password" || bad "init --allow-weak" "$(cat "$T/o")"

v init --kdf-test-params >"$T/o" 2>&1 && ok "init strong password" || bad "init strong password" "$(cat "$T/o")"
# 03 §1: <name>.vault is a package directory containing vault.bin; §2 mode 0600
if [ -d "$VAULT_FILE" ] && [ -f "$VAULT_FILE/vault.bin" ]; then ok "init creates package dir with vault.bin"; else bad "init package layout" "$(ls -la "$T")"; fi
[ "$(mode "$VAULT_FILE/vault.bin")" = "600" ] && ok "vault.bin mode 0600" || bad "vault.bin mode 0600" "mode=$(mode "$VAULT_FILE/vault.bin")"
# init must not clobber an existing vault
before=$(shasum "$VAULT_FILE/vault.bin")
OTHER="another-Strong-passphrase-77" "$V" --password-env OTHER init --kdf-test-params >"$T/o" 2>&1
rc=$?
after=$(shasum "$VAULT_FILE/vault.bin")
if [ $rc -ne 0 ] && [ "$before" = "$after" ]; then ok "init refuses to overwrite an existing vault"; else bad "init refuses to overwrite an existing vault" "rc=$rc $(cat "$T/o")"; fi

# ---- add / get / list -------------------------------------------------------------------
export VAULT_ITEM_PASSWORD="item-Pa55-secret"
export VAULT_ITEM_TOTP="otpauth://totp/GitHub:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub"
v add --template login --title GitHub --username me --password-field --totp-field --url https://github.com --tag work >"$T/o" 2>&1 \
  && ok "add login with --password-field --totp-field" || bad "add login" "$(cat "$T/o")"
v add --template note --title "Secret note" --notes "line1" >"$T/o" 2>&1 && ok "add note" || bad "add note" "$(cat "$T/o")"
v get GitHub >"$T/o" 2>&1
if grep -q "me" "$T/o" && ! grep -q "$VAULT_ITEM_PASSWORD" "$T/o"; then ok "get without --reveal hides password"; else bad "get hides password" "$(cat "$T/o")"; fi
v get GitHub --reveal >"$T/o" 2>&1
grep -q "$VAULT_ITEM_PASSWORD" "$T/o" && ok "get --reveal shows password" || bad "get --reveal" "$(cat "$T/o")"
grep -q "GEZDGNBV" "$T/o" && echo "INFO get --reveal prints the TOTP secret URI" || true
v list >"$T/o" 2>&1
grep -q GitHub "$T/o" && grep -q "Secret note" "$T/o" && ok "list shows both items" || bad "list" "$(cat "$T/o")"
# 05 §2.3 templates add one tag (#login, #note)
v list --tag login >"$T/o" 2>&1
if grep -q GitHub "$T/o" && ! grep -q "Secret note" "$T/o"; then ok "template login adds tag login"; else bad "template tag login" "$(cat "$T/o")"; fi
v list --tag note >"$T/o" 2>&1
grep -q "Secret note" "$T/o" && ok "template note adds tag note" || bad "template tag note" "$(cat "$T/o")"
v list --tag work >"$T/o" 2>&1
grep -q GitHub "$T/o" && ok "--tag on add" || bad "--tag on add" "$(cat "$T/o")"

# ---- totp vs independent computation ------------------------------------------------------
code=$(v totp GitHub 2>/dev/null | tr -dc '0-9' | head -c 6)
exp=$(python3 -I -c '
import hmac,hashlib,struct,time,base64
k=base64.b32decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
c=int(time.time())//30
h=hmac.new(k,struct.pack(">Q",c),hashlib.sha1).digest()
o=h[-1]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))')
exp2=$(python3 -I -c '
import hmac,hashlib,struct,time,base64
k=base64.b32decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
c=int(time.time())//30-1
h=hmac.new(k,struct.pack(">Q",c),hashlib.sha1).digest()
o=h[-1]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))')
if [ "$code" = "$exp" ] || [ "$code" = "$exp2" ]; then ok "totp matches independent HMAC-SHA1"; else bad "totp" "cli=$code expected=$exp"; fi

# ---- wrong password / missing env ---------------------------------------------------------
WRONGPW="not-the-Right-one-99" "$V" --password-env WRONGPW list >"$T/o" 2>&1
rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ] && ! grep -q "not-the-Right-one-99" "$T/o"; then ok "wrong password: clean error, no echo"; else bad "wrong password" "rc=$rc $(cat "$T/o")"; fi
"$V" --password-env NO_SUCH_VAR_XYZ list >"$T/o" 2>&1
rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "missing password env var: clean error" || bad "missing env var" "rc=$rc $(cat "$T/o")"
"$V" --password-env MPW --vault "$T/nope.vault" list >"$T/o" 2>&1
rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ] && [ ! -e "$T/nope.vault" ]; then ok "nonexistent vault: clean error, nothing created"; else bad "nonexistent vault" "rc=$rc $(cat "$T/o")"; fi
echo "plain file" >"$T/plain.vault"
"$V" --password-env MPW --vault "$T/plain.vault" list >"$T/o" 2>&1
rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "plain file instead of package: clean error" || bad "plain file path" "rc=$rc $(cat "$T/o")"

# ---- gen ----------------------------------------------------------------------------------
p=$("$V" gen 2>/dev/null | tail -1)
[ ${#p} -eq 20 ] && ok "gen default length 20" || bad "gen default length" "got '${#p}'"
p=$("$V" gen --length 4 2>/dev/null | tail -1)
if [[ "$p" =~ [a-z] && "$p" =~ [A-Z] && "$p" =~ [0-9] && "$p" =~ [^a-zA-Z0-9] ]]; then ok "gen --length 4 has every class (02 guarantee 10)"; else bad "gen length 4 classes" "$p"; fi
p=$("$V" gen --no-symbols --no-digits --no-upper --length 30 2>/dev/null | tail -1)
[[ "$p" =~ ^[a-z]{30}$ ]] && ok "gen class switches" || bad "gen class switches" "$p"
p=$("$V" gen --passphrase --words 5 2>/dev/null | tail -1)
n=$(echo "$p" | awk -F- '{print NF}')
[ "$n" -ge 5 ] && ok "gen --passphrase --words 5" || bad "gen passphrase" "$p"
"$V" gen --length 0 >"$T/o" 2>&1; rc=$?
[ $rc -ne 101 ] && ok "gen --length 0 no panic" || bad "gen --length 0 panics" "$(cat "$T/o")"

# ---- rm -----------------------------------------------------------------------------------
v add --title Temp --username t >/dev/null 2>&1
v rm Temp >"$T/o" 2>&1 && ok "rm" || bad "rm" "$(cat "$T/o")"
v list >"$T/o" 2>&1
! grep -q "^.*Temp" "$T/o" && ok "rm hides item from list" || bad "rm list" "$(cat "$T/o")"
v get Temp >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "get removed item fails cleanly" || bad "get removed item" "rc=$rc $(cat "$T/o")"

# ---- duplicate titles ---------------------------------------------------------------------
v add --title Dup --username one >/dev/null 2>&1
v add --title Dup --username two >/dev/null 2>&1
v rm Dup >"$T/o" 2>&1; rc=$?
v list >"$T/o2" 2>&1
cnt=$(grep -c "Dup" "$T/o2")
if [ $rc -ne 0 ] && [ "$cnt" = "2" ]; then ok "rm with ambiguous title refuses"; else echo "INFO rm ambiguous title: rc=$rc remaining=$cnt $(head -2 "$T/o")"; fi

# ---- export -------------------------------------------------------------------------------
v export --out "$T/e.csv" >"$T/o" 2>&1 </dev/null; rc=$?
if [ $rc -ne 0 ] && [ ! -e "$T/e.csv" ]; then ok "export without --yes refuses (non-interactive)"; else echo "INFO export without --yes: rc=$rc"; rm -f "$T/e.csv"; fi
v export --out "$T/e.csv" --yes >"$T/o" 2>&1 && ok "export --yes" || bad "export --yes" "$(cat "$T/o")"
[ -f "$T/e.csv" ] && [ "$(mode "$T/e.csv")" = "600" ] && ok "export file mode 0600" || bad "export mode" "mode=$(mode "$T/e.csv" 2>/dev/null)"
grep -q "$VAULT_ITEM_PASSWORD" "$T/e.csv" && ok "export contains passwords" || bad "export content" "$(head -3 "$T/e.csv")"
echo keep >"$T/exists.csv"
v export --out "$T/exists.csv" --yes >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ "$(cat "$T/exists.csv")" = "keep" ] && ok "export refuses to overwrite without --force" || bad "export overwrite" "rc=$rc"
ln -s "$T/target-of-link" "$T/link.csv"
v export --out "$T/link.csv" --yes --force >"$T/o" 2>&1; rc=$?
# Not counted as a failure: --force is an explicit overwrite of a user-chosen path; the result is 0600.
if [ -e "$T/target-of-link" ]; then echo "INFO export --force writes through a symlink at --out (target mode $(mode "$T/target-of-link"))"; else ok "export --force does not follow symlink"; fi

# ---- import csv ---------------------------------------------------------------------------
export VAULT_FILE="$T/imp.vault"
v init --kdf-test-params >/dev/null 2>&1
v import --format csv --in "$T/e.csv" >"$T/o" 2>&1 && ok "import --format csv of own export" || bad "import csv" "$(cat "$T/o")"
v get GitHub --reveal >"$T/o" 2>&1
grep -q "$VAULT_ITEM_PASSWORD" "$T/o" && ok "imported password intact" || bad "import content" "$(cat "$T/o")"
v import --format nope --in "$T/e.csv" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "import unknown format: clean error" || bad "import unknown format" "rc=$rc"

# ---- attachments --------------------------------------------------------------------------
export VAULT_FILE="$T/main.vault"
head -c 2500000 /dev/urandom >"$T/blob.bin"
v attach add GitHub "$T/blob.bin" >"$T/o" 2>&1 && ok "attach add" || bad "attach add" "$(cat "$T/o")"
v attach list GitHub >"$T/o" 2>&1
grep -q "blob.bin" "$T/o" && ok "attach list" || bad "attach list" "$(cat "$T/o")"
f=$(ls "$VAULT_FILE/attachments/" | head -1)
[[ "$f" =~ ^[0-9a-f]{32}\.bin$ ]] && ok "blob named <32 hex>.bin" || bad "blob name" "$f"
[ "$(mode "$VAULT_FILE/attachments/$f")" = "600" ] && ok "blob mode 0600" || bad "blob mode" "$(mode "$VAULT_FILE/attachments/$f")"
aid=$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' "$T/o" | head -1)
v attach get GitHub "${aid:-blob.bin}" "$T/out.bin" >"$T/o" 2>&1 || v attach get GitHub "${aid:-blob.bin}" --out "$T/out.bin" >"$T/o" 2>&1
if cmp -s "$T/blob.bin" "$T/out.bin"; then ok "attach get round trip"; else bad "attach get" "$(cat "$T/o")" "$("$V" attach get --help | head -5)"; fi
[ -f "$T/out.bin" ] && [ "$(mode "$T/out.bin")" = "600" ] && ok "attach get mode 0600" || bad "attach get mode" "$(mode "$T/out.bin" 2>/dev/null)"
echo keep >"$T/keep.bin"
v attach get GitHub "${aid:-blob.bin}" "$T/keep.bin" >"$T/o" 2>&1 || v attach get GitHub "${aid:-blob.bin}" --out "$T/keep.bin" >>"$T/o" 2>&1
[ "$(cat "$T/keep.bin")" = "keep" ] && ok "attach get refuses to overwrite" || bad "attach get overwrote an existing file"
head -c 100000001 /dev/zero >"$T/huge.bin" 2>/dev/null
v attach add GitHub "$T/huge.bin" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "attach add >100 MB refused" || bad "attach >100MB" "rc=$rc"
rm -f "$T/huge.bin"
v attach rm GitHub "${aid:-blob.bin}" >"$T/o" 2>&1 && ok "attach rm" || bad "attach rm" "$(cat "$T/o")"
v attach list GitHub >"$T/o" 2>&1
! grep -q "blob.bin" "$T/o" && ok "attach list after rm" || bad "attach list after rm" "$(cat "$T/o")"

# ---- concurrent writers (03 §2 V-02) -------------------------------------------------------
export VAULT_FILE="$T/cc.vault"
v init --kdf-test-params >/dev/null 2>&1
pids=()
for i in $(seq 1 12); do v add --title "cc$i" --username "u$i" >"$T/cc$i.log" 2>&1 & pids+=($!); done
fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
n=$(v list 2>/dev/null | grep -c "cc[0-9]")
if [ "$n" = "12" ] && [ "$fails" = "0" ]; then ok "12 concurrent adds: no lost items"; else bad "concurrent adds" "items=$n failed_procs=$fails" "$(cat "$T"/cc*.log | sort | uniq -c | head -5)"; fi
ls -a "$VAULT_FILE" | grep -q "tmp" && bad "tmp files left after concurrent writers" "$(ls -a "$VAULT_FILE")" || ok "no tmp left after concurrent writers"

# ---- corrupted vault ----------------------------------------------------------------------
cp "$VAULT_FILE/vault.bin" "$T/good.bin"
sz=$(stat -f %z "$T/good.bin")
for cut in 3 9 20 $((sz/2)) $((sz-1)); do
  head -c $cut "$T/good.bin" >"$VAULT_FILE/vault.bin"
  v list >"$T/o" 2>&1; rc=$?
  if [ $rc -eq 0 ] || [ $rc -eq 101 ]; then bad "truncated vault at $cut" "rc=$rc $(head -2 "$T/o")"; fi
  v add --title X >"$T/o" 2>&1; rc=$?
  cur=$(stat -f %z "$VAULT_FILE/vault.bin")
  if [ $rc -eq 0 ] || [ "$cur" != "$cut" ]; then bad "add on truncated vault at $cut wrote/overwrote" "rc=$rc size=$cur"; fi
done
ok "truncated vault: list/add fail cleanly, file untouched (unless reported above)"
cp "$T/good.bin" "$VAULT_FILE/vault.bin"

# ---- fixtures (the `vault upgrade` checks on `v1-basic.vault` that stood here were removed on 2026-12-23,
# removal of formats 1 to 4, package 5c)
FIX="$ROOT/crates/vault-core/tests/fixtures"
export FPW="correct horse battery staple"
fv() { xxd -s 4 -l 2 -p "$1"; }
# ---- 2026-12-23 (removal of formats 1 to 4, package 4g): the rules above that hold at 5, on the committed
# `v5-from-v1-basic.vault` (01 §9: "the three items of `v1-basic` with derived ids only"): it opens through
# the CLI, a save keeps it at 5 (01 §9 "A plain save keeps the file's version"), items
# are kept, and `get --ids` prints a derived (v5) field id of an item that came from version 1.
mkdir -p "$T/up5.vault"; cp "$FIX/v5-from-v1-basic.vault" "$T/up5.vault/vault.bin"; chmod 600 "$T/up5.vault/vault.bin"
[ "$(fv "$T/up5.vault/vault.bin")" = "0005" ] && ok "c5f-01 fixture v5-from-v1-basic is version 5" || bad "c5f-01 fixture version" "$(fv "$T/up5.vault/vault.bin")"
"$V" --vault "$T/up5.vault" --password-env FPW list >"$T/l5" 2>"$T/e"; rc=$?
n5=$(grep -c . "$T/l5")
if [ $rc -eq 0 ] && [ "$n5" -ge 3 ]; then ok "c5f-02 a version 5 file opens through the CLI ($n5 lines)"; else bad "c5f-02 list at 5" "rc=$rc $(head -3 "$T/l5")"; fi
"$V" --vault "$T/up5.vault" --password-env FPW add --title AfterV5 --username z >"$T/o" 2>&1
[ "$(fv "$T/up5.vault/vault.bin")" = "0005" ] && ok "c5f-03 a save keeps a version 5 file at 5" || bad "c5f-03 add changed version" "$(fv "$T/up5.vault/vault.bin")"
"$V" --vault "$T/up5.vault" --password-env FPW list >"$T/o2" 2>/dev/null
if grep -q AfterV5 "$T/o2" && [ "$(grep -c . "$T/o2")" -gt "$n5" ]; then ok "c5f-04 the added item and the fixture's items are listed"; else bad "c5f-04 items at 5" "$(cat "$T/o2")"; fi
first5=$(head -1 "$T/l5" | sed -E 's/^[[:space:]]*//; s/[[:space:]]{2,}.*$//')
"$V" --vault "$T/up5.vault" --password-env FPW get "$first5" --ids >"$T/o" 2>&1
grep -qE '[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-' "$T/o" && ok "c5f-05 get --ids prints a derived field id of an item from version 1" || bad "c5f-05 get --ids at 5" "$(head -5 "$T/o")"

# ---- secrets in error output / leaking ----------------------------------------------------
v get NoSuchItem >"$T/o" 2>&1
grep -q "$MPW" "$T/o" && bad "error output contains the master password" || ok "no master password in error output"

# =====================================================================================
# 2026-11-01 additions: `edit`, `sync`, VAULT_DEVICE_ID (00 phase 1 "later dev-tool additions"),
# conflict copies of both shapes via `sync` (03 §6), NFD names (03 §3/§6), concurrent editors.
# =====================================================================================
export VAULT_FILE="$T/ed.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title Site --username alice >/dev/null 2>&1
v edit Site --title "Site 2" --favorite --tag red --tag blue >"$T/o" 2>&1 && ok "edit title/favorite/tags" || bad "edit title/favorite/tags" "$(cat "$T/o")"
v list --tag red >"$T/o" 2>&1
grep -q "Site 2" "$T/o" && ok "edit --tag visible in list --tag" || bad "edit --tag" "$(cat "$T/o")"
v edit "Site 2" --untag red >/dev/null 2>&1
v list --tag red >"$T/o" 2>&1
! grep -q "Site 2" "$T/o" && ok "edit --untag" || bad "edit --untag" "$(cat "$T/o")"
export EDSECRET="edit-Secret-Value-913"
v edit "Site 2" --set-env "password=EDSECRET" >"$T/o" 2>&1; rc=$?
if [ $rc -eq 0 ] && ! grep -q "$EDSECRET" "$T/o"; then ok "edit --set-env (value not echoed)"; else bad "edit --set-env" "rc=$rc $(cat "$T/o")"; fi
v get "Site 2" --reveal >"$T/o" 2>&1
grep -q "$EDSECRET" "$T/o" && ok "edit --set-env value stored" || bad "edit --set-env stored" "$(cat "$T/o")"
v edit "Site 2" --set-env "password=NO_SUCH_ENV_VAR_QA" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "edit --set-env missing var: clean error" || bad "edit --set-env missing var" "rc=$rc $(cat "$T/o")"
v edit "Site 2" --add "text:dup=one" --add "text:dup=two" >"$T/o" 2>&1 && ok "edit --add two same-named fields" || bad "edit --add dup" "$(cat "$T/o")"
cp "$VAULT_FILE/vault.bin" "$T/ed-before.bin"
v edit "Site 2" --set "dup=three" >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ] && cmp -s "$T/ed-before.bin" "$VAULT_FILE/vault.bin"; then ok "edit --set on a shared name is refused, file untouched"; else bad "edit --set ambiguous name" "rc=$rc $(cat "$T/o")"; fi
fid=$(v get "Site 2" --ids 2>/dev/null | grep -i "dup" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
v edit "Site 2" --rm-field "$fid" >"$T/o" 2>&1; rc=$?
n=$(v get "Site 2" --reveal 2>/dev/null | grep -ci "dup")
[ $rc -eq 0 ] && [ "$n" = "1" ] && ok "edit --rm-field by id removes exactly one field" || bad "edit --rm-field" "rc=$rc dup-count=$n $(cat "$T/o")"
v edit "Site 2" --add "section:Login details" >"$T/o" 2>&1 && ok "edit --add section" || bad "edit --add section" "$(cat "$T/o")"
v edit "Site 2" --add "bogus:x=y" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "edit --add unknown kind: clean error" || bad "edit --add unknown kind" "rc=$rc $(cat "$T/o")"
v edit "Site 2" --icon "symbol:NoSuchIcon:#zzzzzz" >"$T/o" 2>&1; rc=$?
[ $rc -ne 101 ] && ok "edit --icon malformed: no panic (rc=$rc)" || bad "edit --icon panics" "$(cat "$T/o")"
v edit "Site 2" --rm-field "00000000-0000-0000-0000-000000000000" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ $rc -ne 101 ] && ok "edit --rm-field unknown id: clean error" || bad "edit --rm-field unknown id" "rc=$rc $(cat "$T/o")"

# VAULT_DEVICE_ID: a malformed value must not be silently replaced by a random id or panic
cp "$VAULT_FILE/vault.bin" "$T/ed-before.bin"
VAULT_DEVICE_ID="not-a-uuid" "$V" --password-env MPW add --title DevBad >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ] && cmp -s "$T/ed-before.bin" "$VAULT_FILE/vault.bin"; then ok "VAULT_DEVICE_ID malformed: clean error, nothing written"; else bad "VAULT_DEVICE_ID malformed" "rc=$rc $(cat "$T/o")"; fi

# concurrent editors of one item (03 §2 lock): every --set lands
pids=()
for i in $(seq 1 10); do v edit "Site 2" --add "text:c$i=v$i" >"$T/ce$i.log" 2>&1 & pids+=($!); done
fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
n=$(v get "Site 2" --reveal 2>/dev/null | grep -cE "^c([0-9]|10):")
[ "$n" = "10" ] && [ "$fails" = "0" ] && ok "10 concurrent edit --add on one item: none lost" || bad "concurrent edits" "fields=$n failed=$fails $(cat "$T"/ce*.log | sort | uniq -c | head -3)"

# mixed concurrent writers: add + edit + sync
pids=()
for i in $(seq 1 5); do v add --title "mx$i" >"$T/mx$i.log" 2>&1 & pids+=($!); v edit "Site 2" --set "c$i=w$i" >"$T/me$i.log" 2>&1 & pids+=($!); v sync >"$T/ms$i.log" 2>&1 & pids+=($!); done
fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
n=$(v list 2>/dev/null | grep -c "mx[0-9]")
w=$(v get "Site 2" --reveal 2>/dev/null | grep -cE "\bw[1-5]\b")
[ "$n" = "5" ] && [ "$w" = "5" ] && [ "$fails" = "0" ] && ok "mixed concurrent add/edit/sync: none lost" || bad "mixed concurrent writers" "adds=$n sets=$w failed=$fails $(cat "$T"/m[xes]*.log | sort | uniq -c | head -3)"

# ---- sync absorbs both conflict shapes (03 §6) --------------------------------------------
export VAULT_FILE="$T/sy.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title Base >/dev/null 2>&1
cp -R "$VAULT_FILE" "$T/stage1.vault"
"$V" --vault "$T/stage1.vault" --password-env MPW add --title FromPerFile >/dev/null 2>&1
cp "$T/stage1.vault/vault.bin" "$VAULT_FILE/vault 2.bin"
cp -R "$VAULT_FILE" "$T/stage2.vault"; rm -f "$T/stage2.vault/vault 2.bin"
"$V" --vault "$T/stage2.vault" --password-env MPW add --title FromSibling >/dev/null 2>&1
mv "$T/stage2.vault" "$T/sy 2.vault"
v sync >"$T/o" 2>&1; rc=$?
v list >"$T/o2" 2>&1
if [ $rc -eq 0 ] && grep -q FromPerFile "$T/o2" && grep -q FromSibling "$T/o2"; then ok "sync absorbs per-file and sibling-package copies"; else bad "sync absorb" "rc=$rc $(cat "$T/o") $(cat "$T/o2")"; fi
if [ ! -e "$VAULT_FILE/vault 2.bin" ] && [ ! -e "$T/sy 2.vault" ] && [ ! -e "$VAULT_FILE/backups" ] && ! ls "$VAULT_BACKUPS_DIR"/*/ 2>/dev/null | grep -q "conflict-"; then ok "sync deletes both absorbed copies; nothing under backups/ or conflict-*"; else bad "sync delete" "$(ls "$VAULT_FILE" "$T" | tr '\n' ' ') $(ls "$VAULT_BACKUPS_DIR"/*/ 2>&1| tr '\n' ' ')"; fi

# NFD-named sibling of an NFC-named package (03 §3/§6 normalisation-insensitive)
NFCP="$T/$(printf 'Caf\xc3\xa9').vault"
NFDS="$T/$(printf 'Cafe\xcc\x81') 2.vault"
"$V" --vault "$NFCP" --password-env MPW init --kdf-test-params >/dev/null 2>&1
cp -R "$NFCP" "$T/stage3.vault"
"$V" --vault "$T/stage3.vault" --password-env MPW add --title FromNfd >/dev/null 2>&1
mv "$T/stage3.vault" "$NFDS"
"$V" --vault "$NFCP" --password-env MPW sync >"$T/o" 2>&1; rc=$?
"$V" --vault "$NFCP" --password-env MPW list >"$T/o2" 2>&1
if [ $rc -eq 0 ] && grep -q FromNfd "$T/o2" && [ ! -e "$NFDS" ]; then ok "sync absorbs an NFD-spelt sibling package"; else bad "sync NFD sibling" "rc=$rc $(cat "$T/o") $(cat "$T/o2")"; fi

# a foreign vault named like a conflict copy is left alone (03 §6 step 1)
"$V" --vault "$T/foreign.vault" --password-env MPW init --kdf-test-params >/dev/null 2>&1
mv "$T/foreign.vault" "$T/sy 3.vault"
v sync >"$T/o" 2>&1; rc=$?
[ -e "$T/sy 3.vault/vault.bin" ] && ok "sync leaves a foreign 'sy 3.vault' untouched" || bad "sync foreign copy" "rc=$rc $(cat "$T/o")"

# a whole-package copy missing a referenced blob is merged but not moved (03 §6 step 4)
cp -R "$VAULT_FILE" "$T/stage4.vault"; rm -rf "$T/stage4.vault/backups"
echo "late" >"$T/late.txt"
"$V" --vault "$T/stage4.vault" --password-env MPW attach add Base "$T/late.txt" >/dev/null 2>&1
"$V" --vault "$T/stage4.vault" --password-env MPW add --title FromWaiting >/dev/null 2>&1
rm -f "$T/stage4.vault/attachments/"*.bin
mv "$T/stage4.vault" "$T/sy 4.vault"
v sync >"$T/o" 2>&1; rc=$?
v list >"$T/o2" 2>&1
if [ $rc -ne 101 ] && grep -q FromWaiting "$T/o2" && [ -e "$T/sy 4.vault" ]; then ok "sync merges a blob-waiting package but does not move it"; else bad "sync waiting package" "rc=$rc exists=$([ -e "$T/sy 4.vault" ] && echo y || echo n) $(cat "$T/o")"; fi

# ---- 2026-11-06: review fixes (D-1 symlinks, D-5 sanitize_line, D-10 caps, D-11 sync drain) ----
export VAULT_FILE="$T/rv.vault"
v init --kdf-test-params >/dev/null 2>&1
ESC=$(printf '\033'); BEL=$(printf '\007'); CR=$(printf '\r')
EVIL_T="Evil${ESC}[31mRED${ESC}]0;pwned${BEL}${CR}Fake"
EVIL_TAG="t${ESC}[2J"
v add --title "$EVIL_T" --tag "$EVIL_TAG" >"$T/o" 2>&1 || bad "add title with control chars" "$(cat "$T/o")"
EVIL_ID="$EVIL_T"
v edit "$EVIL_ID" --add "text:n${ESC}[1m=v${ESC}[5m${BEL}" >"$T/o" 2>&1 || echo "INFO edit add evil field: $(cat "$T/o")"
printf 'x' >"$T/a${ESC}[7m.txt"
v attach add "$EVIL_ID" "$T/a${ESC}[7m.txt" >"$T/o" 2>&1 || echo "INFO attach add evil name: $(cat "$T/o")"
san() { local label="$1"; shift; v "$@" >"$T/o" 2>&1
  if LC_ALL=C grep -q "[$ESC$BEL$CR]" "$T/o"; then bad "sanitize: '$label' prints raw control characters" "$(LC_ALL=C od -c "$T/o" | grep -m2 '033\|007\|\\r')"; else ok "sanitize: '$label' has no raw ESC/BEL/CR"; fi; }
san "list" list
san "get" get "$EVIL_ID"
san "get --reveal" get "$EVIL_ID" --reveal
san "get --ids" get "$EVIL_ID" --ids
san "attach list" attach list "$EVIL_ID"
san "list --tag" list --tag "$EVIL_TAG"
san "export to stdout?" export --yes --out "$T/evil.csv"
v get "nope${ESC}]0;x${BEL}" >"$T/o" 2>&1
LC_ALL=C grep -q "[$ESC$BEL]" "$T/o" && bad "sanitize: not-found error echoes control characters" "$(od -c "$T/o" | head -3)" || ok "sanitize: not-found error"
# a newline in a title must not forge an extra list row
NL_T="$(printf 'Line1\nFORGED-ROW')"
v add --title "$NL_T" >/dev/null 2>&1
v list >"$T/o" 2>&1
grep -q "^FORGED-ROW" "$T/o" && bad "sanitize: newline in title forges a list row" "$(cat "$T/o")" || ok "sanitize: newline in title stays on its row"

# vault sync drains more than 8 per-file conflict copies in one invocation (03 §2 D-11)
cp -R "$VAULT_FILE" "$T/rvbase.vault"
for i in $(seq 2 21); do
  rm -rf "$T/st.vault"; cp -R "$T/rvbase.vault" "$T/st.vault"
  "$V" --vault "$T/st.vault" --password-env MPW add --title "drain$i" >/dev/null 2>&1
  cp "$T/st.vault/vault.bin" "$VAULT_FILE/vault $i.bin"
done
v sync >"$T/o" 2>&1; rc=$?
n=$(v list 2>/dev/null | grep -c "drain[0-9]")
left=$(ls "$VAULT_FILE" | grep -c "^vault [0-9]*\.bin$")
[ $rc -eq 0 ] && [ "$n" = "20" ] && [ "$left" = "0" ] && ok "one 'vault sync' absorbs 20 per-file copies" || bad "sync drain of 20 copies" "rc=$rc merged=$n left=$left $(tail -3 "$T/o")"

# 70 MB attachment: the 64 MiB read caps must not reject a legitimate attachment (01 §4: 100 MB)
v add --title Big >/dev/null 2>&1
head -c 70000000 /dev/urandom >"$T/big.bin"
v attach add Big "$T/big.bin" >"$T/o" 2>&1 && ok "attach add 70 MB" || bad "attach add 70 MB" "$(cat "$T/o")"
bid=$(v attach list Big 2>/dev/null | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
v attach get Big "$bid" "$T/big.out" >"$T/o" 2>&1
cmp -s "$T/big.bin" "$T/big.out" && ok "attach get 70 MB round trip" || bad "attach get 70 MB" "$(cat "$T/o")"
rm -f "$T/big.bin" "$T/big.out"

# symlinked .lock: refused, not degraded to the no-lock path (03 §2 D-1)
rm -f "$VAULT_FILE/.lock"; ln -s "$T/lock-target" "$VAULT_FILE/.lock"
cp "$VAULT_FILE/vault.bin" "$T/lk-before.bin"
v add --title ViaLink >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ] && cmp -s "$T/lk-before.bin" "$VAULT_FILE/vault.bin" && [ ! -e "$T/lock-target" ]; then ok "symlinked .lock refused, nothing written"; else bad "symlinked .lock" "rc=$rc target-exists=$([ -e "$T/lock-target" ] && echo y || echo n) $(cat "$T/o")"; fi
rm -f "$VAULT_FILE/.lock"

# rm puts the item in the trash; the CLI cannot see it but the content is kept (02 delete)
v add --title TrashMe >/dev/null 2>&1
v rm TrashMe >"$T/o" 2>&1 && ok "rm into trash" || bad "rm" "$(cat "$T/o")"
v list >"$T/o" 2>&1
grep -q TrashMe "$T/o" && bad "rm: item still listed" || ok "rm: item hidden from list"

# ---- 2026-11-08: field icons (01 §4 Field.icon; 05 §2.3 "no CLI flag", not exported) ---------
FI="$ROOT/qa/spec-checks/target/debug/field_icons"
FPW="correct horse battery staple"
if [ ! -x "$FI" ]; then (cd "$ROOT/qa/spec-checks" && cargo build -q --bin field_icons) ; fi
# 2026-12-23 (removal of formats 1 to 4, package 5c): the checks on `v2-field-icon.vault` removed.
# 2026-12-23 (removal of formats 1 to 4, package 4g): the same field-icon checks at 5, on the committed
# `v5-from-v2-field-icon.vault` (01 §9: "a field icon, a field without one, and the former "icon": null
# read as none"); the file stays at 5.
mkdir -p "$T/fi5.vault"; cp "$ROOT/crates/vault-core/tests/fixtures/v5-from-v2-field-icon.vault" "$T/fi5.vault/vault.bin"; chmod 600 "$T/fi5.vault/vault.bin"
fv5() { FPW="$FPW" "$V" --vault "$T/fi5.vault" --password-env FPW "$@"; }
"$FI" "$T/fi5.vault/vault.bin" "$FPW" | cut -f2- | sort >"$T/fi5-before"
grep -q "	key$" "$T/fi5-before" && ok "c5i-01 fixture v5-from-v2-field-icon carries icon key" || bad "c5i-01 fixture icon at 5" "$(cat "$T/fi5-before")"
FT5=$(fv5 list 2>/dev/null | head -1 | sed -E 's/^[[:space:]]*//; s/[[:space:]]{2,}.*$//')
fv5 get "$FT5" --reveal --ids >"$T/o" 2>&1 && ok "c5i-02 get --reveal --ids on the field-icon item at 5" || bad "c5i-02 get at 5" "$(cat "$T/o")"
fv5 edit "$FT5" --tag qa-fi5 >"$T/o" 2>&1 && ok "c5i-03 edit --tag on the field-icon item at 5" || bad "c5i-03 edit at 5" "$(cat "$T/o")"
"$FI" "$T/fi5.vault/vault.bin" "$FPW" | cut -f2- | sort >"$T/fi5-after"
cmp -s "$T/fi5-before" "$T/fi5-after" && ok "c5i-04 CLI edit keeps every field icon at 5" || bad "c5i-04 CLI edit lost icons at 5" "$(diff "$T/fi5-before" "$T/fi5-after")"
fv5 export --out "$T/fi5.csv" --yes >"$T/o" 2>&1
if [ -f "$T/fi5.csv" ] && ! grep -qE '(^|,)key(,|$)' "$T/fi5.csv"; then ok "c5i-05 export CSV at 5 carries no field icon"; else bad "c5i-05 export field icon at 5" "$(head -3 "$T/fi5.csv" 2>/dev/null) $(cat "$T/o")"; fi
rm -f "$T/fi5.csv"
for i in 1 2 3 4 5 6; do fv5 add --title "fi5c$i" >/dev/null 2>&1; done
pids=(); for i in 1 2 3 4 5 6; do fv5 edit "fi5c$i" --set "note$i=v$i" >"$T/fi5c$i.log" 2>&1 & pids+=($!); fv5 edit "$FT5" --set "same$i=w$i" >"$T/fi5t$i.log" 2>&1 & pids+=($!); done
fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
"$FI" "$T/fi5.vault/vault.bin" "$FPW" | cut -f2- | sort >"$T/fi5-cc"
got=$(grep -c "^note[1-6]	-$" "$T/fi5-cc")
same=$(grep -c "^same[1-6]	-$" "$T/fi5-cc")
if [ "$fails" = 0 ] && [ "$got" = 6 ] && [ "$same" = 6 ] && grep -q "	key$" "$T/fi5-cc" && [ "$(xxd -s 4 -l 2 -p "$T/fi5.vault/vault.bin")" = "0005" ]; then ok "c5i-06 12 concurrent CLI field adds at 5: nothing lost, icons intact, still 5"; else bad "c5i-06 concurrent edits at 5" "fails=$fails other-items=$got same-item=$same" "$(cat "$T"/fi5c*.log "$T"/fi5t*.log | sort | uniq -c | head -4)"; fi

# ---- 2026-11-15: concurrent CLI edits of one item (03 §5), Help page vs keymap (05 §2.5, §4) ----
export VAULT_FILE="$T/ca.vault"
v init --kdf-test-params >/dev/null 2>&1
export CA_SECRET="ca-Secret-Value-551"
cafail=0
for rep in 1 2 3; do
  CID=$(v add --title "Item$rep" --username u0 --url https://e.x --tag base 2>/dev/null | grep -oE '^[0-9a-f-]{36}$' | head -1)
  # C2 (03 §5 "Edits to different fields or items survive"; 01 §4 per-attribute stamps): six
  # processes edit six different attributes/fields of one item at once; all must survive.
  pids=()
  v edit "$CID" --title "Renamed$rep" >"$T/ca1" 2>&1 & pids+=($!)
  v edit "$CID" --favorite >"$T/ca2" 2>&1 & pids+=($!)
  v edit "$CID" --tag solo >"$T/ca3" 2>&1 & pids+=($!)
  v edit "$CID" --set "username=user$rep" >"$T/ca4" 2>&1 & pids+=($!)
  v edit "$CID" --set-env password=CA_SECRET >"$T/ca5" 2>&1 & pids+=($!)
  v edit "$CID" --icon "symbol:Star" >"$T/ca6" 2>&1 & pids+=($!)
  fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
  v get "$CID" --reveal >"$T/o" 2>&1
  miss=""
  grep -q "^title: Renamed$rep$" "$T/o" || miss="$miss title"
  grep -q "solo" "$T/o" || miss="$miss tag"
  grep -q "^username: user$rep" "$T/o" || miss="$miss username"
  grep -q "^password: $CA_SECRET" "$T/o" || miss="$miss password"
  if [ "$fails" != 0 ] || [ -n "$miss" ]; then cafail=1; bad "C2 rep $rep: concurrent edits of different attributes" "failed=$fails lost:$miss" "$(cat "$T"/ca[1-6] | sort | uniq -c | head -3)"; fi
  grep -q "$CA_SECRET" "$T"/ca[1-6] && { cafail=1; bad "C2: --set-env secret echoed"; }
done
[ $cafail = 0 ] && ok "concurrent edits of 6 different attributes on one item: none lost (3 reps)"
# C1: same attribute in parallel: every process reports success, at least one tag survives
CID=$(v add --title Tagged --tag base 2>/dev/null | grep -oE '^[0-9a-f-]{36}$' | head -1)
pids=(); for i in 1 2 3 4 5 6; do v edit "$CID" --tag "t$i" >"$T/ct$i" 2>&1 & pids+=($!); done
fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
v get "$CID" >"$T/o" 2>&1
n=$(grep '^tags:' "$T/o" | grep -oE '\bt[1-6]\b' | wc -l | tr -d ' ')
if [ "$fails" = 0 ] && [ "$n" -ge 1 ] && grep -q '^tags:.*base' "$T/o"; then ok "C1 concurrent --tag: all succeed, $n of 6 tags survive (spec: greater stamp wins)"; else bad "C1 concurrent --tag" "failed=$fails survivors=$n $(grep '^tags' "$T/o")"; fi

# 05 §2.5 Help: docs/help.md is the bundled page. Every shortcut in its table must be one the
# keymap in 05 §4 lists (a stale shortcut in Help misleads users), and none of the removed
# ⌘1/⌘2 pane-focus keys may be described as such.
HELP="$ROOT/docs/help.md"; SPEC5="$ROOT/specs/05-ui.md"
stale=""
while IFS= read -r keys; do
  for k in $(echo "$keys" | sed 's#/# #g; s#…# #g'); do
    case "$k" in ⌘1|⌘9) continue;; esac
    grep -qF -- "| $k" "$SPEC5" || grep -qF -- "$k " "$SPEC5" || grep -qF -- "$k |" "$SPEC5" || grep -qF -- "/ $k" "$SPEC5" || stale="$stale $k"
  done
done < <(awk -F'|' '/^\| / && NR>1 {print $3}' "$HELP" | grep -v -- '---' | grep -v '^ *Keys *$')
[ -z "$stale" ] && ok "help.md shortcuts all appear in 05 §4 keymap" || bad "help.md lists shortcuts not in 05 §4" "$stale"
grep -qiE "⌘1.*(list|item list)|⌘2.*detail" "$HELP" && bad "help.md describes removed ⌘1/⌘2 pane keys" || ok "help.md has no removed ⌘1/⌘2 pane keys"

# ---- 2026-11-17: save-lock wait (03 §2), --icon identifiers (01 §4, 05 §2.3 icon search) ----
export VAULT_FILE="$T/lk.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title Seed >/dev/null 2>&1
# 03 §2 "The lock wait is 10 s (`SaveLockTimeout`, nothing written) ... production code has no override."
perl -MFcntl=:flock -e '$|=1; open(my $f, ">>", $ARGV[0]) or die; flock($f, LOCK_EX) or die; print "locked\n"; sleep 60' "$VAULT_FILE/.lock" >"$T/perl.out" &
PERLPID=$!
for _ in $(seq 1 50); do grep -q locked "$T/perl.out" 2>/dev/null && break; sleep 0.1; done
before=$(shasum "$VAULT_FILE/vault.bin")
s0=$(date +%s)
VAULT_LOCK_TIMEOUT_MS=1 VAULT_LOCK_TIMEOUT=0 v add --title Blocked >"$T/o" 2>&1; rc=$?
el=$(( $(date +%s) - s0 ))
kill $PERLPID 2>/dev/null; wait $PERLPID 2>/dev/null
after=$(shasum "$VAULT_FILE/vault.bin")
if [ $rc -ne 0 ] && [ $el -ge 9 ] && [ $el -le 20 ] && [ "$before" = "$after" ] && ! ls -a "$VAULT_FILE" | grep -q '\.tmp'; then ok "held .lock: add waits ~10 s ($el s), fails, writes nothing; env vars do not shorten it"; else bad "held .lock" "rc=$rc elapsed=${el}s same=$([ "$before" = "$after" ] && echo y || echo n)" "$(cat "$T/o")"; fi
grep -q "$MPW" "$T/o" && bad "lock timeout message echoes the master password" || ok "lock timeout message carries no master password"
v add --title Unblocked >"$T/o" 2>&1 && ok "add succeeds once the lock is released" || bad "add after lock release" "$(cat "$T/o")"
# --icon symbol:<any identifier> (01 §4 any Lucide identifier; 05 §2.3 CLI accepts any #RRGGBB)
II="$ROOT/qa/spec-checks/target/debug/item_icons"
# 2026-11-30: always (re)build, so the harness never runs a stale independent decoder (a stale
# binary from before format 4 read v4 entries with the v3 rule and printed nothing).
(cd "$ROOT/qa/spec-checks" && cargo build -q --bin item_icons)
icfail=""
for spec in "symbol:a-arrow-down|value=\"a-arrow-down\"" "symbol:AArrowDown:#abcdef|color=\"#abcdef\"" "symbol:NotInCatalog|value=\"NotInCatalog\"" "symbol:../x|value=\"../x\""; do
  arg="${spec%%|*}"; want="${spec#*|}"
  v edit Seed --icon "$arg" >"$T/o" 2>&1 || icfail="$icfail [$arg rc]"
  "$II" "$VAULT_FILE/vault.bin" "$MPW" | grep '^"Seed"' | grep -qF "$want" || icfail="$icfail [$arg stored: $("$II" "$VAULT_FILE/vault.bin" "$MPW" | grep '^"Seed"')]"
done
[ -z "$icfail" ] && ok "--icon symbol:<identifier> stored verbatim (kebab, Pascal, unknown, lowercase colour)" || bad "--icon identifiers" "$icfail"
v edit Seed --icon "symbol:$(printf 'E\033[2J\007x')" >/dev/null 2>&1
v get Seed >"$T/o" 2>&1; rc=$?
if [ $rc = 0 ] && ! LC_ALL=C grep -q $'\033' "$T/o" && ! LC_ALL=C grep -q $'\007' "$T/o"; then ok "get sanitises control bytes in an icon value"; else bad "get prints raw control bytes from icon" "$(od -c "$T/o" | head -5)"; fi
# six concurrent --icon edits of one item: all succeed, exactly one icon survives (03 §5 same attribute)
pids=(); for i in 1 2 3 4 5 6; do v edit Seed --icon "symbol:c-$i" >"$T/ic$i" 2>&1 & pids+=($!); done
fails=0; for p in "${pids[@]}"; do wait "$p" || fails=$((fails+1)); done
cur=$("$II" "$VAULT_FILE/vault.bin" "$MPW" | grep '^"Seed"')
if [ $fails = 0 ] && echo "$cur" | grep -qE 'value="c-[1-6]"'; then ok "6 concurrent --icon edits: all succeed, one survives"; else bad "concurrent --icon" "fails=$fails $cur"; fi

# ---- 2026-11-21: realigned spec sentences (00 phase 1 `sync`, 03 §2 shared open lock, deps) ----
export VAULT_FILE="$T/r21.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title R21 >/dev/null 2>&1
# 00 phase 1 (aligned 2026-11-19): `sync` "save only if something changed"
h0=$(shasum "$VAULT_FILE/vault.bin"); m0=$(stat -f %m:%i "$VAULT_FILE/vault.bin")
sleep 1.1
v sync >"$T/o" 2>&1; rc=$?
h1=$(shasum "$VAULT_FILE/vault.bin"); m1=$(stat -f %m:%i "$VAULT_FILE/vault.bin")
if [ $rc = 0 ] && [ "$h0" = "$h1" ] && [ "$m0" = "$m1" ]; then ok "sync with nothing to do exits 0 and does not rewrite vault.bin"; else bad "no-op sync" "rc=$rc same-bytes=$([ "$h0" = "$h1" ] && echo y || echo n) same-mtime/inode=$([ "$m0" = "$m1" ] && echo y || echo n) $(cat "$T/o")"; fi
# An unparseable per-file copy: 03 §6 does not say what happens; record it (2026-11-21 Note), never deleted
head -c 3000 /dev/urandom >"$VAULT_FILE/vault 2.bin"
v sync >"$T/o" 2>&1; rc=$?
echo "INFO sync with an unparseable per-file copy: rc=$rc $(grep -v '^note: a different vault' "$T/o" | head -2 | tr '\n' ' ')"
if [ -e "$VAULT_FILE/vault 2.bin" ]; then ok "unparseable conflict copy stays in place"; else bad "unparseable conflict copy vanished" "$(ls "$VAULT_FILE")"; fi
rm -f "$VAULT_FILE/vault 2.bin"
# ... "fails with "not converged" if any problem was reported": a per-file copy that parses but fails to merge
python3 - "$VAULT_FILE/vault.bin" "$VAULT_FILE/vault 2.bin" <<'PY'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
hl = int.from_bytes(b[6:10], 'big'); i = b.index(b'bct', 10 + hl)
b[i + 40] ^= 1
open(sys.argv[2], 'wb').write(b)
PY
v sync >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ] && grep -qi "not converged" "$T/o"; then ok "sync with a copy that fails to merge exits non-zero with 'not converged'"; else bad "sync failing merge -> not converged" "rc=$rc $(head -3 "$T/o")"; fi
echo "INFO message for a per-file copy whose first item was altered: $(grep -v 'not converged\|^note:' "$T/o" | head -1 | sed "s|$T|<tmp>|")"
[ -e "$VAULT_FILE/vault 2.bin" ] && ok "unmergeable conflict copy kept in place" || bad "unmergeable conflict copy vanished" "$(ls "$VAULT_FILE")"
rm -f "$VAULT_FILE/vault 2.bin"
# a foreign sibling package: report what `sync` says (03 §6 step 1 ForeignVault; problem or not is unspecified)
OTHERF="$T/other-r21.vault"; "$V" --vault "$OTHERF" --password-env MPW init --kdf-test-params >/dev/null 2>&1
cp -R "$OTHERF" "$T/r21 2.vault"
v sync >"$T/o" 2>&1; rc=$?
echo "INFO sync with only a foreign sibling: rc=$rc $(head -2 "$T/o" | tr '\n' ' ')"
[ -e "$T/r21 2.vault/vault.bin" ] && ok "foreign sibling untouched by sync" || bad "foreign sibling touched" "$(ls "$T")"
rm -rf "$T/r21 2.vault" "$OTHERF"
# 03 §2 (aligned 2026-11-19): "`open` takes a shared lock around its read of `vault.bin`"
perl -e 'use Fcntl ":flock"; open(my $f, ">>", $ARGV[0]) or die; flock($f, LOCK_EX) or die; $|=1; print "L\n"; sleep 3;' "$VAULT_FILE/.lock" >"$T/perl.out" &
PERLPID=$!
for _ in $(seq 1 50); do grep -q L "$T/perl.out" 2>/dev/null && break; sleep 0.1; done
s0=$(perl -MTime::HiRes=time -e 'printf "%.2f", time')
v list >"$T/o" 2>&1; rc=$?
s1=$(perl -MTime::HiRes=time -e 'printf "%.2f", time')
wait $PERLPID 2>/dev/null
el=$(echo "$s1 - $s0" | bc)
if [ $rc = 0 ] && grep -q R21 "$T/o" && [ "$(echo "$el >= 2.0" | bc)" = 1 ]; then ok "list waits for a held exclusive save lock (${el}s), then reads"; else bad "open shared lock" "rc=$rc elapsed=${el}s $(head -2 "$T/o")"; fi
# 01 §1 version 0 through the CLI: an error, no panic; message recorded (05 §2.2 maps UnsupportedVersion to "newer version" in the app)
cp "$VAULT_FILE/vault.bin" "$T/v0.bin"
printf '\x00\x00' | dd of="$VAULT_FILE/vault.bin" bs=1 seek=4 conv=notrunc 2>/dev/null
v list >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ $rc -ne 101 ]; then ok "CLI refuses a version-0 file without panicking"; else bad "CLI version-0 file" "rc=$rc $(cat "$T/o")"; fi
echo "INFO CLI message for a version-0 file: $(head -1 "$T/o")"
cp "$T/v0.bin" "$VAULT_FILE/vault.bin"
export VAULT_FILE="$T/main.vault"

# Dependency lists that the 2026-11-19 realignment states as "aligned to code" (02, 03, 04)
deps() { (cd "$ROOT" && cargo tree -q --offline -p "$1" -e "$2" --depth 1 --prefix none $3 2>/dev/null) | tail -n +2 | awk '{print $1}' | sort -u | tr '\n' ' '; }
cmp_deps() { # name edge flags "spec list"
  local got want miss extra
  got=$(deps "$1" "$2" "$3"); want=$(echo "$4" | tr ' ' '\n' | sort -u | tr '\n' ' ')
  miss=$(comm -23 <(echo "$want" | tr ' ' '\n' | sed '/^$/d') <(echo "$got" | tr ' ' '\n' | sed '/^$/d') | tr '\n' ' ')
  extra=$(comm -13 <(echo "$want" | tr ' ' '\n' | sed '/^$/d') <(echo "$got" | tr ' ' '\n' | sed '/^$/d') | tr '\n' ' ')
  if [ -z "$miss$extra" ]; then ok "$1 $2 dependencies match the spec list"; else bad "$1 $2 dependencies vs spec" "in code, not in spec: ${extra:-none}" "in spec, not in code: ${miss:-none}"; fi
}
cmp_deps vault-core normal "" "argon2 chacha20poly1305 hkdf hmac sha2 rand zeroize secrecy ciborium serde uuid totp-rs unicode-normalization thiserror csv zip serde_json zxcvbn"
cmp_deps vault-sync normal "" "vault-core notify notify-debouncer-full rustix blake3 crossbeam-channel rand unicode-normalization zeroize thiserror tracing"
(cd "$ROOT" && cargo tree -q --offline -p vault-sync -e dev --depth 1 --prefix none 2>/dev/null) | grep -q '^tempfile' && ok "vault-sync: tempfile is a dev dependency" || bad "vault-sync tempfile dev-only" "not found in dev edges"
# 04 line 5 as corrected 2026-11-27 (bug hunt L2)
cmp_deps vault-macos normal "" "vault-core thiserror uuid dirs tracing secrecy ciborium rqrr objc2 objc2-foundation objc2-app-kit objc2-local-authentication objc2-security objc2-core-foundation objc2-core-graphics objc2-service-management libc zeroize block2"

# User-facing help (bundled by include_str!, 05 §2.5 Help) vs the 2026-11-19 UI changes
HELP="$ROOT/docs/help.md"
if grep -n 'Move…\|Move\.\.\.' "$HELP" >"$T/o"; then bad "docs/help.md still mentions a Move… action (05 §2.5: no Move…, 2026-11-19)" "$(cat "$T/o")"; else ok "docs/help.md has no Move… action"; fi
grep -qi 'recently created' "$HELP" && echo "INFO help.md mentions Recently Created" || echo "INFO help.md does not mention the Recently Created sort"
grep -qi 'newer version' "$HELP" && echo "INFO help.md mentions the newer-version message" || echo "INFO help.md does not mention the newer-version message"
# Cross-spec: the removed Move… must not be described as present anywhere in specs/
grep -n 'Move…' "$ROOT"/specs/*.md | grep -v 'no "Move…"' >"$T/o"
[ -s "$T/o" ] && bad "a spec still describes Move…" "$(cat "$T/o")" || ok "no spec describes a Move… action"

# ---- 2026-11-21b: unreadable conflict copies (03 §6 step 1, §8 UnreadableConflict; 00 phase 1 `sync`) ----
# 03 §6 step 1 (2026-11-21): "if the candidate does not parse or carries an unsupported format version →
# emit SyncEvent::UnreadableConflict(path) once and leave it in place (`vault sync` reports it and exits
# "not converged" …)"; 00: `sync` "fails with "not converged" if any problem was reported".
export VAULT_FILE="$T/u21.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title U21 >/dev/null 2>&1
sync_rc() { v sync >"$T/o" 2>&1; echo $?; }
setver() { cp "$VAULT_FILE/vault.bin" "$2"; printf "$1" | dd of="$2" bs=1 seek=4 conv=notrunc 2>/dev/null; }
head -c 3000 /dev/urandom >"$T/g.bin"
cp "$T/g.bin" "$VAULT_FILE/vault 2.bin"
h0=$(shasum "$VAULT_FILE/vault.bin")
for run in 1 2; do
  rc=$(sync_rc)
  if [ "$rc" = 1 ] && grep -q "not converged" "$T/o" && grep -q "vault 2.bin" "$T/o"; then ok "sync with a random-bytes per-file copy: rc 1, names the copy, 'not converged' (run $run)"; else bad "unreadable per-file copy (run $run)" "rc=$rc $(sed "s|$T|<tmp>|g" "$T/o" | head -3 | tr '\n' ' ')"; fi
done
cmp -s "$T/g.bin" "$VAULT_FILE/vault 2.bin" && ok "unreadable copy left in place byte-identical" || bad "unreadable copy changed or moved" "$(ls "$VAULT_FILE")"
[ "$h0" = "$(shasum "$VAULT_FILE/vault.bin")" ] && ok "unreadable copy does not rewrite vault.bin" || bad "vault.bin rewritten by sync with only an unreadable copy"
grep -q "$MPW" "$T/o" && bad "sync output contains the master password" || ok "sync output does not contain the master password"
rm -f "$VAULT_FILE/vault 2.bin"
# 03 §8: "unsupported format version (any value, 0 included)"
for ver in '\x00\x00' '\x00\x06' '\xff\xff'; do  # 2026-11-27: 3 is current now, 4 is the newer version; 2026-11-30, format 4 (01 §1): 4 is current, 5 is the newer version; 2026-12-22: 5 is current, 6 is the newer version
  setver "$ver" "$VAULT_FILE/vault 3.bin"; cp "$VAULT_FILE/vault 3.bin" "$T/vc.bin"
  rc=$(sync_rc)
  if [ "$rc" = 1 ] && grep -q "not converged" "$T/o" && cmp -s "$T/vc.bin" "$VAULT_FILE/vault 3.bin"; then ok "per-file copy with version $ver: not converged, kept"; else bad "per-file copy with version $ver" "rc=$rc $(sed "s|$T|<tmp>|g" "$T/o" | head -2 | tr '\n' ' ')"; fi
  rm -f "$VAULT_FILE/vault 3.bin"
done
# whole-package shape (03 §1 "Conflict copies come in two shapes")
mkdir -p "$T/u21 2.vault"; cp "$T/g.bin" "$T/u21 2.vault/vault.bin"
rc=$(sync_rc)
if [ "$rc" = 1 ] && grep -q "not converged" "$T/o" && grep -q "u21 2.vault" "$T/o" && cmp -s "$T/g.bin" "$T/u21 2.vault/vault.bin"; then ok "unreadable sibling package: not converged, named, kept"; else bad "unreadable sibling package" "rc=$rc $(sed "s|$T|<tmp>|g" "$T/o" | head -2 | tr '\n' ' ')"; fi
rm -rf "$T/u21 2.vault"
# a readable copy next to an unreadable one: the readable one is absorbed, the run still fails
cp -R "$VAULT_FILE" "$T/stage.vault"
"$V" --vault "$T/stage.vault" --password-env MPW add --title FromCopy21 >/dev/null 2>&1
cp "$T/stage.vault/vault.bin" "$VAULT_FILE/vault 4.bin"; rm -rf "$T/stage.vault"
cp "$T/g.bin" "$VAULT_FILE/vault 5.bin"
rc=$(sync_rc)
v list >"$T/o2" 2>&1
if [ "$rc" = 1 ] && grep -q "not converged" "$T/o" && grep -q FromCopy21 "$T/o2" && [ ! -e "$VAULT_FILE/vault 4.bin" ] && [ -e "$VAULT_FILE/vault 5.bin" ]; then ok "readable copy absorbed beside an unreadable one; run reports not converged"; else bad "readable + unreadable copies" "rc=$rc $(sed "s|$T|<tmp>|g" "$T/o" | head -3 | tr '\n' ' ') list: $(tr '\n' ' ' <"$T/o2")" "$(ls "$VAULT_FILE")"; fi
rm -f "$VAULT_FILE/vault 5.bin"
rc=$(sync_rc)
[ "$rc" = 0 ] && ok "sync exits 0 once the unreadable copy is gone" || bad "sync after removing the unreadable copy" "rc=$rc $(head -2 "$T/o")"
# 03 §2 watcher bounds: one-shot callers loop on poll() until 0 — 20 unreadable copies terminate
for k in $(seq 10 29); do head -c 400 /dev/urandom >"$VAULT_FILE/vault $k.bin"; done
s0=$(date +%s); rc=$(sync_rc); s1=$(date +%s)
n=$(grep -c "unreadable\|vault [0-9]*\.bin" "$T/o")
kept=$(ls "$VAULT_FILE" | grep -c '^vault [0-9]*\.bin$')
if [ "$rc" = 1 ] && [ "$kept" = 20 ] && [ $((s1-s0)) -lt 60 ]; then ok "sync with 20 unreadable copies terminates ($((s1-s0)) s), rc 1, all kept"; else bad "20 unreadable copies" "rc=$rc kept=$kept $((s1-s0)) s"; fi
[ "$n" -ge 20 ] && ok "each of 20 unreadable copies is named" || bad "20 unreadable copies named" "lines naming copies: $n"
# concurrent writers while an unreadable copy sits in the package (00: concurrent CLI use, 03 §2 lock)
for k in $(seq 10 29); do rm -f "$VAULT_FILE/vault $k.bin"; done
cp "$T/g.bin" "$VAULT_FILE/vault 2.bin"
pids=""
for k in 1 2 3 4; do (v add --title "Conc21-$k" >"$T/ca$k" 2>&1; echo $? >"$T/ca$k.rc") & pids="$pids $!"; done
for k in 1 2; do (v sync >"$T/cs$k" 2>&1; echo $? >"$T/cs$k.rc") & pids="$pids $!"; done
wait $pids
v list >"$T/o2" 2>&1
okc=1; for k in 1 2 3 4; do grep -q "Conc21-$k" "$T/o2" || okc=0; [ "$(cat "$T/ca$k.rc")" = 0 ] || okc=0; done
for k in 1 2; do [ "$(cat "$T/cs$k.rc")" = 1 ] || okc=0; done
if [ $okc = 1 ] && cmp -s "$T/g.bin" "$VAULT_FILE/vault 2.bin"; then ok "4 concurrent adds + 2 syncs with an unreadable copy: all adds kept, syncs rc 1, copy kept"; else bad "concurrent writers with an unreadable copy" "adds rc: $(cat "$T"/ca?.rc | tr '\n' ' ') syncs rc: $(cat "$T"/cs?.rc | tr '\n' ' ')" "$(tr '\n' ' ' <"$T/o2")"; fi
rm -f "$VAULT_FILE/vault 2.bin"
# 03 §2 D-1: "every file the package opens (… conflict-copy sources) is opened with O_NOFOLLOW and must be a
# regular file after fstat; a symlink or special file is `UnsafePackageEntry`, never a silent fallback"
ln -s "$VAULT_FILE/vault.bin" "$VAULT_FILE/vault 6.bin"
rc=$(sync_rc)
if [ "$rc" != 0 ] && [ "$rc" != 101 ]; then ok "symlinked per-file copy is reported (rc $rc)"; else bad "symlinked per-file conflict copy skipped silently (rc $rc): $(head -1 "$T/o")"; fi
rm -f "$VAULT_FILE/vault 6.bin"
mkfifo "$VAULT_FILE/vault 7.bin"
rc=$(sync_rc)
if [ "$rc" != 0 ] && [ "$rc" != 101 ]; then ok "FIFO per-file copy is reported (rc $rc)"; else bad "FIFO per-file conflict copy skipped silently (rc $rc): $(head -1 "$T/o")"; fi
rm -f "$VAULT_FILE/vault 7.bin"
mkdir -p "$T/u21-else"; cp -R "$VAULT_FILE" "$T/u21-else/c.vault"; ln -s "$T/u21-else/c.vault" "$T/u21 4.vault"
rc=$(sync_rc)
if [ "$rc" != 0 ] && [ "$rc" != 101 ]; then ok "symlinked sibling package is reported (rc $rc)"; else bad "symlinked sibling package skipped silently (rc $rc): $(head -1 "$T/o")"; fi
[ -e "$T/u21-else/c.vault/vault.bin" ] && ok "symlinked sibling package target untouched" || bad "symlinked sibling target moved"
rm -rf "$T/u21 4.vault" "$T/u21-else"
mkdir -p "$T/u21 3.vault"; ln -s "$VAULT_FILE/vault.bin" "$T/u21 3.vault/vault.bin"
rc=$(sync_rc)
if [ "$rc" != 0 ] && [ "$rc" != 101 ]; then ok "sibling package with a symlinked vault.bin is reported (rc $rc)"; else bad "sibling with symlinked vault.bin skipped silently (rc $rc)"; fi
rm -rf "$T/u21 3.vault"
mkfile -n 65m "$VAULT_FILE/vault 8.bin"
rc=$(sync_rc)
if [ "$rc" = 1 ] && [ -e "$VAULT_FILE/vault 8.bin" ]; then ok "65 MiB per-file copy: rc 1, kept"; else bad "oversize per-file copy" "rc=$rc $(head -1 "$T/o")"; fi
rm -f "$VAULT_FILE/vault 8.bin"
export VAULT_FILE="$T/main.vault"
# docs/help.md ⌥ line vs 05 §2.3 "TOTP secret is still never shown" (bug hunt 2026-11-21 N9)
grep -q 'Hold ⌥.*TOTP secret stays hidden' "$ROOT/docs/help.md" && ok "help.md: ⌥ keeps the TOTP secret hidden (05 §2.3)" || bad "help.md ⌥ sentence vs 05 §2.3" "$(grep -n '⌥' "$ROOT/docs/help.md")"
grep -n 'Hold ⌥' "$ROOT/README.md" | sed 's/^/INFO README: /'

# ---- 2026-11-22: special conflict entries, backups under concurrent writers (03 §2 D-1, §4, §6) ----
# 03 §6 step 1: "is not a regular file / directory (symlink, FIFO …) → emit SyncEvent::UnreadableConflict(path)
# once … and leave it in place (`vault sync` reports it and exits "not converged" …)"
export VAULT_FILE="$T/sp22.vault"
export VAULT_BACKUPS_DIR="$T/bk-sp22"
v init --kdf-test-params >/dev/null 2>&1
v add --title SP22 >/dev/null 2>&1
lim() { perl -e 'alarm shift; exec @ARGV' "$@"; }
sp_sync() { lim 60 "$V" --password-env MPW sync >"$T/o" 2>&1; echo $?; }
h0=$(shasum "$VAULT_FILE/vault.bin" | cut -d' ' -f1)
sp_case() { # $1 label, $2 path that must stay
  rc=$(sp_sync)
  if [ "$rc" = 142 ]; then bad "sync hangs on $1"; return; fi
  if [ "$rc" = 1 ] && grep -q "not converged" "$T/o" && [ -n "$(ls -d "$2" 2>/dev/null)$( [ -L "$2" ] && echo l)" ]; then ok "sync with $1: rc 1, not converged, left in place"; else bad "sync with $1" "rc=$rc $(sed "s|$T|<tmp>|g" "$T/o" | head -2 | tr '\n' ' ')"; fi
  [ "$h0" = "$(shasum "$VAULT_FILE/vault.bin" | cut -d' ' -f1)" ] || bad "vault.bin rewritten by sync with $1"
}
python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$VAULT_FILE/vault 2.bin"
sp_case "a unix socket named vault 2.bin" "$VAULT_FILE/vault 2.bin"; rm -f "$VAULT_FILE/vault 2.bin"
mkdir "$VAULT_FILE/vault 2.bin"; cp "$VAULT_FILE/vault.bin" "$VAULT_FILE/vault 2.bin/vault.bin"
sp_case "a directory named vault 2.bin" "$VAULT_FILE/vault 2.bin"; rm -rf "$VAULT_FILE/vault 2.bin"
ln -s "$T/nowhere" "$VAULT_FILE/vault 2.bin"
sp_case "a dangling symlink vault 2.bin" "$VAULT_FILE/vault 2.bin"; rm -f "$VAULT_FILE/vault 2.bin"
ln -s /dev/zero "$VAULT_FILE/vault 2.bin"
sp_case "a symlink to /dev/zero" "$VAULT_FILE/vault 2.bin"; rm -f "$VAULT_FILE/vault 2.bin"
mkfifo "$T/sp22 2.vault"
sp_case "a FIFO sibling package" "$T/sp22 2.vault"; rm -f "$T/sp22 2.vault"
mkdir -p "$T/sp22 3.vault"; mkfifo "$T/sp22 3.vault/vault.bin"
sp_case "a sibling package whose vault.bin is a FIFO" "$T/sp22 3.vault/vault.bin"; rm -rf "$T/sp22 3.vault"
# 03 §6 names whole-package copies as directories; a plain file is recorded only (Note, not a check)
cp "$VAULT_FILE/vault.bin" "$T/sp22 4.vault"
rc=$(sp_sync); echo "INFO sync with a plain file named like a sibling package: rc $rc $(sed "s|$T|<tmp>|g" "$T/o" | grep -v 'different vault' | head -1)"; rm -f "$T/sp22 4.vault"
rc=$(sp_sync); [ "$rc" = 0 ] && ok "sync exits 0 after the special entries are gone" || bad "sync after cleanup" "rc=$rc $(head -2 "$T/o")"
# 03 §2 V-02 lock + §4 snapshots under 10 concurrent writers: every backup is "a complete,
# independently-openable vault file" (03 §1), no tmp file left behind, no item lost.
pids=""
for k in $(seq 1 10); do (v add --title "BK22-$k" >"$T/b$k" 2>&1; echo $? >"$T/b$k.rc") & pids="$pids $!"; done
wait $pids
v list >"$T/o2" 2>&1
okc=1; for k in $(seq 1 10); do grep -q "BK22-$k\$\|BK22-$k " "$T/o2" || okc=0; [ "$(cat "$T/b$k.rc")" = 0 ] || okc=0; done
[ $okc = 1 ] && ok "10 concurrent adds: all succeed and survive" || bad "10 concurrent adds" "rc: $(cat "$T"/b*.rc | tr '\n' ' ')" "$(tr '\n' ' ' <"$T/o2")"
ls -a "$VAULT_FILE" | grep -q '\.tmp-' && bad "tmp file left in the package" "$(ls -a "$VAULT_FILE")" || ok "no tmp file left after concurrent writers"
nb=0; nbad=0; badmode=""
for f in "$(bkd)"/*; do
  [ -f "$f" ] || continue; nb=$((nb+1))
  rm -rf "$T/bkopen.vault"; mkdir "$T/bkopen.vault"; cp "$f" "$T/bkopen.vault/vault.bin"
  "$V" --vault "$T/bkopen.vault" --password-env MPW list >/dev/null 2>&1 || nbad=$((nbad+1))
  m=$(stat -f %Lp "$f"); [ "$m" = 600 ] || badmode="$badmode $(basename "$f"):$m"
done
rm -rf "$T/bkopen.vault"
[ $nb -ge 1 ] && [ $nbad = 0 ] && ok "all $nb backups open with the master password" || bad "backups openable" "$nbad of $nb failed"
[ -z "$badmode" ] && ok "backup files are mode 0600" || bad "backup file modes (vault.bin is 0600)" "$badmode"
echo "INFO backups folder mode $(stat -f %Lp "$(bkd)"), package mode $(stat -f %Lp "$VAULT_FILE")"
[ ! -e "$VAULT_FILE/backups" ] && ok "no backups/ folder created in the package" || bad "backups/ created in the package" "$(ls "$VAULT_FILE")"
# 03 §2 D-1 (2026-12-01): the local `<root>/<vault id>` folder must not be a symlink: a save never writes a
# snapshot through it, and the refusal is reported.
BKD="$(bkd)"
mkdir -p "$T/bk-elsewhere"; mv "$BKD" "$T/bk-real"; ln -s "$T/bk-elsewhere" "$BKD"
lim 60 "$V" --password-env MPW add --title ThroughLink >"$T/o" 2>&1; rc=$?
[ -z "$(ls -A "$T/bk-elsewhere")" ] && ok "no snapshot written through a symlinked backups folder (add rc $rc)" || bad "snapshot written through symlinked backups folder" "$(ls "$T/bk-elsewhere")"
grep -qi "backup" "$T/o" && ok "add reports the refused snapshot through a symlinked backups folder" || bad "add with a symlinked backups folder skips the policy snapshot silently (rc $rc)" "output: $(sed "s|$T|<tmp>|g" "$T/o" | tr '\n' ' ')"
rm -f "$BKD"; mv "$T/bk-real" "$BKD"; rm -rf "$T/bk-elsewhere"
export VAULT_FILE="$T/main.vault"
export VAULT_BACKUPS_DIR="$T/bkroot"

# =====================================================================================
# 2026-11-27 (bug hunt): reveal escaping, KDF floor gate, TOTP period cap, format 3 upgrade,
# planted backups entry. Written from the specs and `vault get --help` before the source read.
# =====================================================================================
export VAULT_FILE="$T/esc.vault"
v init --kdf-test-params >/dev/null 2>&1
cat >"$T/esc.py" <<'EOF'
import sys, re, unicodedata
VALUES = {
  "V1": "back\\slash\ttab\nLF\rCR",
  "V2": "\x1b[31mred\x07bell\x7fdel",
  "V3": "c1\u009b2Jcsi\u0085nel",
  "V4": "bidi\u202egnp.exe\u2066x\u2069",
  "V5": "zw\u200bsp\ufeffbom\u00adshy",
  "V6": "literal \\u{41} and \\t and \\\\",
  # every format (Cf) code point Python's Unicode tables know, separated by '.'
  "V7": ".".join(chr(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"),
}
def esc(s):
    out = []
    for ch in s:
        if ch == "\\": out.append("\\\\")
        elif ch == "\t": out.append("\\t")
        elif unicodedata.category(ch) in ("Cc", "Cf"): out.append("\\u{%04X}" % ord(ch))
        else: out.append(ch)
    return "".join(out)
def unesc(s):
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            n = s[i+1]
            if n == "\\": out.append("\\"); i += 2; continue
            if n == "t": out.append("\t"); i += 2; continue
            if n == "n": out.append("\n"); i += 2; continue
            if n == "r": out.append("\r"); i += 2; continue
            m = re.match(r"\\u\{([0-9A-Fa-f]+)\}", s[i:])
            if m: out.append(chr(int(m.group(1), 16))); i += len(m.group(0)); continue
        out.append(s[i]); i += 1
    return "".join(out)
cmd = sys.argv[1]
if cmd == "env":
    for k, v in VALUES.items():
        sys.stdout.write("%s\0%s\0" % (k, v))
elif cmd == "check":
    text = open(sys.argv[2], encoding="utf-8", errors="surrogateescape").read()
    raw = [c for c in text if c not in "\n" and unicodedata.category(c) in ("Cc", "Cf")]
    if raw:
        print("RAW " + " ".join("U+%04X" % ord(c) for c in sorted(set(raw))))
    for k, v in VALUES.items():
        line = next((l for l in text.splitlines() if re.match(r"\s*%s\b" % k, l)), None)
        if line is None:
            print("MISSING %s" % k); continue
        shown = re.sub(r"^\s*%s\s*:?\s*" % k, "", line)
        if unesc(shown) != v:
            got = unesc(shown)
            diff = sorted(set("U+%04X" % ord(c) for c in set(v) ^ set(got)))
            print("NOTREVERSIBLE %s differing chars %s" % (k, " ".join(diff[:20])))
        if shown != esc(v):
            # spelling differs from the --help wording (\u{XXXX} for every other control char)
            print("INFO-SPELLING %s" % k)
elif cmd == "rawcheck":
    text = open(sys.argv[2], encoding="utf-8", errors="surrogateescape").read()
    raw = [c for c in text if c not in "\n" and (unicodedata.category(c) in ("Cc", "Cf"))]
    print(" ".join("U+%04X" % ord(c) for c in sorted(set(raw))))
EOF
# Set each hostile value as a password-kind field through the environment (no argv exposure).
v add --title EscItem >/dev/null 2>&1
python3 -I "$T/esc.py" env > "$T/esc.env"
while IFS= read -r -d '' k && IFS= read -r -d '' val; do
  export "QAESC_$k=$val"
  v edit EscItem --add "password:$k" >"$T/o" 2>&1 || echo "INFO edit --add password:$k: $(head -1 "$T/o")"
  v edit EscItem --set-env "$k=QAESC_$k" >"$T/o" 2>&1 || bad "edit --set-env $k" "$(head -2 "$T/o")"
done < "$T/esc.env"
v get EscItem --reveal >"$T/rev" 2>&1
res=$(python3 -I "$T/esc.py" check "$T/rev")
spell=$(echo "$res" | grep '^INFO-SPELLING' | tr '\n' ' '); res=$(echo "$res" | grep -v '^INFO-SPELLING')
[ -n "$spell" ] && echo "INFO reveal escape spelling differs from 'vault get --help' wording: $spell"
[ -z "$res" ] && ok "get --reveal escapes control/format characters reversibly (vault get --help)" || bad "get --reveal escaping per 'vault get --help'" "$res"
v get EscItem >"$T/o" 2>&1
grep -q "QAESC\|bidi\|literal" "$T/o" && bad "get without --reveal prints secret values" "$(head -5 "$T/o")" || ok "get without --reveal prints none of the hostile secrets"
# Titles, tags and field names with C1, bidi and zero-width characters (05 sanitize_line spirit; the
# CLI help promises escaping only for revealed values, so these are INFO unless raw C0/C1 appear).
C1T="$(python3 -I -c 'import sys; sys.stdout.write("Pay\u009b2Jpal\u202eexe.txt\u200b")')"
v add --title "$C1T" --tag "$(python3 -I -c 'import sys; sys.stdout.write("tg\u009b1m")')" >/dev/null 2>&1
for c in "list" "get $C1T" "get $C1T --ids"; do
  # shellcheck disable=SC2086
  if [ "$c" = "list" ]; then v list >"$T/o" 2>&1; elif [ "$c" = "get $C1T" ]; then v get "$C1T" >"$T/o" 2>&1; else v get "$C1T" --ids >"$T/o" 2>&1; fi
  r=$(python3 -I "$T/esc.py" rawcheck "$T/o")
  case "$r" in *U+009B*|*U+001B*) bad "'${c%% *}' prints a raw C1 CSI from a title or tag" "$r";; "") ok "'${c%% *}' prints no raw control/format characters from a hostile title";; *) echo "INFO '${c%% *}' prints raw format characters $r";; esac
done
# ---- KDF floor (00 phase 1: "`vault init --kdf-test-params` is hidden from `--help` and requires
# `VAULT_DEV_KDF=1`, opening a vault whose KDF is below the recommended floor ... prints a one-line
# warning on stderr")
for envv in unset 0 true yes 2; do
  rm -rf "$T/kf.vault"
  if [ "$envv" = unset ]; then env -u VAULT_DEV_KDF "$V" --vault "$T/kf.vault" --password-env MPW init --kdf-test-params >"$T/o" 2>&1; else VAULT_DEV_KDF=$envv "$V" --vault "$T/kf.vault" --password-env MPW init --kdf-test-params >"$T/o" 2>&1; fi
  rc=$?
  [ $rc -ne 0 ] && [ ! -e "$T/kf.vault/vault.bin" ] && ok "init --kdf-test-params refused with VAULT_DEV_KDF=$envv" || bad "init --kdf-test-params with VAULT_DEV_KDF=$envv" "rc=$rc $(head -2 "$T/o")"
done
("$V" --help; "$V" init --help) 2>&1 | grep -qi "kdf-test" && bad "--kdf-test-params shows in --help" || ok "--kdf-test-params hidden from --help"
export VAULT_FILE="$T/esc.vault"
for c in list "get EscItem" "add --title Floor"; do
  # shellcheck disable=SC2086
  v $c >/dev/null 2>"$T/e"; n=$(grep -c . "$T/e")
  [ "$n" = 1 ] && ok "below-floor vault: '$c' prints exactly one stderr line" || bad "below-floor warning for '$c'" "stderr lines: $n: $(head -3 "$T/e" | tr '\n' '|')"
done
rm -rf "$T/real.vault"
"$V" --vault "$T/real.vault" --password-env MPW init >"$T/o" 2>&1 || bad "init with calibrated KDF" "$(head -2 "$T/o")"
"$V" --vault "$T/real.vault" --password-env MPW list >/dev/null 2>"$T/e"
[ ! -s "$T/e" ] && ok "calibrated vault: list prints nothing on stderr" || bad "calibrated vault prints a KDF warning" "$(head -2 "$T/e")"
rm -rf "$T/real.vault"
# ---- TOTP period cap (02 totp: "a URI outside that range is `InvalidUri`")
for per in 301 999999 0; do
  VAULT_ITEM_TOTP="otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=$per" v add --title "TP$per" --totp-field >"$T/o" 2>&1; arc=$?
  v totp "TP$per" >"$T/o2" 2>&1; trc=$?
  if [ $arc -ne 0 ] || [ $trc -ne 0 ]; then ok "period=$per: add rc $arc, totp rc $trc (no code shown)"; else bad "period=$per accepted and a code printed" "$(head -1 "$T/o2")"; fi
done
VAULT_ITEM_TOTP="otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=300" v add --title TP300 --totp-field >/dev/null 2>&1
code=$(v totp TP300 2>/dev/null | tr -dc '0-9' | head -c 6)
exp=$(python3 -I -c '
import hmac,hashlib,struct,time,base64
k=base64.b32decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
c=int(time.time())//300
h=hmac.new(k,struct.pack(">Q",c),hashlib.sha1).digest()
o=h[-1]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))')
[ "$code" = "$exp" ] && ok "period=300 code matches independent HMAC" || bad "period=300 code" "cli=$code expected=$exp"
# ---- 2026-12-23 (removal of formats 1 to 4, package 5c): the format 3 checks (`vault upgrade` of a
# version 2 file) removed; the two names below are used further on.
FIXD="$ROOT/crates/vault-core/tests/fixtures"
export FPW27="correct horse battery staple"
# ---- 2026-11-30 format 4 (new checks c4-01..c4-04). 01 §1 "new vaults are written as 4";
# 01 §9 "Version 3": "the CLI never upgrades on its own: a command on an older file leaves its
# version alone and prints \"upgrade available (to 3): run `vault upgrade`\"" (the target is now 4,
# 01 §9 "Version 4": "the CLI through `vault upgrade`").
fv4() { xxd -s 4 -l 2 -p "$1"; }
export VAULT_FILE="$T/i4.vault"
v init --kdf-test-params >/dev/null 2>&1
[ "$(fv4 "$VAULT_FILE/vault.bin")" = "0005" ] && ok "c4-01 vault init writes version 5 (current since 2026-12-19)" || bad "c4-01 vault init version" "$(fv4 "$VAULT_FILE/vault.bin")"
# 2026-12-23 (removal of formats 1 to 4, package 5c): c4-02..c4-04 (hint and `vault upgrade` on
# v2-basic and v3-basic) removed. 2026-12-23 (package 9): c4-01b (no upgrade hint) removed with
# the hint and `vault upgrade`.
# ---- old `<pkg>/backups` entry (2026-12-01): never read, written or reported; the CLI backs up to the root
export VAULT_FILE="$T/pb.vault"
export VAULT_BACKUPS_DIR="$T/bk-pb"
v init --kdf-test-params >/dev/null 2>&1
rm -rf "$VAULT_FILE/backups"; printf 'planted' >"$VAULT_FILE/backups"
v add --title PlantedB >"$T/o" 2>"$T/e"; rc=$?
v list >"$T/o2" 2>/dev/null; saved=0; grep -q PlantedB "$T/o2" && saved=1
if [ $rc -eq 0 ] && [ $saved = 1 ]; then ok "old package backups file: add succeeds and saves"; else bad "old package backups file: add" "rc=$rc saved=$saved $(head -2 "$T/e")"; fi
grep -qi "backup" "$T/e" && bad "old package backups file: add mentions backups" "stderr: $(head -2 "$T/e")" || ok "old package backups file: no backup warning"
[ "$(cat "$VAULT_FILE/backups")" = planted ] && ok "old package backups file left in place by the CLI" || bad "CLI touched the old package backups file" ""
ls "$(bkd)"/*.vault.bin >/dev/null 2>&1 && ok "snapshot written to the backups root" || bad "no snapshot in the backups root" "$(ls -R "$VAULT_BACKUPS_DIR" 2>&1 | head -5)"
export VAULT_FILE="$T/main.vault"
export VAULT_BACKUPS_DIR="$T/bkroot"

# ---- exit code with stderr a closed pipe (2026-11-29) ------------------------------------------
# Security review 2026-11-28 L-43: "The CLI exits 0 on any failure when stderr is a closed pipe";
# fix "ignore the write error on stderr and keep the real exit code". No spec sentence states it;
# the CLI contract (00-overview vault-cli line) is that a failure gives a non-zero exit code. Each
# failing command runs with stdout to /dev/null and stderr into a pipe whose reader has already
# exited (the 0.3 s sleep lets `true` close it first); its exit code must equal the control run
# with stderr to /dev/null, and be non-zero.
closed_stderr_rc() {
  local f="$T/closed-rc"
  rm -f "$f"
  { sleep 0.3; "$@" >/dev/null; echo $? >"$f"; } 2>&1 | true
  cat "$f" 2>/dev/null || echo missing
}
check_closed_stderr() {
  local label="$1"; shift
  "$@" >/dev/null 2>/dev/null; local ctl=$?
  local got; got=$(closed_stderr_rc "$@")
  if [ "$ctl" -ne 0 ] && [ "$got" = "$ctl" ]; then ok "closed stderr keeps the exit code: $label ($got)"
  else bad "closed stderr keeps the exit code: $label" "control rc=$ctl, closed-pipe rc=$got"; fi
}
check_closed_stderr "wrong password" env CLOSEDPW="not-the-Right-one-99" "$V" --password-env CLOSEDPW list
check_closed_stderr "missing item" "$V" --password-env MPW get "no-such-item-$$"
check_closed_stderr "export into a missing folder" "$V" --password-env MPW export --out "$T/no-such-dir/x.csv" --yes
check_closed_stderr "nonexistent vault" "$V" --vault "$T/never.vault" --password-env MPW list

# =====================================================================================
# 2026-11-30 (bug hunt on format 4): export publish, upgrade from 1, no KeePass, broken .lock,
# hostile files, concurrent writers on a version 4 vault. Written from the specs before the source.
# =====================================================================================
export VAULT_FILE="$T/e30.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title ExportMe --username u30 >/dev/null 2>&1
mkdir -p "$T/out30"
# 00 phase 1: "`vault export` syncs its output to disk and removes a partial file on a failed write";
# CLI help: "--force  Overwrite --out if it already exists" (no-replace publish otherwise).
printf 'precious\n' >"$T/out30/x.csv"
v export --out "$T/out30/x.csv" --yes >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ "$(cat "$T/out30/x.csv")" = precious ]; then ok "c30-01 export refuses to replace an existing --out without --force"; else bad "c30-01 export replaced an existing file" "rc=$rc $(head -c 80 "$T/out30/x.csv")"; fi
v export --out "$T/out30/x.csv" --yes --force >"$T/o" 2>&1; rc=$?
if [ $rc -eq 0 ] && grep -q ExportMe "$T/out30/x.csv"; then ok "c30-02 export --force replaces it"; else bad "c30-02 export --force" "rc=$rc $(head -2 "$T/o")"; fi
left=$(ls -A "$T/out30" | grep -v '^x.csv$' | tr '\n' ' ')
[ -z "$left" ] && ok "c30-03 no hidden temp left beside a successful export" || bad "c30-03 leftovers beside the export" "$left"
echo "INFO c30 export file mode $(mode "$T/out30/x.csv")"
mkdir -p "$T/ro30"; chmod 500 "$T/ro30"
v export --out "$T/ro30/y.csv" --yes >"$T/o" 2>&1; rc=$?
left=$(ls -A "$T/ro30" | tr '\n' ' ')
chmod 700 "$T/ro30"
if [ $rc -ne 0 ] && [ -z "$left" ]; then ok "c30-04 export into a read-only folder fails and leaves nothing"; else bad "c30-04 export into a read-only folder" "rc=$rc left=[$left]"; fi
# a stale hidden temp from an interrupted export, named like the app's (05 §2.5 `.vault-export-<8 hex>.tmp`)
printf 'stale plaintext' >"$T/out30/.vault-export-deadbeef.tmp"; touch -t 202601010000 "$T/out30/.vault-export-deadbeef.tmp"
v export --out "$T/out30/z.csv" --yes >/dev/null 2>&1
if [ -e "$T/out30/.vault-export-deadbeef.tmp" ]; then echo "INFO c30 a stale .vault-export-*.tmp beside the output is not removed by the next CLI export (the CLI may use another name)"; else echo "INFO c30 a stale .vault-export-*.tmp was removed by the next export"; fi
ls -A "$T/out30" | sed 's/^/INFO c30 out folder: /'

# 2026-12-23 (removal of formats 1 to 4, package 5c): c30-05 and c30-06 (`vault upgrade` of
# v1-basic and of a current vault) removed.

# 02 "import / export": KeePass import removed with the `kdbx` feature (2026-11-29).
v import --format kdbx --in "$T/out30/x.csv" >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && ok "c30-07 import --format kdbx refused (rc $rc)" || bad "c30-07 import --format kdbx accepted" "$(head -2 "$T/o")"
feats=$(cd "$ROOT" && cargo metadata --format-version 1 --no-deps --offline 2>/dev/null | python3 -I -c 'import json,sys; m=json.load(sys.stdin); print(" ".join(sorted(next(p for p in m["packages"] if p["name"]=="vault-core")["features"])))')
case " $feats " in *" kdbx "*) bad "c30-08 vault-core still has a kdbx feature" "$feats";; *) ok "c30-08 vault-core features [$feats] have no kdbx";; esac
kp=$(cd "$ROOT" && cargo tree --workspace -e normal --offline 2>/dev/null | grep -ci keepass)
[ "$kp" = "0" ] && ok "c30-09 no keepass crate in the workspace tree" || bad "c30-09 keepass in the tree" "$kp lines"

# 03 §4 L-33: "`open`, save and restore report either as `UnsafePackageEntry(<package>/.lock | vault.bin)`".
export VAULT_FILE="$T/l30.vault"
v init --kdf-test-params >/dev/null 2>&1
h0=$(shasum "$VAULT_FILE/vault.bin")
rm -f "$VAULT_FILE/.lock"; mkdir "$VAULT_FILE/.lock"
v list >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && grep -q "\.lock" "$T/o"; then ok "c30-10 a directory .lock: list fails naming .lock"; else bad "c30-10 directory .lock" "rc=$rc $(head -2 "$T/o")"; fi
v add --title WithBrokenLock >"$T/o" 2>&1; rc=$?
[ $rc -ne 0 ] && [ "$h0" = "$(shasum "$VAULT_FILE/vault.bin")" ] && ok "c30-11 a directory .lock: add fails, vault.bin untouched" || bad "c30-11 add with a directory .lock" "rc=$rc"
grep -q "$T" "$T/o" && echo "INFO c30 the .lock error prints the full package path" || true
rmdir "$VAULT_FILE/.lock"
v list >/dev/null 2>&1 && ok "c30-12 works again once .lock is gone" || bad "c30-12 after removing .lock" ""

# hostile files through the CLI: bounded one-line errors, no panic
# 2026-12-23 (removal of formats 1 to 4, package 5c): c30-13 (made from `v4-basic.vault`) removed;
# c5h-01 below makes the same four files from `v5-basic.vault`.
# 2026-12-23 (removal of formats 1 to 4, package 4g): the same hostile files made from the committed
# `v5-basic.vault` (c30-13 starts from `v4-basic.vault`; its "v5" case relabels a 4 to 5): a header_len
# past EOF, an indefinite body array, the file relabelled above the current version (6), 257 slots.
for case in hdrlen indefbody v6 slots257; do
  rm -rf "$T/h5.vault"; mkdir -p "$T/h5.vault"
  python3 -I - "$T/h5.vault/vault.bin" "$FIXD/v5-basic.vault" "$case" <<'PY5'
import sys, struct
out, src, case = sys.argv[1], sys.argv[2], sys.argv[3]
b = bytearray(open(src, 'rb').read())
assert b[4:6] == b'\x00\x05'
hl = struct.unpack('>I', b[6:10])[0]
if case == 'hdrlen':
    b[6:10] = struct.pack('>I', 0xFFFFFFF0)
elif case == 'indefbody':
    body = b[10+hl:]
    assert 0x81 <= body[0] <= 0x97
    b = b[:10+hl] + bytes([0x9f]) + body[1:] + bytes([0xff])
elif case == 'v6':
    b[4:6] = struct.pack('>H', 6)
elif case == 'slots257':
    h = bytes(b[10:10+hl])
    i = h.find(b'\x65slots')
    assert i >= 0
    newslots = b'\x99\x01\x01' + b''.join(b'\xa2\x62id\x50' + bytes([k % 256]) * 15 + bytes([k // 256]) + b'\x64kind\x65hwkey' for k in range(257))
    h2 = h[:i] + b'\x65slotz' + h[i+6:]
    assert 0xa0 <= h2[0] <= 0xb7
    h2 = bytes([h2[0] + 1]) + h2[1:] + b'\x65slots' + newslots
    b = b[:6] + struct.pack('>I', len(h2)) + h2 + b[10+hl:]
open(out, 'wb').write(bytes(b))
PY5
  chmod 600 "$T/h5.vault/vault.bin"
  "$V" --vault "$T/h5.vault" --password-env FPW27 list >"$T/o" 2>&1; rc=$?
  len=$(wc -c <"$T/o" | tr -d ' ')
  if [ $rc -ne 0 ] && ! grep -qi panick "$T/o" && [ "$len" -lt 600 ]; then ok "c5h-01 hostile file at 5 ($case): rc $rc, no panic, $len bytes of output"; else bad "c5h-01 hostile file at 5 ($case)" "rc=$rc len=$len $(head -c 200 "$T/o")"; fi
  echo "INFO c5h $case: $(head -1 "$T/o" | sed "s|$T|<tmp>|g" | cut -c1-160)"
done

# 03 §2: concurrent CLI writers on a version 4 vault: every add survives, the file stays 4.
export VAULT_FILE="$T/cw30.vault"
v init --kdf-test-params >/dev/null 2>&1
for k in 1 2 3 4 5 6 7 8 9 10; do ( v add --title "conc30-$k" >/dev/null 2>"$T/cw30-$k.err" ) & done; wait
n=$(v list 2>/dev/null | grep -c "conc30-")
if [ "$n" = 10 ] && [ "$(fv4 "$VAULT_FILE/vault.bin")" = "0005" ]; then ok "c30-14 10 concurrent adds on a new (v5) vault: all 10 kept, version 5"; else bad "c30-14 concurrent adds" "kept $n, version $(fv4 "$VAULT_FILE/vault.bin"); $(cat "$T"/cw30-*.err | head -3)"; fi
export VAULT_FILE="$T/main.vault"

# Found in the step-4 source read (bug hunt 2026-11-30, F1): 01 §1 parse bounds "before any part of
# a file is decoded into a value tree ... an allocation-free walk ... rejects"; "the worst
# structurally valid 64 MiB files parse in about 1 s at under 100 MiB". A per-file conflict copy
# whose first record repeats the known key "t" 10 million times (about 30 MiB) is read by
# `vault sync` before any key is used; peak RSS must stay under 300 MB.
rm -rf "$T/d30.vault"
v --vault "$T/d30.vault" init --kdf-test-params >/dev/null 2>&1
python3 -I - "$T/d30.vault" <<'PY'
import sys, struct, os
pkg = sys.argv[1]
b = open(os.path.join(pkg, 'vault.bin'), 'rb').read()
hl = struct.unpack('>I', b[6:10])[0]
n = 10_000_000
rec = bytes([0xba]) + struct.pack('>I', n) + b'\x61t\x00' * n
open(os.path.join(pkg, 'vault 2.bin'), 'wb').write(b[:10+hl] + b'\x82' + rec + b'\xa1\x61t\x68manifest')
PY
/usr/bin/time -l "$V" --vault "$T/d30.vault" --password-env MPW sync >"$T/o" 2>&1; rc=$?
rss=$(awk '/maximum resident set size/ {print int($1/1048576)}' "$T/o")
secs=$(awk '/ real / {print $1}' "$T/o")
if [ "${rss:-99999}" -lt 300 ]; then ok "c30-15 a 30 MiB conflict copy with repeated record keys: peak ${rss} MB"; else bad "c30-15 a 30 MiB conflict copy with repeated record keys parses into a value tree before refusal" "peak ${rss} MB, ${secs} s, rc $rc"; fi
rm -rf "$T/d30.vault"


# ---- 2026-12-05 (bug hunt on the waves since 2026-11-30) ----------------------------------
# 03 §1 "Each Mac keeps its own backups of a vault in a local folder"; §4 "Take a snapshot only
# when ... the newest snapshot ... is at least 1 hour old or none exists".
export VAULT_FILE="$T/hr05.vault"
v init --kdf-test-params >/dev/null 2>&1
# 03 §4 first snapshot at unlock (2026-12-06): the first command that unlocks a vault with no snapshot
# writes one of the file as opened (it does not count for the hour in that process), and its own save
# takes one holding the change: exactly 2 after the first add, still 2 after later adds, `get`/`list` add none.
pre05=$(md5 -q "$VAULT_FILE/vault.bin")
v add --title "hr05-1" >/dev/null 2>&1
post05=$(md5 -q "$VAULT_FILE/vault.bin")
idd="$VAULT_BACKUPS_DIR/$(python3 -I - "$VAULT_FILE/vault.bin" <<'PY'
import sys, struct, uuid
b = open(sys.argv[1], 'rb').read(); hl = struct.unpack('>I', b[6:10])[0]; h = b[10:10+hl]
i = h.find(b'vault_id') + 8 + 1
print(uuid.UUID(bytes=h[i:i+16]))
PY
)"
snaps05() { ls "$idd" 2>/dev/null | grep -v -- '-unsaved' | grep -v -- '-damaged' | grep '\.vault\.bin$'; }
ns1=$(snaps05 | wc -l | tr -d ' ')
# Oldest first: by second, then by the `-N` suffix (absent = 1); the two may share a second or not.
order05=$(snaps05 | awk '{ n = $0; sub(/\.vault\.bin$/, "", n); q = 1; if (match(n, /-[0-9]+$/) && n ~ /Z-[0-9]+$/) { q = substr(n, RSTART + 1); sub(/-[0-9]+$/, "", n) } printf "%s %d %s\n", n, q, $0 }' | sort -k1,1 -k2,2n | awk '{print $3}')
older05=$(echo "$order05" | sed -n 1p); newer05=$(echo "$order05" | sed -n 2p)
sm1=bad; [ "$ns1" = 2 ] && [ "$(md5 -q "$idd/$older05")" = "$pre05" ] && [ "$(md5 -q "$idd/$newer05")" = "$post05" ] && sm1=ok
list05=$(snaps05)
for k in 2 3 4; do v add --title "hr05-$k" >/dev/null 2>&1; done
v get hr05-1 >/dev/null 2>&1; v list >/dev/null 2>&1
ns=$(snaps05 | wc -l | tr -d ' ')
if [ "$sm1" = ok ] && [ "$ns" = 2 ] && [ "$(snaps05)" = "$list05" ] && [ ! -e "$VAULT_FILE/backups" ]; then ok "c5-01 first add: two snapshots (file before, file after); three more adds, get, list: still two, local folder only"; else bad "c5-01 hourly rule through the CLI" "after first add: snapshots=$ns1 state-match=$sm1; at end snapshots=$ns; $(ls -la "$idd" "$VAULT_FILE" 2>&1 | head -12)"; fi
[ "$(mode "$idd")" = "700" ] && [ "$(stat -f %Lp "$idd"/*.vault.bin | sort -u)" = "600" ] && ok "c5-02 local backups folder 0700, files 0600" || bad "c5-02 backups modes" "$(ls -la "$idd")"

# 03 §6 discard rule through `vault sync`: provider copies (vault N.bin with N >= 2, Dropbox
# "(… conflicted copy …)", "<name> N.vault") merged then deleted; "vault 1.bin" and a user copy kept.
# own directory: other vaults beside it would be reported as foreign siblings
mkdir -p "$T/dr05"; export VAULT_FILE="$T/dr05/hr05.vault"
v init --kdf-test-params >/dev/null 2>&1; v add --title dr05-base >/dev/null 2>&1
mk_copy() { # $1 = title, $2 = destination file (vault.bin bytes)
  rm -rf "$T/stage05.vault"; cp -R "$VAULT_FILE" "$T/stage05.vault"
  v --vault "$T/stage05.vault" add --title "$1" >/dev/null 2>&1
  cp "$T/stage05.vault/vault.bin" "$2"
}
mk_copy "dr05-a" "$VAULT_FILE/vault 2.bin"
mk_copy "dr05-b" "$VAULT_FILE/vault (Other Mac's conflicted copy 2026-12-05).bin"
mk_copy "dr05-c" "$VAULT_FILE/vault 1.bin"
rm -rf "$T/stage05.vault"; cp -R "$VAULT_FILE" "$T/stage05.vault"; rm -f "$T/stage05.vault/vault "*.bin
v --vault "$T/stage05.vault" add --title "dr05-d" >/dev/null 2>&1
mv "$T/stage05.vault" "$T/dr05/hr05 2.vault"
v sync >"$T/o" 2>&1; rc=$?
v list >"$T/l" 2>&1
miss=""; for x in a b c d; do grep -q "dr05-$x" "$T/l" || miss="$miss $x"; done
left="$(ls "$VAULT_FILE" | tr '\n' '|')"
if [ -z "$miss" ] && [ ! -e "$VAULT_FILE/vault 2.bin" ] && [ ! -e "$VAULT_FILE/vault (Other Mac's conflicted copy 2026-12-05).bin" ] && [ -e "$VAULT_FILE/vault 1.bin" ] && [ ! -e "$T/dr05/hr05 2.vault/vault.bin" ] && [ $rc = 0 ]; then ok "c5-03 vault sync: provider copies merged and deleted, vault 1.bin kept (rc $rc)"; else bad "c5-03 discard rule via vault sync" "rc=$rc missing:$miss left:$left $(head -3 "$T/o")"; fi
echo "INFO c5-03 second sync rc: $(v sync >/dev/null 2>&1; echo $?) (vault 1.bin is a Generic copy, merged silently after a restart)"

# 03 §8: "A fresh process has verified nothing and never heals": a one-bit slot flip makes every
# CLI command fail, the file stays as it is and nothing is written as -damaged.
export VAULT_FILE="$T/fh05.vault"
v init --kdf-test-params >/dev/null 2>&1; v add --title fh05 >/dev/null 2>&1
python3 -I - "$VAULT_FILE/vault.bin" <<'PY'
import sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read())
i = b.find(b'wrapped_key') + 11 + 2 + 3
b[i] ^= 1; open(p, 'wb').write(b)
PY
before=$(shasum "$VAULT_FILE/vault.bin")
v list >"$T/o" 2>&1; rc1=$?
v add --title fh05-2 >"$T/o2" 2>&1; rc2=$?
after=$(shasum "$VAULT_FILE/vault.bin")
ndmg=$(ls "$VAULT_BACKUPS_DIR"/*/ 2>/dev/null | grep -c -- '-damaged')
if [ $rc1 -ne 0 ] && [ $rc2 -ne 0 ] && [ "$before" = "$after" ] && [ "$ndmg" = 0 ] && ! grep -q "$MPW" "$T/o" "$T/o2"; then ok "c5-04 fresh CLI process over a slot flip: refuses, writes nothing"; else bad "c5-04 slot flip through the CLI" "rc $rc1/$rc2 changed=$([ "$before" = "$after" ] && echo no || echo yes) damaged=$ndmg $(head -2 "$T/o")"; fi
echo "INFO c5-04 message: $(head -1 "$T/o" | sed "s|$T|<tmp>|g" | cut -c1-200)"

# 03 §2 + §4: concurrent writers on one vault: 8 adds and 2 syncs at once; every add kept, every
# file in the local folder opens (a snapshot is "a complete, independently-openable" file).
export VAULT_FILE="$T/cc05.vault"
v init --kdf-test-params >/dev/null 2>&1
for k in 1 2 3 4 5 6 7 8; do ( v add --title "cc05-$k" >/dev/null 2>"$T/cc05-$k.err" ) & done
( v sync >/dev/null 2>&1 ) & ( v sync >/dev/null 2>&1 ) & wait
n=$(v list 2>/dev/null | grep -c "cc05-")
badf=0
for f in "$VAULT_BACKUPS_DIR"/*/cc05-*.vault.bin; do
  [ -e "$f" ] || continue
  rm -rf "$T/chk05.vault"; mkdir "$T/chk05.vault"; cp "$f" "$T/chk05.vault/vault.bin"
  VAULT_BACKUPS_DIR="$T/chkroot05" v --vault "$T/chk05.vault" list >/dev/null 2>&1 || badf=$((badf+1))
done
rm -rf "$T/chk05.vault" "$T/chkroot05"
if [ "$n" = 8 ] && [ $badf = 0 ]; then ok "c5-05 8 concurrent adds + 2 syncs: all kept, every local backup opens"; else bad "c5-05 concurrent writers" "kept $n; unopenable backups $badf; $(cat "$T"/cc05-*.err | head -3)"; fi

# 03 §4 (security scan 2026-12-04): "The <name> part of a backup file name is the package name cut
# to at most 197 bytes" so every name stays within 255 bytes; a 230-character package works.
LN="$(python3 -c 'print("n"*230)')"
export VAULT_FILE="$T/$LN.vault"
v init --kdf-test-params >"$T/o" 2>&1; v add --title ln05 >>"$T/o" 2>&1; rc=$?
longest=$(ls "$VAULT_BACKUPS_DIR"/*/ | awk '{ if (length($0) > m) m = length($0) } END { print m+0 }')
if [ $rc = 0 ] && [ "$longest" -le 255 ] && ! grep -q "backup failed" "$T/o"; then ok "c5-06 230-character package: add ok, backup names <= 255 bytes ($longest)"; else bad "c5-06 long package name" "rc=$rc longest=$longest $(head -3 "$T/o")"; fi
rm -rf "$VAULT_FILE"

# 03 §4: a symlinked local <vault id> folder is refused (UnsafePackageDir); 00 "every mutating
# command ... prints each sync error raised by its save ... to stderr as a one-line `warning: …`
# without changing the exit code".
export VAULT_FILE="$T/sl05.vault"
SLR="$T/slroot05"; mkdir -p "$SLR" "$T/elsewhere05"
VAULT_BACKUPS_DIR="$SLR" v init --kdf-test-params >/dev/null 2>&1
id05=$(ls "$SLR" 2>/dev/null | head -1)
if [ -n "$id05" ]; then rm -rf "$SLR/$id05"; else id05=$(python3 -I - "$VAULT_FILE/vault.bin" <<'PY'
import sys, struct, uuid
b = open(sys.argv[1], 'rb').read(); hl = struct.unpack('>I', b[6:10])[0]; h = b[10:10+hl]
i = h.find(b'vault_id') + 9
print(uuid.UUID(bytes=h[i:i+16]))
PY
); fi
ln -s "$T/elsewhere05" "$SLR/$id05"
VAULT_BACKUPS_DIR="$SLR" v add --title sl05 >"$T/o" 2>&1; rc=$?
nw=$(grep -c '^warning: backup failed' "$T/o")
if [ $rc = 0 ] && [ "$nw" -ge 1 ] && [ -z "$(ls "$T/elsewhere05")" ]; then ok "c5-07 symlinked local backups folder: warning, rc 0, nothing written through the link"; else bad "c5-07 symlinked backups folder" "rc=$rc warnings=$nw elsewhere=$(ls "$T/elsewhere05" | head -3) $(head -2 "$T/o")"; fi
echo "INFO c5-07 warning: $(grep '^warning: backup' "$T/o" | head -1 | sed "s|$T|<tmp>|g" | cut -c1-200)"
export VAULT_FILE="$T/main.vault"

# Security scan 2026-12-05 finding 71: a full UUID is only ever an id; a deleted item's UUID must
# not fall through to a live item titled with that UUID.
v add --title Victim71 --username a >/dev/null 2>&1
vid71=$(v get Victim71 2>/dev/null | sed -n 's/^id: *//p')
v rm "$vid71" >/dev/null 2>&1
v add --title "$vid71" --username b >/dev/null 2>&1
b71=$(v get "$vid71" 2>&1)
v get "$vid71" >"$T/o" 2>&1; rc1=$?
v edit "$vid71" --set username=evil >>"$T/o" 2>&1; rc2=$?
v rm "$vid71" >>"$T/o" 2>&1; rc3=$?
if [ $rc1 -ne 0 ] && [ $rc2 -ne 0 ] && [ $rc3 -ne 0 ] && [ "$(grep -c "item $vid71 is deleted" "$T/o")" = 3 ] && ! grep -q evil "$T/o"; then ok "c5-08 deleted UUID is never a title lookup: get/edit/rm refuse with 'is deleted'"; else bad "c5-08 deleted UUID fell through" "rc=$rc1/$rc2/$rc3 $(head -3 "$T/o")"; fi

# Same finding, short form: the 8-character prefix of a deleted item's id must not resolve to a
# live item titled with that prefix (ambiguous), and alone it reports 'is deleted'.
v add --title Victim71b --username a >/dev/null 2>&1
vid71b=$(v get Victim71b 2>/dev/null | sed -n 's/^id: *//p')
p71b="${vid71b:0:8}"
v rm "$vid71b" >/dev/null 2>&1
v get "$p71b" >"$T/o1" 2>&1; rc1=$?
v add --title "$p71b" --username b >/dev/null 2>&1
v get "$p71b" >"$T/o" 2>&1; rc2=$?
if [ $rc1 -ne 0 ] && grep -q "item $vid71b is deleted" "$T/o1" && [ $rc2 -ne 0 ] && grep -q "ambiguous" "$T/o" && grep -q "$vid71b (deleted)" "$T/o" && ! grep -q Victim71b "$T/o"; then ok "c5-09 deleted id prefix: 'is deleted' alone, ambiguous next to a live title match"; else bad "c5-09 deleted prefix" "rc=$rc1/$rc2 $(head -3 "$T/o1") | $(head -3 "$T/o")"; fi

# =============================================================================================
# Bug hunt 2026-12-07 (c7-*): written from 00 Phase 1 CLI line, 02, 03 §4 before reading the code.
# =============================================================================================
mkdir -p "$T/c7"; export VAULT_FILE="$T/c7/c7.vault"
v init --kdf-test-params >/dev/null 2>&1

# 00 Phase 1 (finding 71): "an item argument that parses as a full UUID is only ever an id (... an
# unknown one the not-found error, never a title lookup)". A live item titled with an unknown UUID
# (hyphenated, upper case, and the 32-hex simple form) must not be found through that string.
u7=$(python3 -c 'import uuid; print(uuid.uuid4())')
U7=$(echo "$u7" | tr a-f A-F); s7=$(echo "$u7" | tr -d -)
res=""
for form in "$u7" "$U7" "$s7"; do
  v add --title "$form" --username victim7 >/dev/null 2>&1
  v get "$form" >"$T/o" 2>&1; rc=$?
  if [ $rc -eq 0 ] && grep -q victim7 "$T/o"; then res="$res $form:title-lookup"; fi
  v rm "$form" >/dev/null 2>&1   # same rule: must not delete the titled item either
done
nl=$(v list 2>/dev/null | grep -c -e "$u7" -e "$U7" -e "$s7")
if [ -z "$res" ] && [ "$nl" = 3 ]; then ok "c7-01 an unknown full UUID (3 spellings) is never a title lookup; rm leaves the titled items"; else bad "c7-01 full UUID fell through to a title" "lookups:$res; titled items left: $nl/3"; fi

# 00 Phase 1 (finding 59): "`vault attach get` decrypts into a hidden private temp beside the target
# (`.vault-attach-<16 hex>.tmp`) and gives the file its name, without replacing anything, only after
# the whole attachment has authenticated, and a later CLI write into that folder removes such a temp
# left by a killed run once it is 10 minutes old".
v add --title att7 >/dev/null 2>&1
head -c 3000000 /dev/urandom >"$T/c7/blob.in"
aid7=$(v attach add att7 "$T/c7/blob.in" 2>/dev/null | tail -1)
mkdir -p "$T/c7/out"
echo keep >"$T/c7/out/exists.bin"
v attach get att7 "$aid7" "$T/c7/out/exists.bin" >"$T/o" 2>&1; rc1=$?
ln -s "$T/c7/elsewhere.bin" "$T/c7/out/dangling.bin"
v attach get att7 "$aid7" "$T/c7/out/dangling.bin" >"$T/o2" 2>&1; rc2=$?
v attach get att7 "$aid7" "$T/c7/out/new.bin" >"$T/o3" 2>&1; rc3=$?
tmps=$(ls -a "$T/c7/out" | grep -c '^\.vault-attach-')
if [ $rc1 -ne 0 ] && [ "$(cat "$T/c7/out/exists.bin")" = keep ] && [ $rc2 -ne 0 ] && [ ! -e "$T/c7/elsewhere.bin" ] \
   && [ $rc3 -eq 0 ] && cmp -s "$T/c7/blob.in" "$T/c7/out/new.bin" && [ "$(mode "$T/c7/out/new.bin")" = 600 ] && [ "$tmps" = 0 ]; then
  ok "c7-02 attach get: existing file and dangling symlink refused untouched; new file 0600, exact, no temp left"
else bad "c7-02 attach get publication" "rc=$rc1/$rc2/$rc3 exists=$(cat "$T/c7/out/exists.bin") elsewhere=$([ -e "$T/c7/elsewhere.bin" ] && echo written || echo no) mode=$(mode "$T/c7/out/new.bin" 2>/dev/null) temps=$tmps $(head -1 "$T/o2")"; fi
echo "INFO c7-02 refusal texts: $(grep -v "below the recommended" "$T/o" | head -1 | sed "s|$T|<tmp>|g" | cut -c1-160) | $(grep -v "below the recommended" "$T/o2" | head -1 | sed "s|$T|<tmp>|g" | cut -c1-160)"
# stale temps: 11 minutes old removed by a later write into that folder, 5 minutes old and odd names kept
mkdir -p "$T/c7/st"
for n in .vault-attach-0123456789abcdef.tmp .vault-attach-fedcba9876543210.tmp .vault-attach-0123.tmp .vault-attach-0123456789abcdeg.tmp; do echo x >"$T/c7/st/$n"; done
touch -t "$(date -v-11M +%Y%m%d%H%M.%S)" "$T/c7/st/.vault-attach-0123456789abcdef.tmp" "$T/c7/st/.vault-attach-0123.tmp" "$T/c7/st/.vault-attach-0123456789abcdeg.tmp"
touch -t "$(date -v-5M +%Y%m%d%H%M.%S)" "$T/c7/st/.vault-attach-fedcba9876543210.tmp"
v attach get att7 "$aid7" "$T/c7/st/out.bin" >"$T/o" 2>&1; rc=$?
left=$(ls -a "$T/c7/st" | grep '^\.vault-attach-' | tr '\n' ' ')
if [ $rc -eq 0 ] && [ ! -e "$T/c7/st/.vault-attach-0123456789abcdef.tmp" ] && [ -e "$T/c7/st/.vault-attach-fedcba9876543210.tmp" ] \
   && [ -e "$T/c7/st/.vault-attach-0123.tmp" ] && [ -e "$T/c7/st/.vault-attach-0123456789abcdeg.tmp" ]; then
  ok "c7-03 stale .vault-attach temp (11 min) removed by a later write; young and non-matching names kept"
else bad "c7-03 stale attach temps" "rc=$rc left: $left"; fi
# a tampered blob: no output file, no temp
bf=$(ls "$VAULT_FILE/attachments/"*.bin | head -1)
python3 -I - "$bf" <<'PY'
import sys
p = sys.argv[1]; b = bytearray(open(p, 'rb').read()); b[len(b) - 100] ^= 1; open(p, 'wb').write(b)
PY
v attach get att7 "$aid7" "$T/c7/out/tampered.bin" >"$T/o" 2>&1; rc=$?
tmps=$(ls -a "$T/c7/out" | grep -c '^\.vault-attach-')
if [ $rc -ne 0 ] && [ ! -e "$T/c7/out/tampered.bin" ] && [ "$tmps" = 0 ]; then ok "c7-04 tampered last chunk: no output file and no temp"; else bad "c7-04 tampered attachment" "rc=$rc out=$([ -e "$T/c7/out/tampered.bin" ] && echo present) temps=$tmps"; fi

# 00 Phase 1 (finding 35, owner decision 2026-12-07): "`--set-env` for secrets: a new field it names is
# created as a password field, a name a same-command `--add` declares is filled instead of doubled,
# by `--set` too, and a `--set` and a `--set-env` naming one field in one command are refused before
# any change".
v add --title env7 --username u7 >/dev/null 2>&1
export SEC7="env-secret-7Qz"
v edit env7 --set-env apikey=SEC7 >"$T/o" 2>&1; rc1=$?
v get env7 >"$T/g" 2>&1
v get env7 --reveal >"$T/r" 2>&1
masked=$( grep -q '^apikey: \*\{4,\}' "$T/g" && ! grep -q "$SEC7" "$T/g" && echo yes)
v edit env7 --add password:pin7 --set-env pin7=SEC7 >"$T/o2" 2>&1; rc2=$?
v edit env7 --add text:note7 --set note7=visible7 >"$T/o3" 2>&1; rc3=$?
v get env7 --reveal >"$T/r2" 2>&1
np=$(grep -c '^pin7:' "$T/r2"); nn=$(grep -c '^note7:' "$T/r2")
if [ $rc1 -eq 0 ] && [ "$masked" = yes ] && grep -q "apikey: $SEC7" "$T/r" && [ $rc2 -eq 0 ] && [ $rc3 -eq 0 ] && [ "$np" = 1 ] && [ "$nn" = 1 ] \
   && grep -q "pin7: $SEC7" "$T/r2" && grep -q "note7: visible7" "$T/r2" && ! grep -q "$SEC7" "$T/o" "$T/o2"; then
  ok "c7-05 --set-env: new field masked (password); --add + --set-env / --set fill one field"
else bad "c7-05 --set-env rules" "rc=$rc1/$rc2/$rc3 masked=$masked pin7=$np note7=$nn $(grep -e apikey -e pin7 -e note7 "$T/g" | tr '\n' '|')"; fi
before=$(shasum "$VAULT_FILE/vault.bin")
v edit env7 --set apikey=plain7 --set-env apikey=SEC7 >"$T/o" 2>&1; rc1=$?
v edit env7 --set APIKEY=plain7 --set-env apikey=SEC7 >"$T/o2" 2>&1; rc2=$?
v edit env7 --title renamed7 --set-env newf=SEC7 --set newf=plain7 >"$T/o3" 2>&1; rc3=$?
v edit env7 --set-env apikey=UNSET_VAR_7 --title renamed7b >"$T/o4" 2>&1; rc4=$?
after=$(shasum "$VAULT_FILE/vault.bin")
if [ $rc1 -ne 0 ] && [ $rc2 -ne 0 ] && [ $rc3 -ne 0 ] && [ $rc4 -ne 0 ] && [ "$before" = "$after" ]; then
  ok "c7-06 --set and --set-env on one field (also differing case, a new name) and an unset variable: refused, file unchanged"
else bad "c7-06 refusal before any change" "rc=$rc1/$rc2/$rc3/$rc4 changed=$([ "$before" = "$after" ] && echo no || echo yes) | $(head -1 "$T/o2") | $(head -1 "$T/o3")"; fi

# 00 Phase 1: "card numbers in default output follow the app's card rule (05 §2.3: non-sensitive kinds
# only; card tag ...)". A card's text `number` (any case) is masked to its last four in default
# output; a non-card item's `number` is not a card number; a password-kind `number` on a card is
# masked by its kind.
v add --template card --title card7 >/dev/null 2>&1
v edit card7 --add text:NUMBER=4111111111117777 >/dev/null 2>&1
v add --title notcard7 >/dev/null 2>&1
v edit notcard7 --add text:number=4111111111118888 >/dev/null 2>&1
v add --template card --title cardpw7 >/dev/null 2>&1
v edit cardpw7 --add password:number=4111111111119999 >/dev/null 2>&1
v edit card7 --tag " CARD " >/dev/null 2>&1
v get card7 >"$T/a" 2>&1; v get notcard7 >"$T/b" 2>&1; v get cardpw7 >"$T/c" 2>&1
if ! grep -q 4111111111117777 "$T/a" && grep -q 7777 "$T/a" && grep -q 4111111111118888 "$T/b" && ! grep -q 4111111111119999 "$T/c"; then
  ok "c7-07 default output: card number masked (upper-case name), non-card number plain, password-kind number masked"
else bad "c7-07 card rule in the CLI" "$(grep -i number "$T/a" "$T/b" "$T/c" | tr '\n' '|')"; fi

# 02 export (finding 34): "The username, url and notes columns never take a field whose kind is
# sensitive ...: a masked field that only a visible column would have carried is in no column".
v add --title exp7 >/dev/null 2>&1
v edit exp7 --add password:username=MASKEDUSER7 --add password:url=MASKEDURL7 --add password:notes=MASKEDNOTE7 >/dev/null 2>&1
v export --out "$T/c7/e.csv" --yes >"$T/o" 2>&1; rc=$?
if [ $rc -eq 0 ] && ! grep -q -e MASKEDUSER7 -e MASKEDURL7 -e MASKEDNOTE7 "$T/c7/e.csv"; then ok "c7-08 CSV export: masked fields named username/url/notes are in no column"; else bad "c7-08 export of masked username/url/notes" "rc=$rc $(grep exp7 "$T/c7/e.csv" | head -2)"; fi
rm -f "$T/c7/e.csv"

# 03 §4 "First snapshot at unlock": "The CLI shares the rule: the first command that unlocks a vault
# without such a snapshot writes one." A read-only `list` on a vault this backups root never saw.
VAULT_BACKUPS_DIR="$T/c7/freshroot" v list >/dev/null 2>&1
n1=$(ls "$T/c7/freshroot"/*/ 2>/dev/null | grep -vc -e unsaved -e damaged)
VAULT_BACKUPS_DIR="$T/c7/freshroot" v get env7 >/dev/null 2>&1
VAULT_BACKUPS_DIR="$T/c7/freshroot" v list >/dev/null 2>&1
n2=$(ls "$T/c7/freshroot"/*/ 2>/dev/null | grep -vc -e unsaved -e damaged)
snap=$(ls -d "$T/c7/freshroot"/*/* 2>/dev/null | head -1)
if [ "$n1" = 1 ] && [ "$n2" = 1 ] && cmp -s "$snap" "$VAULT_FILE/vault.bin"; then ok "c7-09 first read-only command on a fresh root writes one snapshot (exact bytes), later ones none"; else bad "c7-09 CLI first snapshot" "after first list: $n1, after more: $n2; $(ls "$T/c7/freshroot"/*/ 2>&1 | head -3)"; fi

# 00 Phase 1 (finding 59), hostile leftovers: the stale-temp sweep removes "such a temp left by a killed
# run"; an old entry with that name that is a symlink must not take its target with it, and an old
# directory with that name must not be emptied.
mkdir -p "$T/c7/sw" "$T/c7/victim"
echo precious >"$T/c7/victim/file"
ln -s "$T/c7/victim/file" "$T/c7/sw/.vault-attach-1111111111111111.tmp"
mkdir "$T/c7/sw/.vault-attach-2222222222222222.tmp"; echo inner >"$T/c7/sw/.vault-attach-2222222222222222.tmp/inner"
touch -h -t "$(date -v-30M +%Y%m%d%H%M.%S)" "$T/c7/sw/.vault-attach-1111111111111111.tmp"
touch -t "$(date -v-30M +%Y%m%d%H%M.%S)" "$T/c7/sw/.vault-attach-2222222222222222.tmp"
mv "$VAULT_FILE/attachments" "$T/c7/att.bak"; mkdir "$VAULT_FILE/attachments"; chmod 700 "$VAULT_FILE/attachments"
v add --title att7b >/dev/null 2>&1
printf 'small' >"$T/c7/small.in"; aid7b=$(v attach add att7b "$T/c7/small.in" 2>/dev/null | tail -1)
v attach get att7b "$aid7b" "$T/c7/sw/out.bin" >"$T/o" 2>&1; rc=$?
if [ $rc -eq 0 ] && [ "$(cat "$T/c7/victim/file" 2>/dev/null)" = precious ] && [ -e "$T/c7/sw/.vault-attach-2222222222222222.tmp/inner" ]; then
  ok "c7-12 stale-temp sweep: an old symlink with the temp name leaves its target; an old directory is not emptied"
else bad "c7-12 stale-temp sweep on hostile entries" "rc=$rc victim=$(cat "$T/c7/victim/file" 2>&1) dir=$(ls -a "$T/c7/sw/.vault-attach-2222222222222222.tmp" 2>&1 | tr '\n' ' ')"; fi
echo "INFO c7-12 left in folder: $(ls -a "$T/c7/sw" | tr '\n' ' ')"
# a killed run: the temp is hidden, private (0600) and the target never appears
head -c 90000000 /dev/zero >"$T/c7/big.in"
aid7c=$(v attach add att7b "$T/c7/big.in" 2>/dev/null | tail -1)
rm -f "$T/c7/big.in"
mkdir -p "$T/c7/kill"
( v attach get att7b "$aid7c" "$T/c7/kill/big.out" >/dev/null 2>&1 & echo $! >"$T/c7/kill.pid"; wait ) &
for k in $(seq 1 100); do ls -a "$T/c7/kill" | grep -q '^\.vault-attach-' && break; sleep 0.05; done
kill -9 "$(cat "$T/c7/kill.pid")" 2>/dev/null; wait 2>/dev/null
tmpf=$(ls -a "$T/c7/kill" | grep '^\.vault-attach-' | head -1)
if [ -n "$tmpf" ]; then
  if [ ! -e "$T/c7/kill/big.out" ] && [ "$(mode "$T/c7/kill/$tmpf")" = 600 ] && echo "$tmpf" | grep -Eq '^\.vault-attach-[0-9a-f]{16}\.tmp$'; then ok "c7-13 killed attach get: hidden 0600 temp with the specified name, no target"; else bad "c7-13 killed attach get" "temp=$tmpf mode=$(mode "$T/c7/kill/$tmpf") target=$([ -e "$T/c7/kill/big.out" ] && echo present)"; fi
else echo "INFO c7-13 skipped: the run finished before it could be killed ($(ls -a "$T/c7/kill" | tr '\n' ' '))"; fi
rm -rf "$VAULT_FILE/attachments"; mv "$T/c7/att.bak" "$VAULT_FILE/attachments"

# 02 import (findings 70, 32) through the CLI: a 1PUX P-typed username and a card number the card rule
# does not cover are masked in default `get` output; the covered number shows only its last four.
python3 -I - "$T/c7/in.1pux" <<'PY'
import json, sys, zipfile
item = lambda t, cat, det: {"uuid": "u" + t, "createdAt": 1700000000, "updatedAt": 1700000000, "state": "active",
                            "categoryUuid": cat, "details": det, "overview": {"title": t, "url": ""}}
cc = lambda n: {"title": "Number", "value": {"creditCardNumber": n}}
data = {"accounts": [{"vaults": [{"items": [
  item("pux-login7", "001", {"loginFields": [{"value": "SECRETUSER7", "name": "username", "designation": "username", "fieldType": "P"},
                                            {"value": "pw7", "name": "password", "designation": "password", "fieldType": "P"}],
                            "notesPlain": "", "sections": [], "passwordHistory": []}),
  item("pux-card7", "002", {"loginFields": [], "notesPlain": "", "passwordHistory": [],
                            "sections": [{"title": "s", "fields": [cc("4000000000001111"), cc("4000000000002222")]}]}),
]}]}]}
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("export.data", json.dumps(data))
PY
v import --format 1pux --in "$T/c7/in.1pux" >"$T/o" 2>&1; rc=$?
v get pux-login7 >"$T/a" 2>&1; v get pux-card7 >"$T/b" 2>&1
if grep -q 'unsupported format' "$T/o"; then echo "INFO c7-14 skipped: the CLI imports CSV only (00 Phase 1 lists \`import --format csv\`); 1PUX masking is checked in hunt_core_1207 hc7_04/hc7_05"
elif [ $rc -eq 0 ] && ! grep -q SECRETUSER7 "$T/a" && grep -q '^username' "$T/a" && ! grep -q 4000000000001111 "$T/b" && grep -q 1111 "$T/b" && ! grep -q 2222 "$T/b"; then
  ok "c7-14 1PUX via CLI: P-typed username masked; second card number masked (pin), first shows last four"
else bad "c7-14 1PUX masking through the CLI" "rc=$rc $(head -2 "$T/o" | tr '\n' '|') $(grep -i -e user -e number "$T/a" "$T/b" | tr '\n' '|')"; fi

# 04 §4b (findings 40/81): "a plaintext export or a decrypted attachment created in a folder whose ACL
# has inheritable entries is not readable by other accounts despite mode 0600" (callers strip the
# temp before writing). Through the CLI: `export` and `attach get` into such a folder.
mkdir -p "$T/c7/acl"; chmod +a "group:everyone allow read,file_inherit" "$T/c7/acl"
v export --out "$T/c7/acl/e.csv" --yes >/dev/null 2>&1; rc1=$?
printf acl >"$T/c7/acl.in"; aid7d=$(v attach add att7b "$T/c7/acl.in" 2>/dev/null | tail -1)
v attach get att7b "$aid7d" "$T/c7/acl/a.bin" >/dev/null 2>&1; rc2=$?
ea=$(ls -le "$T/c7/acl/e.csv" 2>/dev/null | sed -n '2,$p' | wc -l | tr -d ' '); aa=$(ls -le "$T/c7/acl/a.bin" 2>/dev/null | sed -n '2,$p' | wc -l | tr -d ' ')
if [ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] && [ "$ea" = 0 ] && [ "$aa" = 0 ] && [ "$(mode "$T/c7/acl/e.csv")" = 600 ]; then ok "c7-15 export and attach get into an inheriting-ACL folder: no ACL entries, 0600"; else bad "c7-15 ACL on CLI plaintext files" "rc=$rc1/$rc2 entries export=$ea attach=$aa"; fi
rm -rf "$T/c7/acl"

# Three devices through the CLI with VAULT_DEVICE_ID (00 Phase 1; 03 §5, §6): each edits its own copy of
# one package (a password change on two of them), the copies come back as provider conflict copies,
# `vault sync` on each converges all three on the same content, with the losing password in history
# (not checked here: the CLI prints no history) and both passwords nowhere lost from the winner.
mkdir -p "$T/c7/three"; export VAULT_FILE="$T/c7/three/t.vault"
v init --kdf-test-params >/dev/null 2>&1
VAULT_ITEM_PASSWORD="base-pw-7" v add --title shared7 --username u --password-field >/dev/null 2>&1
for dv in A B C; do rm -rf "$T/c7/three/$dv.vault"; cp -R "$VAULT_FILE" "$T/c7/three/$dv.vault"; done
DA=$(python3 -c 'import uuid;print(uuid.uuid4())'); DB=$(python3 -c 'import uuid;print(uuid.uuid4())'); DC=$(python3 -c 'import uuid;print(uuid.uuid4())')
VAULT_DEVICE_ID=$DA VAULT_FILE="$T/c7/three/A.vault" VAL=pw-from-A v edit shared7 --set-env password=VAL >/dev/null 2>&1
sleep 0.05
VAULT_DEVICE_ID=$DB VAULT_FILE="$T/c7/three/B.vault" VAL=pw-from-B v edit shared7 --set-env password=VAL >/dev/null 2>&1
VAULT_DEVICE_ID=$DC VAULT_FILE="$T/c7/three/C.vault" v edit shared7 --title "shared7 by C" --tag fromC >/dev/null 2>&1
VAULT_DEVICE_ID=$DC VAULT_FILE="$T/c7/three/C.vault" v add --title onlyC7 >/dev/null 2>&1
rcs=""
for dv in A B C; do
  i=2; for src in A B C; do [ $src = $dv ] && continue; cp "$T/c7/three/$src.vault/vault.bin" "$T/c7/three/$dv.vault/vault $i.bin"; i=$((i+1)); done
done
for round in 1 2; do
  for dv in A B C; do
    VAULT_DEVICE_ID=$(eval echo \$D$dv) VAULT_FILE="$T/c7/three/$dv.vault" v sync >/dev/null 2>&1; rcs="$rcs$?"
    i=2; for src in A B C; do [ $src = $dv ] && continue; cp "$T/c7/three/$src.vault/vault.bin" "$T/c7/three/$dv.vault/vault $i.bin"; i=$((i+1)); done
  done
done
for dv in A B C; do VAULT_DEVICE_ID=$(eval echo \$D$dv) VAULT_FILE="$T/c7/three/$dv.vault" v sync >/dev/null 2>&1; done
for dv in A B C; do VAULT_FILE="$T/c7/three/$dv.vault" v get "shared7 by C" --reveal 2>/dev/null | grep -v -e '^Device' -e '^Modified' -e '^Created' -e '^id:' >"$T/c7/three/$dv.out"; VAULT_FILE="$T/c7/three/$dv.vault" v list 2>/dev/null | sort >"$T/c7/three/$dv.list"; done
if cmp -s "$T/c7/three/A.out" "$T/c7/three/B.out" && cmp -s "$T/c7/three/B.out" "$T/c7/three/C.out" && cmp -s "$T/c7/three/A.list" "$T/c7/three/C.list" \
   && grep -q 'password: pw-from-B' "$T/c7/three/A.out" && grep -q fromC "$T/c7/three/A.out" && grep -q onlyC7 "$T/c7/three/A.list"; then
  ok "c7-10 three CLI devices (VAULT_DEVICE_ID) exchanging provider copies converge: later password, C's title/tag/item kept"
else bad "c7-10 three CLI devices" "sync rcs=$rcs; A: $(tr '\n' '|' <"$T/c7/three/A.out") B: $(tr '\n' '|' <"$T/c7/three/B.out") C: $(tr '\n' '|' <"$T/c7/three/C.out")"; fi
left=$(ls "$T/c7/three/"*.vault/ | grep -c 'vault [0-9]')
echo "INFO c7-10 provider copies left after the last sync: $left"

# 04 §7 (finding 50): "The script takes the VAULT_NOTARY_* values into shell variables that are not
# exported and removes them from its environment before the build, so cargo, the build scripts ...
# never see them". A cargo shim records its environment and fails, so nothing is built or signed.
mkdir -p "$T/c7/shim"
cat >"$T/c7/shim/cargo" <<SH
#!/bin/sh
env > "$T/c7/shim/env.txt"
exit 3
SH
chmod +x "$T/c7/shim/cargo"
TO7=""; command -v timeout >/dev/null 2>&1 && TO7="timeout 60"
PATH="$T/c7/shim:$PATH" VAULT_NOTARY_PASSWORD="notary-secret-7" VAULT_NOTARY_APPLE_ID="appleid-7@example.invalid" VAULT_NOTARY_TEAM_ID="TEAM7" \
  VAULT_NOTARY_KEYCHAIN_PROFILE="profile-7" $TO7 "$ROOT/scripts/package.sh" --skip-sign --skip-notarize >"$T/o" 2>&1; rc=$?
if [ -e "$T/c7/shim/env.txt" ]; then
  if ! grep -q -e notary-secret-7 -e appleid-7 -e profile-7 -e '^VAULT_NOTARY' "$T/c7/shim/env.txt"; then ok "c7-11 package.sh: cargo sees no VAULT_NOTARY_* value"; else bad "c7-11 notary values reach cargo" "$(grep -e NOTARY -e notary "$T/c7/shim/env.txt" | sed 's/=.*/=<redacted>/' | head -4)"; fi
else echo "INFO c7-11 skipped: package.sh did not reach cargo (rc=$rc): $(head -2 "$T/o" | cut -c1-160)"; fi
rm -rf "$T/c7/shim"
export VAULT_FILE="$T/main.vault"

# ---- 2026-12-23 (removal of formats 1 to 4, package 7c): an older file ----------------------------
# 03 §3 "An older main file" (CLI sentence): "The CLI prints one line for such a file from every
# command that opens a vault (all but `init`, which refuses an existing path, and `gen`): `this vault
# uses format version <v>, which is no longer supported (this build reads version 5)`, and exits 1;
# `vault sync` reports a save block as `save blocked: <that sentence>; not overwriting it`; nothing
# is written." Files: a vault made at 5 and relabelled 1, 2, 3, 4, and the committed fixtures
# labelled 1 to 4. Per file and command: the line (with the file's own label), exit code 1, no panic,
# `vault.bin` unchanged byte for byte, no `backups` or other entry added to the package (an empty
# `.lock` is the open lock, not a write).
export VAULT_FILE="$T/o23.vault"
v init --kdf-test-params >/dev/null 2>&1
v add --title Old23 --username u >/dev/null 2>&1
printf 'a,b\n1,2\n' >"$T/o23.csv"
printf 'attach me' >"$T/o23.bin"
older_case() {   # $1 = label (0001..0004), $2 = source vault.bin
  local lbl="$1" src="$2" dec cmd rc n=0 badn=0 detail=""
  dec=$((16#${lbl}))
  rm -rf "$T/o23x.vault"; mkdir -p "$T/o23x.vault"; chmod 700 "$T/o23x.vault"
  cp "$src" "$T/o23x.vault/vault.bin"
  if [ "$src" = "$VAULT_FILE/vault.bin" ]; then printf "\\x${lbl:0:2}\\x${lbl:2:2}" | dd of="$T/o23x.vault/vault.bin" bs=1 seek=4 conv=notrunc 2>/dev/null; fi
  [ "$(xxd -s 4 -l 2 -p "$T/o23x.vault/vault.bin")" = "$lbl" ] || { bad "older $lbl: setup" "label is $(xxd -s 4 -l 2 -p "$T/o23x.vault/vault.bin")"; return; }
  local before; before=$(shasum "$T/o23x.vault/vault.bin")
  local want="format version $dec, which is no longer supported (this build reads version 5)"
  for cmd in "list" "get Old23" "get Old23 --reveal" "add --title X" "edit Old23 --title Y" "rm Old23" "totp Old23" \
             "export --out $T/o23-out.csv --yes" "sync" "attach add Old23 $T/o23.bin" "attach list Old23" \
             "attach get Old23 00000000-0000-4000-8000-000000000000 $T/o23-att" "attach rm Old23 00000000-0000-4000-8000-000000000000" "import --format csv --in $T/o23.csv"; do
    n=$((n+1))
    VAULT_FILE="$T/o23x.vault" "$V" --password-env MPW $cmd >"$T/o" 2>&1; rc=$?
    if [ $rc -ne 1 ] || ! grep -qF "$want" "$T/o" || grep -qi panick "$T/o"; then
      badn=$((badn+1)); detail="$detail| '$cmd' rc=$rc $(head -c 120 "$T/o" | tr '\n' ' ')"
    fi
    if [ "$cmd" = "sync" ] && grep -q "save blocked" "$T/o" && ! grep -qF "not overwriting it" "$T/o"; then badn=$((badn+1)); detail="$detail| sync line"; fi
  done
  local ents; ents=$(ls -A "$T/o23x.vault" | grep -v '^\.lock$' | tr '\n' ' ')
  if [ "$(shasum "$T/o23x.vault/vault.bin")" != "$before" ]; then badn=$((badn+1)); detail="$detail| vault.bin changed"; fi
  if [ "$ents" != "vault.bin " ]; then badn=$((badn+1)); detail="$detail| package holds: $ents"; fi
  [ -e "$T/o23-out.csv" ] && { badn=$((badn+1)); detail="$detail| export wrote a file"; rm -f "$T/o23-out.csv"; }
  if [ $badn -eq 0 ]; then ok "older $lbl ($(basename "$src")): $n commands print the line, exit 1, vault.bin unchanged, nothing added"; else bad "older $lbl ($(basename "$src"))" "$detail"; fi
}
for lbl in 0001 0002 0003 0004; do older_case "$lbl" "$VAULT_FILE/vault.bin"; done
for fx in v1-basic v2-basic v3-basic v4-basic; do
  case $fx in v1*) l=0001;; v2*) l=0002;; v3*) l=0003;; v4*) l=0004;; esac
  older_case "$l" "$FIXD/$fx.vault"
done
# `init` over an older file refuses (an existing path) and leaves it; `gen` needs no vault.
printf '\x00\x04' | dd of="$VAULT_FILE/vault.bin" bs=1 seek=4 conv=notrunc 2>/dev/null
b23=$(shasum "$VAULT_FILE/vault.bin")
v init --kdf-test-params >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && [ "$(shasum "$VAULT_FILE/vault.bin")" = "$b23" ]; then ok "older: init over an existing older file refuses, file unchanged"; else bad "older: init over an older file" "rc=$rc $(head -c 160 "$T/o")"; fi
"$V" gen >"$T/o" 2>&1; rc=$?
[ $rc -eq 0 ] && ok "older: gen needs no vault and still works" || bad "older: gen" "rc=$rc"
# the one line names the label as read, never more: a label of 0 is damage and says so differently
printf '\x00\x00' | dd of="$VAULT_FILE/vault.bin" bs=1 seek=4 conv=notrunc 2>/dev/null
v list >"$T/o" 2>&1; rc=$?
if [ $rc -ne 0 ] && ! grep -q "no longer supported" "$T/o"; then ok "older: label 0 is not reported as a previous format"; else bad "older: label 0" "rc=$rc $(head -c 160 "$T/o")"; fi
export VAULT_FILE="$T/main.vault"

echo
echo "CLI checks: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
