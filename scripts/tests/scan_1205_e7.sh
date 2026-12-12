#!/usr/bin/env bash
# Regression tests for security scan 2026-12-05 findings 72, 60, 68 (scripts/two-mac/run.sh) and 50
# (scripts/package.sh). Run: bash scripts/tests/scan_1205_e7.sh   (exit 0 = all pass). Bash 3.2 safe.
set -u
# The helper shells run under macOS's own /bin/bash (3.2) when it exists, so the suite proves 3.2,
# not whatever bash is first on PATH (Homebrew's, here).
BASH_BIN=bash
[ -x /bin/bash ] && BASH_BIN=/bin/bash
echo "bash under test: $BASH_BIN $("$BASH_BIN" -c 'echo $BASH_VERSION')"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/scan1205e7.XXXXXX")" || exit 2
trap 'rm -rf "$WORK"' EXIT
FAILS=0
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
check() { if [ "$1" = 0 ]; then ok "$2"; else bad "$2"; fi; }

# Source run.sh's functions only (no config, no ssh, no main). Self-test mode = local transport.
RUN="${RUN_SH_UNDER_TEST:-$ROOT/scripts/two-mac/run.sh}"
FAKE0="$(dirname "$RUN")/sourced-by-test.sh" # $0 of the sourcing shell: differs from the file, same directory
runsh() { # runsh CODE: run CODE in a fresh bash that has run.sh's functions; prints nothing of run.sh itself
  VAULT_TWO_MAC_SOURCE_ONLY=1 "$BASH_BIN" -c ". '$RUN'; SELF_TEST=1; $1" "$FAKE0" >"$WORK/out" 2>&1
}

# ---- 72: remote reply in arithmetic, driven through the real preflight() with a stubbed transport ----
mkdir -p "$WORK/t72"
cat >"$WORK/driver72.body" <<'DRV'
SELF_TEST=0 SSH_B=stub TEST_DIR_A=/x/vault-two-mac-test TEST_DIR_B=/x/vault-two-mac-test
SCRATCH_A=/tmp/vault-two-mac-scratch.aaaaaa SCRATCH_B=/tmp/vault-two-mac-scratch.bbbbbb
valid_test_dir() { return 0; }
rsh() { echo ok; }
phys_ok() { return 0; }
probe_path() { return 0; }
cli() { return 0; }
marker_check() { echo REACHED-MARKER; }
sh_on() {
  case "$2" in
    'date +%s') if [ "$1" = B ]; then printf '%s\n' "$B_REPLY"; else date +%s; fi ;;
    mktemp*) echo /tmp/vault-two-mac-scratch.abcdef ;;
    xxd*) echo 0004 ;;
    git*) echo 0123456789abcdef ;;
    *) return 0 ;;
  esac
}
preflight
DRV
DRV_BODY="$WORK/driver72.body"
drv() { # drv REPLY
  (cd "$WORK/t72" && B_REPLY="$1" DRV_BODY="$DRV_BODY" RUN_SH="$RUN" VAULT_TWO_MAC_SOURCE_ONLY=1 "$BASH_BIN" -c '. "$RUN_SH"; . "$DRV_BODY"' "$FAKE0" ) >"$WORK/out72" 2>&1
}
drv 'x[$(touch SENTINEL)0]'; rc=$?
[ "$rc" != 0 ] && [ ! -e "$WORK/t72/SENTINEL" ] && grep -q 'not a plain number of seconds' "$WORK/out72"
check $? "72 preflight dies on a command-substitution reply, SENTINEL not created (rc=$rc)"
drv "$(date +%s)"; rc=$?
[ "$rc" = 0 ] && grep -q 'REACHED-MARKER' "$WORK/out72"; check $? "72 honest reply passes the skew check and preflight goes on (rc=$rc)"
drv 'a b'; [ $? != 0 ] && grep -q 'not a plain number' "$WORK/out72"; check $? "72 non-numeric reply rejected"
runsh "check_skew 100 0000000102 100 && check_skew 100 99 100"; check $? "72 leading zeros accepted"
runsh "CLOCK_SKEW_MAX=5; check_skew 100 200 100"; [ $? != 0 ]; check $? "72 real skew still rejected"

# ---- guard: executed with the source-only variable must not look like a pass ----
VAULT_TWO_MAC_SOURCE_ONLY=1 "$BASH_BIN" "$RUN" >"$WORK/out_g" 2>&1; rc=$?
[ "$rc" = 2 ] && grep -q 'only for sourcing' "$WORK/out_g"; check $? "guard: executed run with VAULT_TWO_MAC_SOURCE_ONLY=1 exits 2 with a message (rc=$rc)"

# ---- 60: marker file through a symlink ----
D="$WORK/t60/vault-two-mac-test"; mkdir -p "$D"; echo keep >"$WORK/t60/target"
ln -s "$WORK/t60/target" "$D/tmtest-marker-r1-A.txt"
runsh "TEST_DIR_A='$D'; TEST_DIR_B='$D'; RUNID=r1; marker_check"; rc=$?
[ "$rc" != 0 ] && [ "$(cat "$WORK/t60/target")" = keep ]; check $? "60 planted symlink: script dies, target unchanged (rc=$rc)"
rm -f "$D/tmtest-marker-r1-A.txt"; : >"$D/tmtest-marker-r2-A.txt"
runsh "TEST_DIR_A='$D'; TEST_DIR_B='$D'; RUNID=r2; marker_check"; [ $? != 0 ]; check $? "60 existing regular file at the marker name refused"

# ---- 68: attachments copy ----
S="$WORK/t68"; mkdir -p "$S/src/attachments" "$S/evil"
echo blob >"$S/src/attachments/a.bin"; echo txt >"$S/src/attachments/b.txt"
echo secret >"$S/outside.bin"; ln -s "$S/outside.bin" "$S/src/attachments/c.bin"
mkdir "$S/src/attachments/sub.bin"
snip() { SNIP_S="$1" SNIP_D="$2" VAULT_TWO_MAC_SOURCE_ONLY=1 "$BASH_BIN" -c ". '$RUN'; blob_copy_snippet \"\$SNIP_S\" \"\$SNIP_D\"" "$FAKE0"; }
ln -s "$S/evil" "$S/dst-link"
"$BASH_BIN" -c "$(snip "$S/src/attachments" "$S/dst-link")" >/dev/null 2>&1; rc=$?
[ "$rc" != 0 ] && [ -z "$(ls -A "$S/evil")" ]; check $? "68 destination symlink: refused, target folder stays empty (rc=$rc)"
: >"$S/dst-file"
"$BASH_BIN" -c "$(snip "$S/src/attachments" "$S/dst-file")" >/dev/null 2>&1; [ $? != 0 ]; check $? "68 destination that is a regular file refused"
"$BASH_BIN" -c "$(snip "$S/src/attachments" "$S/dst dir/attachments")" >/dev/null 2>&1; rc=$?
[ "$rc" = 0 ] && [ -f "$S/dst dir/attachments/a.bin" ] && [ "$(ls -A "$S/dst dir/attachments" | wc -l | tr -d ' ')" = 1 ]
check $? "68 honest copy: only the regular .bin file (no .txt, no symlink, no directory), path with space ok"
echo changed >"$S/src/attachments/a.bin"
"$BASH_BIN" -c "$(snip "$S/src/attachments" "$S/dst dir/attachments")" >/dev/null 2>&1
[ "$(cat "$S/dst dir/attachments/a.bin")" = blob ]; check $? "68 existing blob is not overwritten"
if [ "$(id -u)" != 0 ]; then
  mkdir -p "$S/ro"; chmod 555 "$S/ro"
  "$BASH_BIN" -c "$(snip "$S/src/attachments" "$S/ro")" >/dev/null 2>&1; rc=$?
  chmod 755 "$S/ro"
  [ "$rc" != 0 ]; check $? "68 unwritable destination: the snippet fails (rc=$rc)"
else
  echo "SKIP 68 unwritable destination (running as root)"
fi
ln -s "$S/src/attachments" "$S/src-link"
"$BASH_BIN" -c "$(snip "$S/src-link" "$S/dst2")" >/dev/null 2>&1; [ $? != 0 ] && [ ! -e "$S/dst2" ]; check $? "68 source symlink refused"
"$BASH_BIN" -c "$(snip "$S/nonexistent" "$S/dst3")" >/dev/null 2>&1; [ $? = 0 ] && [ ! -e "$S/dst3" ]; check $? "68 absent source: nothing to do, success"

# ---- 50: notary credentials never reach cargo ----
T="$WORK/t50"; mkdir -p "$T/root/scripts" "$T/bin" "$T/home"
cp "$ROOT/scripts/package.sh" "$T/root/scripts/package.sh"; cp "$ROOT/scripts/Info.plist" "$T/root/scripts/Info.plist"
cat >"$T/bin/cargo" <<'SHIM'
#!/bin/bash
if env | grep -q '^VAULT_NOTARY_'; then echo "cargo $1" >>"$SHIM_LOG.leak"; exit 99; fi
echo "cargo $1" >>"$SHIM_LOG"
case "$1" in
  metadata) echo '{"packages":[{"name":"vault-app","version":"0.0.1"}]}' ;;
  build) mkdir -p target/dist && echo bin >target/dist/vault-app ;;
esac
exit 0
SHIM
printf '#!/bin/bash\nexit 0\n' >"$T/bin/cargo-deny"
chmod +x "$T/bin/cargo" "$T/bin/cargo-deny"
pkg() { # pkg LOG ENV... -- run package.sh --dry-run in the temp tree
  local log="$1"; shift
  (cd "$T/root" && env -i HOME="$T/home" PATH="$T/bin:/usr/bin:/bin:/usr/sbin:/sbin" SHIM_LOG="$log" VAULT_SIGN_IDENTITY=fake "$@" \
    /bin/bash scripts/package.sh --dry-run) >"$WORK/pkg.out" 2>&1
}
pkg "$T/log1" VAULT_NOTARY_APPLE_ID=a@example.com VAULT_NOTARY_TEAM_ID=ABCDE12345 VAULT_NOTARY_PASSWORD=s3cretpw VAULT_NOTARY_EXTRA=zzz; rc=$?
[ "$rc" = 0 ] && grep -q '^cargo build' "$T/log1" && [ ! -e "$T/log1.leak" ]; check $? "50 password variables: build reached, no VAULT_NOTARY_* in cargo's environment (rc=$rc)"
grep -q -- '--password \*\*\*' "$WORK/pkg.out" && ! grep -q 's3cretpw\|a@example.com\|ABCDE12345' "$WORK/pkg.out"; check $? "50 --dry-run prints credentials as ***, values never printed"
pkg "$T/log2" VAULT_NOTARY_KEYCHAIN_PROFILE=myprofile; rc=$?
[ "$rc" = 0 ] && [ ! -e "$T/log2.leak" ] && grep -q 'notarytool submit .*--keychain-profile myprofile' "$WORK/pkg.out"; check $? "50 keychain-profile path works and passes the profile (rc=$rc)"
pkg "$T/log3"; [ $? != 0 ] && grep -q 'VAULT_NOTARY_APPLE_ID' "$WORK/pkg.out"; check $? "50 missing credentials still rejected by name"

echo
if [ "$FAILS" = 0 ]; then echo "all passed"; exit 0; fi
echo "$FAILS failed"; exit 1
