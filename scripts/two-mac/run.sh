#!/usr/bin/env bash
# Two-Mac sync scenarios (S1-S6, S10 of docs/two-device-sync-checklist.md) over ssh and a real
# Dropbox folder, driven through the vault CLI. Bash 3.2 compatible (macOS /bin/bash).
# Usage: scripts/two-mac/run.sh [--keep] [S1 S2 ...]
#        scripts/two-mac/run.sh --clean          (remove tmtest-* leftovers of a killed run, then exit)
#        scripts/two-mac/run.sh --self-test      (one Mac, no ssh, no Dropbox; fake cloud)
# See scripts/two-mac/README.md. The test password is generated per run and travels only through
# environment variables and ssh stdin, never a command line.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TM="$ROOT/scripts/two-mac"
HERE="$ROOT/scripts/sync-lab" # lib.sh helpers: fail, expect_eq, copy_pkg
ALL_SCENARIOS="S1 S2 S3 S4 S5 S6 S10"
TEST_NAME="vault-two-mac-test"

SELF_TEST=0 KEEP=0 WANT="" CLEAN=0 PROBE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --self-test) SELF_TEST=1 ;;
    --keep) KEEP=1 ;;
    --clean) CLEAN=1 ;;
    --interrupt-probe) SELF_TEST=1 PROBE=1 ;; # hidden: used by the self-test
    -h | --help) sed -n 2,8p "$0"; exit 0 ;;
    S[0-9]*) WANT="$WANT $1" ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$WANT" ] || WANT="$ALL_SCENARIOS"

# shellcheck source=../sync-lab/lib.sh
. "$HERE/lib.sh"

# ---- configuration ----------------------------------------------------------------------------
SSH_B="" REPO_A="$ROOT" REPO_B="" TEST_DIR_A="" TEST_DIR_B=""
CLI_A="cargo run -q -p vault-cli --" CLI_B="cargo run -q -p vault-cli --"
SYNC_TIMEOUT=180 STABLE_SECS=8 POLL_SECS=3 ORDER_GAP=10 CLOCK_SKEW_MAX=5
INIT_EXTRA="" EXTRA_ENV_A="" EXTRA_ENV_B="" ST=""
SCRATCH_A="" SCRATCH_B="" DBX_TOUCHED=0 CLEANED=0
PW="" ITEM_PW="item-pw-0" CLI_PKG="" PKG="" WAIT_MSG="" FV=""
SCN_SKIP="" RESULTS="" NFAIL=0 ABORT=0 CONFIG_LOADED=0 CTL_DIR="" ST_LEAK=0
SCN_CC="n/a" SCN_PASS_LABEL="PASS" MARKER_TIMEOUT=60 PATH_A="" PATH_B=""
CFG_VARS="SSH_B REPO_A REPO_B TEST_DIR_A TEST_DIR_B CLI_A CLI_B SYNC_TIMEOUT STABLE_SECS POLL_SECS ORDER_GAP CLOCK_SKEW_MAX"

die() { echo "error: $*" >&2; exit 2; }
log() { printf '%s\n' "$*"; }
step() { printf '  - %s\n' "$*"; }
data() { printf '    [test data] %s\n' "$*"; }
q() { printf '%q' "$1"; }

# ---- transport --------------------------------------------------------------------------------
# rsh STRING: run STRING in B's login shell. Real: ssh. Self-test: the same string through a local
# bash, so quoting and the stdin password path are exercised the same way.
rsh() {
  if [ "$SELF_TEST" = 1 ]; then bash -c "$1"
  elif [ -n "$CTL_DIR" ]; then
    ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 \
      -o ControlMaster=auto -o "ControlPath=$CTL_DIR/c" -o ControlPersist=60 "$SSH_B" "$1"
  else ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 "$SSH_B" "$1"; fi
}

# run_script SIDE SCRIPT: run SCRIPT (one line, no secrets in it) in bash on SIDE; stdin is passed through.
run_script() {
  if [ "$1" = A ]; then bash -c "$2"; else rsh "$(printf '%q ' bash -c "$2")"; fi
}

# sh_on SIDE SCRIPT: plain command on SIDE, stdin closed.
sh_on() { run_script "$1" "$2" </dev/null; }

side_repo() { if [ "$1" = A ]; then echo "$REPO_A"; else echo "$REPO_B"; fi; }
side_cli() { if [ "$1" = A ]; then echo "$CLI_A"; else echo "$CLI_B"; fi; }
side_path() { if [ "$1" = A ]; then echo "$PATH_A"; else echo "$PATH_B"; fi; }
side_env() { if [ "$1" = A ]; then echo "$EXTRA_ENV_A"; else echo "$EXTRA_ENV_B"; fi; }
test_dir() { if [ "$1" = A ]; then echo "$TEST_DIR_A"; else echo "$TEST_DIR_B"; fi; }
scratch() { if [ "$1" = A ]; then echo "$SCRATCH_A"; else echo "$SCRATCH_B"; fi; }
pkg() { if [ -n "$CLI_PKG" ]; then echo "$CLI_PKG"; else echo "$(test_dir "$1")/$PKG"; fi; }
other() { if [ "$1" = A ]; then echo B; else echo A; fi; }
devid() { if [ "$1" = A ]; then echo aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaa2222; else echo bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbb2222; fi; }

# cli SIDE args...: run the vault CLI on SIDE against the current test package, with VAULT_BACKUPS_DIR
# in the scratch dir. The master password (global PW) and the item password (global ITEM_PW) travel as
# two stdin lines, are read into environment variables by the remote script, and never reach a command
# line. PATH comes from the per-Mac probe_path cache, fixed BEFORE any secret exists. CLI_x and the extra env are shell syntax (quote paths with spaces inside them). stdout is the CLI's; stderr is passed through minus the weak-KDF warning.
cli() {
  local s="$1" a="" x script
  shift
  for x in "$@"; do a="$a$(printf '%q ' "$x")"; done
  script="IFS= read -r VAULTPW; IFS= read -r VAULT_ITEM_PASSWORD; export VAULTPW VAULT_ITEM_PASSWORD; export PATH=$(q "$(side_path "$s")")\"\$HOME/.cargo/bin:\$PATH\"; export VAULT_FILE=$(q "$(pkg "$s")") VAULT_BACKUPS_DIR=$(q "$(scratch "$s")/backups") VAULT_DEVICE_ID=$(devid "$s") $(side_env "$s"); cd $(q "$(side_repo "$s")") && exec $(side_cli "$s") --password-env VAULTPW $a"
  { printf '%s\n%s\n' "$PW" "$ITEM_PW" | run_script "$s" "$script" 2>&1 1>&3 3>&- |
      grep -v "^warning: this vault's encryption settings" >&2
    return "${PIPESTATUS[1]}"; } 3>&1
}

# ---- Dropbox control (real) and the fake cloud (self-test) -------------------------------------
dbx_running() {
  if [ "$SELF_TEST" = 1 ]; then [ -f "$ST/state/online-$1" ]; else sh_on "$1" 'pgrep -x Dropbox >/dev/null'; fi
}
dbx_wait() { # dbx_wait SIDE running|stopped
  local n=0
  while :; do
    if dbx_running "$1"; then [ "$2" = running ] && return 0; else [ "$2" = stopped ] && return 0; fi
    n=$((n + 1))
    [ "$n" -ge 30 ] && return 1
    sleep 1
  done
}
dbx_quit() {
  DBX_TOUCHED=1
  if [ "$SELF_TEST" = 1 ]; then rm -f "$ST/state/online-$1"; return 0; fi
  sh_on "$1" "osascript -e 'quit app \"Dropbox\"'" >/dev/null 2>&1
  dbx_wait "$1" stopped
}
dbx_open() {
  if [ "$SELF_TEST" = 1 ]; then : >"$ST/state/online-$1"; return 0; fi
  sh_on "$1" 'open -a Dropbox' >/dev/null 2>&1
  dbx_wait "$1" running
}
go_offline() { local x; [ "$SCN_CC" = "n/a" ] && SCN_CC="no"; for x in "$@"; do step "$x goes offline (Dropbox quit)"; dbx_quit "$x" || { fail "could not quit Dropbox on $x"; return 1; }; done; }
go_online() { local x; for x in "$@"; do step "$x goes online (Dropbox started)"; dbx_open "$x" || { ABORT=1; fail "could not start Dropbox on $x (run aborted)"; return 1; }; done; }

# Fake cloud for the self-test: one cloud copy of the package per scenario, a last-synced hash per
# side, Dropbox-style outcomes. Files move with the lab's copy_pkg (tmp + rename).
st_raw_hash() { local h; h="$(shasum -a 256 "$(pkg "$1")/vault.bin" 2>/dev/null | awk '{print $1}')"; echo "${h:-none}"; }
st_cloud_hash() { local h; h="$(shasum -a 256 "$ST/cloud/$PKG/vault.bin" 2>/dev/null | awk '{print $1}')"; echo "${h:-none}"; }
st_tick() {
  local cloud="$ST/cloud/$PKG" x o h base ch stamp f n got
  if [ -f "$ST/state/online-A" ] && [ -f "$ST/state/online-B" ]; then # marker files travel both ways
    for f in "$TEST_DIR_A"/tmtest-marker-* "$TEST_DIR_B"/tmtest-marker-*; do
      [ -f "$f" ] || continue
      n="$(basename "$f")"
      [ -f "$TEST_DIR_A/$n" ] || cp "$f" "$TEST_DIR_A/$n"
      [ -f "$TEST_DIR_B/$n" ] || cp "$f" "$TEST_DIR_B/$n"
    done
  fi
  [ -n "$PKG" ] || return 0
  mkdir -p "$cloud/cc"
  for x in A B; do
    [ -f "$ST/state/online-$x" ] || [ "$ST_LEAK" = 1 ] || continue
    o="$(other "$x")"
    h="$(st_raw_hash "$x")"
    base="$(cat "$ST/state/base-$x-$PKG" 2>/dev/null || echo none)"
    ch="$(st_cloud_hash)"
    if [ "$h" != none ] && [ "$h" != "$base" ]; then
      if [ "$ch" = "$base" ]; then # nobody else changed it: upload
        copy_pkg "$(pkg "$x")" "$cloud"
        echo "$h" >"$ST/state/base-$x-$PKG"
      else # the cloud moved on: the cloud wins vault.bin, the local file becomes a conflicted copy
        n=$(($(ls "$cloud/cc" | wc -l) + 1))
        stamp="2026-10-31 12-00-00 $n"
        cp "$(pkg "$x")/vault.bin" "$cloud/cc/vault ($x's conflicted copy $stamp).bin"
        copy_pkg "$cloud" "$(pkg "$x")"
        echo "$ch" >"$ST/state/base-$x-$PKG"
      fi
    elif [ "$ch" != none ] && [ "$ch" != "$base" ]; then # download
      copy_pkg "$cloud" "$(pkg "$x")"
      st_raw_hash "$x" >"$ST/state/base-$x-$PKG"
    fi
    # conflicted copies travel as ordinary files: new ones arrive, deleted ones disappear
    got="$ST/state/got-$x-$PKG"
    : >>"$got"
    for f in "$cloud/cc/"*; do
      [ -e "$f" ] || continue
      n="$(basename "$f")"
      if grep -qxF "$n" "$got"; then
        [ -e "$(pkg "$x")/$n" ] || rm -f "$f"
      else
        cp "$f" "$(pkg "$x")/$n"
        echo "$n" >>"$got"
      fi
    done
    while IFS= read -r n; do
      [ -n "$n" ] || continue
      if [ ! -e "$cloud/cc/$n" ]; then rm -f "$(pkg "$x")/$n"; fi
    done <"$got"
    grep -xF -f <(ls "$cloud/cc") "$got" >"$got.new" 2>/dev/null
    mv -f "$got.new" "$got"
  done
  return 0
}
tick() { if [ "$SELF_TEST" = 1 ]; then st_tick; fi; return 0; }

# ---- observation ------------------------------------------------------------------------------
fhash() { local h; h="$(sh_on "$1" "shasum -a 256 $(q "$(pkg "$1")/vault.bin") 2>/dev/null | awk '{print \$1}'")"; echo "${h:-none}"; }
conflicts() { sh_on "$1" "ls -A $(q "$(pkg "$1")") 2>/dev/null | grep -i 'conflicted copy'"; }
listing() { sh_on "$1" "ls -laA $(q "$(pkg "$1")") 2>&1; echo '-- test folder:'; ls -laA $(q "$(test_dir "$1")") 2>&1"; }

# wait_sync [allow_copies]: poll until vault.bin is byte-identical on both Macs and, together with the
# set of conflicted-copy names, unchanged for STABLE_SECS. allow_copies=1 requires the SAME set of copy
# names on both Macs; 0 requires none on either. On timeout sets WAIT_MSG and returns 1.
wait_sync() {
  local allow="${1:-0}" start=$SECONDS since="" last="" key ha hb ca cb good
  WAIT_MSG=""
  while :; do
    tick
    ha="$(fhash A)"; hb="$(fhash B)"
    ca="$(conflicts A | sort | tr '\n' ';')"; cb="$(conflicts B | sort | tr '\n' ';')"
    good=0
    if [ "$ha" != none ] && [ "$ha" = "$hb" ]; then
      if [ "$allow" = 1 ]; then [ "$ca" = "$cb" ] && good=1; else [ -z "$ca" ] && [ -z "$cb" ] && good=1; fi
    fi
    key="$ha|$ca"
    if [ "$good" = 1 ]; then
      if [ -z "$since" ] || [ "$key" != "$last" ]; then last="$key"; since=$SECONDS; fi
      if [ $((SECONDS - since)) -ge "$STABLE_SECS" ]; then return 0; fi
    else
      last="" since=""
    fi
    if [ $((SECONDS - start)) -ge "$SYNC_TIMEOUT" ]; then
      WAIT_MSG="no convergence after ${SYNC_TIMEOUT}s (allow_copies=$allow). vault.bin sha256 A=$ha B=$hb; conflicted copies A='$ca' B='$cb'
     A package: $(listing A | tr '\n' '|')
     B package: $(listing B | tr '\n' '|')"
      return 1
    fi
    sleep "$POLL_SECS"
  done
}

# offline_check: call while both Macs are offline, after the last edit. The two vault.bin files must
# differ (each holds only its own edits) and must not change during the observation window; if one
# changed, sync was not paused and the scenario would not test a conflict at all.
offline_check() {
  local ha hb ha2 hb2 n=0
  ha="$(fhash A)"; hb="$(fhash B)"
  step "checking that sync is really paused: watching both vault.bin files for ${STABLE_SECS}s (that window is all this observes; a later arrival is not caught)"
  while [ "$n" -lt "$STABLE_SECS" ]; do tick; sleep 1; n=$((n + 1)); done
  ha2="$(fhash A)"; hb2="$(fhash B)"
  if [ "$ha" = none ] || [ "$hb" = none ] || [ "$ha2" = none ] || [ "$hb2" = none ]; then
    fail "cannot read vault.bin to check the offline state (ssh or read error, or the file is missing): A $ha -> $ha2, B $hb -> $hb2"
    return 1
  fi
  if [ "$ha" = "$hb" ] || [ "$ha" != "$ha2" ] || [ "$hb" != "$hb2" ]; then
    fail "sync was not paused: vault.bin changed or matched while both Macs were supposedly offline (A $ha -> $ha2, B $hb -> $hb2)"
    return 1
  fi
  step "offline was real: A=${ha%"${ha#????????}"} and B=${hb%"${hb#????????}"} stayed different and unchanged"
}

# converge: both online assumed. Settle (copies allowed), then the CLI `sync` stands in for the app's
# merge: A, wait, B, wait. Fails the scenario with what was seen.
converge() {
  step "wait until vault.bin is identical on both Macs and stable ${STABLE_SECS}s (timeout ${SYNC_TIMEOUT}s)"
  wait_sync 1 || { fail "$WAIT_MSG"; return 1; }
  if [ "$SCN_CC" != "n/a" ] && [ -n "$(conflicts A)$(conflicts B)" ]; then SCN_CC=yes; fi
  merge_round || return 1
}
merge_round() {
  local x o
  for x in A B; do
    step "$x: vault sync (stands in for the app's automatic merge)"
    o="$(cli "$x" sync 2>&1)" || { fail "sync on $x failed: $o"; return 1; }
    wait_sync 0 || { fail "after sync on $x: $WAIT_MSG"; return 1; }
  done
  step "hash on A and B: $(fhash A)"
}

# ---- CLI helpers (test data only) --------------------------------------------------------------
add_item() { # add_item SIDE TITLE [extra add args]
  local s="$1" t="$2" o
  shift 2
  o="$(ITEM_PW=item-pw-0 cli "$s" add --title "$t" --username u0 --password-field --url http://u0.example --notes n0 "$@" 2>&1)" || { fail "add '$t' on $s: $o"; return 1; }
  step "$s adds item $t"
}
edit_item() { # edit_item SIDE ITEM args...
  local s="$1" t="$2" o
  shift 2
  o="$(cli "$s" edit "$t" "$@" 2>&1)" || { fail "edit '$t' on $s ($*): $o"; return 1; }
  step "$s edits $t: $(echo "$*" | sed 's/=.*//')..."
}
set_password() { # set_password SIDE ITEM VALUE (value through the environment, test data)
  local o
  o="$(ITEM_PW="$3" cli "$1" edit "$2" --set-env password=VAULT_ITEM_PASSWORD 2>&1)" || { fail "set password on $1: $o"; return 1; }
  step "$1 sets password of $2 (test data: $3)"
}
fvx() { # fvx SIDE ITEM FIELD -> FV (revealed test value, logged as test data)
  FV="$(cli "$1" get "$2" --reveal 2>/dev/null | awk -v n="$3:" '$1==n' | sed -E 's/^[^:]*: //' | head -1)"
  data "$1 $2.$3 = $FV"
}
expect_field() { fvx "$1" "$2" "$3"; expect_eq "$FV" "$4" "$1 $2 $3"; }
titles() { cli "$1" list 2>/dev/null | awk -F'  ' '{print $2}' | sort | tr '\n' ' '; }
tags_of() { cli "$1" get "$2" 2>/dev/null | awk '/^tags:/{sub(/^tags: */,""); print}'; }
cli_has_flag() { cli A "$1" --help 2>&1 | grep -q -- "$2"; }

setup_pair() { # setup_pair TITLE [add args]: A creates the vault + item, both converge, B sees it
  local o
  step "A creates a new throwaway vault $PKG"
  o="$(cli A init $INIT_EXTRA 2>&1)" || { fail "init on A: $o"; return 1; }
  add_item A "$1" "${@:2}" || return 1
  converge || return 1
  expect_eq "$(titles B)" "$1 " "B sees the new vault's items"
  [ -z "$SCN_FAILS" ]
}
gap() { step "waiting ${ORDER_GAP}s so the two actions are ordered unambiguously by the clock"; sleep "$ORDER_GAP"; }

# assert_clean: nothing but the vault is left in the package (and no sibling package) on either Mac.
assert_clean() {
  local x bad base="${PKG%.vault}"
  for x in A B; do
    bad="$(sh_on "$x" "ls -A $(q "$(pkg "$x")") 2>/dev/null" | while IFS= read -r n; do
      case "$n" in *conflicted\ copy* | .*merged-* | .vault.bin.tmp-* | backups) printf '%s; ' "$n" ;; esac
    done)"
    [ -z "$bad" ] || fail "left in the package on $x: $bad"
    bad="$(sh_on "$x" "ls -A $(q "$(test_dir "$x")") 2>/dev/null" | while IFS= read -r n; do
      case "$n" in *conflicted\ copy*) printf '%s; ' "$n" ;; "$base"*.vault) [ "$n" = "$PKG" ] || printf '%s; ' "$n" ;; esac
    done)"
    [ -z "$bad" ] || fail "sibling or conflicted package beside the vault on $x: $bad"
  done
  step "clean check: no conflicted copy, no hidden merged/tmp file, no backups/ folder, no sibling package on A or B"
}

same_hash() { expect_eq "$(fhash A)" "$(fhash B)" "vault.bin sha256 A vs B"; }

# ---- scenarios -------------------------------------------------------------------------------
scn_title() {
  case "$1" in
    S1) echo "first sync and convergence" ;;
    S2) echo "concurrent edits, different fields" ;;
    S3) echo "same field: later edit wins" ;;
    S4) echo "delete vs edit, both orders" ;;
    S5) echo "rename vs favourite" ;;
    S6) echo "tag reorder vs icon change" ;;
    S10) echo "per-file conflicted copy (Dropbox)" ;;
  esac
}

s_S1() {
  local fa fb
  setup_pair Login1 --tag t1 || return 0
  step "B opens the vault: Login1 with its fields and tag"
  expect_field B Login1 username u0
  expect_field B Login1 url http://u0.example
  case "$(tags_of B Login1)" in *t1*) ;; *) fail "B lost the tag t1: '$(tags_of B Login1)'" ;; esac
  step "B adds Login2"
  add_item B Login2 || return 0
  converge || return 0
  expect_eq "$(titles A)" "Login1 Login2 " "A items after B's add"
  expect_eq "$(titles B)" "Login1 Login2 " "B items after B's add"
  same_hash
  fa="$(sh_on A "xxd -s 4 -l 2 -p $(q "$(pkg A)/vault.bin")")"
  fb="$(sh_on B "xxd -s 4 -l 2 -p $(q "$(pkg B)/vault.bin")")"
  step "format version bytes: A=$fa B=$fb"
  expect_eq "$fa" "$fb" "format version of vault.bin"
  assert_clean
}

s_S2() {
  setup_pair Login1 || return 0
  go_offline A B || return 0
  edit_item A Login1 --set username=alice || return 0
  edit_item B Login1 --set url=https://example.org || return 0
  offline_check || return 0
  go_online A B || return 0
  converge || return 0
  local x
  for x in A B; do
    expect_field "$x" Login1 username alice
    expect_field "$x" Login1 url https://example.org
  done
  same_hash
  assert_clean
}

s_S3() {
  local x
  setup_pair Login1 || return 0
  step "round 1: A first, B ${ORDER_GAP}s later; B must win"
  go_offline A B || return 0
  set_password A Login1 from-A-1 || return 0
  gap
  set_password B Login1 from-B-2 || return 0
  offline_check || return 0
  go_online A B || return 0
  converge || return 0
  for x in A B; do expect_field "$x" Login1 password from-B-2; done
  step "round 2 (3.7): roles reversed, B first, A later; A must win"
  go_offline A B || return 0
  set_password B Login1 from-B-3 || return 0
  gap
  set_password A Login1 from-A-4 || return 0
  offline_check || return 0
  go_online A B || return 0
  converge || return 0
  for x in A B; do expect_field "$x" Login1 password from-A-4; done
  same_hash
  SCN_PASS_LABEL="PASS (history not checked)"
  step "NOTE: the losing values stay in password history, but the CLI cannot show history; not asserted here (check 3.5 in the app)"
  assert_clean
}

s_S4() {
  local x
  setup_pair Login2 || return 0
  add_item A Login3 || return 0
  converge || return 0
  go_offline A B || return 0
  step "order 1 on Login2: A deletes, then B edits ${ORDER_GAP}s later (edit is later: item must live)"
  cli A rm Login2 >/dev/null 2>&1 || { fail "A rm Login2"; return 0; }
  gap
  edit_item B Login2 --set username=bob-edit || return 0
  step "order 2 on Login3: B edits, then A deletes ${ORDER_GAP}s later (delete is later: item must be gone)"
  edit_item B Login3 --set username=bob-early || return 0
  gap
  cli A rm Login3 >/dev/null 2>&1 || { fail "A rm Login3"; return 0; }
  offline_check || return 0
  go_online A B || return 0
  converge || return 0
  for x in A B; do
    expect_eq "$(titles "$x")" "Login2 " "$x items"
    expect_field "$x" Login2 username bob-edit
  done
  same_hash
  assert_clean
}

s_S5() {
  local x
  setup_pair Login1 || return 0
  go_offline A B || return 0
  edit_item A Login1 --title Login1-renamed || return 0
  edit_item B Login1 --favorite || return 0
  offline_check || return 0
  go_online A B || return 0
  converge || return 0
  for x in A B; do
    expect_eq "$(titles "$x")" "Login1-renamed " "$x title"
    expect_eq "$(cli "$x" list --favorites 2>/dev/null | awk -F'  ' '{print $2}' | tr '\n' ' ')" "Login1-renamed " "$x favourites"
  done
  same_hash
  assert_clean
}

s_S6() {
  local x t
  if ! cli_has_flag edit --untag || ! cli_has_flag edit --icon; then
    SCN_SKIP="CLI edit has no --untag/--icon"
    return 0
  fi
  setup_pair Login1 --tag one --tag two || return 0
  go_offline A B || return 0
  edit_item A Login1 --untag one || return 0
  edit_item A Login1 --tag one || return 0
  edit_item B Login1 --icon 'letter:#abcdef' || return 0
  offline_check || return 0
  go_online A B || return 0
  converge || return 0
  for x in A B; do
    t="$(tags_of "$x" Login1)"
    step "$x tags: $t"
    case "$t" in two*one*) ;; *) fail "$x tags not in order two, one: '$t'" ;; esac
    cli "$x" get Login1 2>/dev/null | grep -q '^Icon: letter #abcdef' || fail "$x lost the icon change"
  done
  same_hash
  assert_clean
}

s_S10() {
  local x seen=""
  setup_pair Login1 || return 0
  go_offline A B || return 0
  edit_item A Login1 --set username=alice10 || return 0
  edit_item B Login1 --set url=https://example.org/10 || return 0
  offline_check || return 0
  go_online A B || return 0
  step "wait for vault.bin to agree on both Macs; a conflicted copy is expected beside it"
  wait_sync 1 || { fail "$WAIT_MSG"; return 0; }
  for x in A B; do seen="$seen$(conflicts "$x" | tr '\n' ';')"; done
  step "conflicted copies seen: ${seen:-none}"
  [ -z "$seen" ] || SCN_CC=yes
  [ -n "$seen" ] || { fail "no conflicted copy appeared, so S10 did not exercise the path (Dropbox merged nothing); rerun"; return 0; }
  step "A: vault sync absorbs the copy"
  cli A sync >/dev/null 2>&1 || { fail "sync on A failed"; return 0; }
  [ -z "$(conflicts A)" ] || fail "conflicted copy still on A right after sync: $(conflicts A | tr '\n' ';')"
  wait_sync 0 || { fail "after sync on A: $WAIT_MSG"; return 0; }
  step "B: vault sync"
  cli B sync >/dev/null 2>&1 || { fail "sync on B failed"; return 0; }
  wait_sync 0 || { fail "after sync on B: $WAIT_MSG"; return 0; }
  for x in A B; do
    expect_field "$x" Login1 username alice10
    expect_field "$x" Login1 url https://example.org/10
    [ -z "$(conflicts "$x")" ] || fail "conflicted copy still on $x"
  done
  same_hash
  assert_clean
}

# ---- safety, preflight, runner ------------------------------------------------------------------
valid_test_dir() { # valid_test_dir PATH REQUIRE_DROPBOX
  case "$1" in /*) ;; *) return 1 ;; esac
  case "$1" in *..* | */) return 1 ;; esac
  [ "$(basename "$1")" = "$TEST_NAME" ] || return 1
  [ ! -L "$1" ] || return 1
  if [ "$2" = 1 ]; then case "$1" in *Dropbox*) ;; *) return 1 ;; esac; fi
  return 0
}

# remove_pkg SIDE: delete the current scenario package, only inside <test folder>/tmtest-*.vault.
remove_pkg() {
  local p
  p="$(pkg "$1")"
  valid_test_dir "$(dirname "$p")" 0 || { echo "refusing to remove $p" >&2; return 1; }
  case "$PKG" in tmtest-*.vault) ;; *) echo "refusing to remove $p" >&2; return 1 ;; esac
  case "$PKG" in */* | *..*) echo "refusing to remove $p" >&2; return 1 ;; esac
  sh_on "$1" "rm -rf $(q "$p")"
}

restore_dropbox() {
  local x
  [ "$DBX_TOUCHED" = 1 ] || return 0
  for x in A B; do
    dbx_running "$x" || dbx_open "$x" || echo "WARNING: could not restart Dropbox on $x" >&2
  done
}

# dbx_final_line: the last line of every run. B is "unknown" when ssh does not answer.
dbx_final_line() {
  local a b hint=""
  if dbx_running A; then a=running; else a=STOPPED; hint="$hint
  start it by hand on A: open -a Dropbox"; fi
  if ! rsh true </dev/null >/dev/null 2>&1; then b="unknown (ssh failed)"; hint="$hint
  B could not be reached; start Dropbox there by hand if it is stopped: ssh ${SSH_B:-<B>} open -a Dropbox"
  elif dbx_running B; then b=running
  else b=STOPPED; hint="$hint
  start it by hand: ssh ${SSH_B:-<B>} open -a Dropbox"; fi
  echo
  echo "Dropbox: A=$a B=$b$hint"
}

cleanup() {
  trap '' INT TERM # a second Ctrl-C must not cut the Dropbox restart short
  [ "$CLEANED" = 1 ] && return 0
  CLEANED=1
  restore_dropbox
  local x s
  for x in A B; do
    s="$(scratch "$x")"
    case "$s" in */vault-two-mac-scratch.*) sh_on "$x" "rm -rf $(q "$s")" ;; esac
  done
  if [ -n "$CTL_DIR" ]; then
    ssh -o "ControlPath=$CTL_DIR/c" -O exit "$SSH_B" >/dev/null 2>&1
    case "$CTL_DIR" in /tmp/vtm.*) rm -rf "$CTL_DIR" ;; esac
    CTL_DIR=""
  fi
  [ "$CONFIG_LOADED" = 1 ] && dbx_final_line
  if [ "$SELF_TEST" = 1 ] && [ -n "$ST" ]; then
    case "$ST" in */vault-two-mac-selftest.*) rm -rf "$ST" ;; esac
  fi
  return 0
}
trap cleanup EXIT
trap 'echo "interrupted" >&2; exit 130' INT TERM

# probe_path SIDE: ask a zsh login shell for PATH once per Mac, before the password is ever sent.
# Only the last output line is used, only as data (never eval'd), and only if it looks like a PATH
# (absolute entries, no shell metacharacters or control characters); otherwise it is ignored.
probe_path() {
  local p
  p="$(sh_on "$1" "zsh -lc 'printf \"%s\\n\" \"\$PATH\"' </dev/null 2>/dev/null | tail -n 1")"
  case "$p" in
    /*) ;;
    *) p="" ;;
  esac
  case "$p" in
    *[!A-Za-z0-9_./:+@~\ -]*) p="" ;;
  esac
  [ -z "$p" ] || p="$p:"
  if [ "$1" = A ]; then PATH_A="$p"; else PATH_B="$p"; fi
}

# phys_ok SIDE: the test folder resolves (symlinks followed) to a folder named exactly $TEST_NAME.
phys_ok() {
  sh_on "$1" "d=\$(cd $(q "$(test_dir "$1")") 2>/dev/null && pwd -P) && [ \"\$(basename \"\$d\")\" = $TEST_NAME ]"
}

preflight() {
  local x ca cb t0 t1 tb skew fa fb pr o s
  log "== preflight"
  for x in A B; do
    valid_test_dir "$(test_dir "$x")" "$((1 - SELF_TEST))" ||
      die "TEST_DIR_$x='$(test_dir "$x")' must be an absolute path ending in /$TEST_NAME$([ "$SELF_TEST" = 0 ] && echo " and containing Dropbox")"
  done
  if [ "$SELF_TEST" = 0 ]; then
    [ -n "$SSH_B" ] || die "SSH_B not set"
    [ "$(rsh 'echo ok' </dev/null 2>/dev/null)" = ok ] || die "ssh to $SSH_B failed non-interactively (key login needed)"
  fi
  log "  ssh to B: ok"
  for x in A B; do
    if [ "$SELF_TEST" = 0 ]; then
      s="$(sh_on "$x" 'mktemp -d "${TMPDIR:-/tmp}/vault-two-mac-scratch.XXXXXX"')" || die "no scratch dir on $x"
      if [ "$x" = A ]; then SCRATCH_A="$s"; else SCRATCH_B="$s"; fi
    fi
    sh_on "$x" "test -d $(q "$(test_dir "$x")")" || die "test folder missing on $x: $(test_dir "$x")"
    phys_ok "$x" || die "test folder on $x does not resolve to a folder named exactly $TEST_NAME (symlink?): $(test_dir "$x")"
  done
  log "  test folders exist; backups go to scratch dirs (VAULT_BACKUPS_DIR), not the real folder"
  probe_path A; probe_path B
  for x in A B; do # the CLI runs and writes a probe vault outside the synced folder
    pr="$(scratch "$x")/probe.vault"
    o="$(CLI_PKG="$pr" cli "$x" init $INIT_EXTRA 2>&1)" || { CLI_PKG=""; die "the CLI does not run on $x ($(side_cli "$x") in $(side_repo "$x")); its output:
$(echo "$o" | head -8)"; }
    CLI_PKG=""
    if [ "$x" = A ]; then fa="$(sh_on A "xxd -s 4 -l 2 -p $(q "$pr/vault.bin")")"; else fb="$(sh_on B "xxd -s 4 -l 2 -p $(q "$pr/vault.bin")")"; fi
  done
  [ -n "$fa" ] && [ "$fa" = "$fb" ] || die "vault format differs: A=$fa B=$fb"
  log "  CLI runs on both; format version bytes $fa on both"
  ca="$(sh_on A "git -C $(q "$REPO_A") rev-parse HEAD 2>/dev/null")"
  cb="$(sh_on B "git -C $(q "$REPO_B") rev-parse HEAD 2>/dev/null")"
  if [ -n "$ca" ] && [ -n "$cb" ]; then
    [ "$ca" = "$cb" ] || die "different commits: A=$ca B=$cb (build the same commit on both)"
    log "  same commit on both: ${ca%"${ca#???????}"}"
  else
    log "  WARNING: git commit not readable on one side; relying on the format check"
  fi
  t0="$(date +%s)"; tb="$(sh_on B 'date +%s')"; t1="$(date +%s)"
  skew=$((tb - (t0 + t1) / 2)); [ "$skew" -lt 0 ] && skew=$((-skew))
  log "  clock skew between A and B: ${skew}s (limit ${CLOCK_SKEW_MAX}s)"
  [ "$skew" -le "$CLOCK_SKEW_MAX" ] || die "clocks differ by ${skew}s"
  for x in A B; do dbx_running "$x" || die "Dropbox is not running on $x"; done
  log "  Dropbox running on both"
  for x in A B; do
    o="$(sh_on "$x" "ls -A $(q "$(test_dir "$x")") | grep '^tmtest-' | grep -v '^tmtest-marker-'" | tr '\n' ' ')"
    [ -z "$o" ] || log "  WARNING: leftovers of an earlier run on $x: $o (run.sh --clean removes them; never done automatically)"
  done
  marker_check
}

# marker_check: a small file written into A's folder must show up in B's folder and the other way
# round, proving the two folders really sync to each other (fails in about a minute, not in S1).
marker_check() {
  local x y n start
  for x in A B; do
    y="$(other "$x")"
    n="tmtest-marker-$RUNID-$x.txt"
    sh_on "$x" "printf %s marker-$RUNID-$x >$(q "$(test_dir "$x")/$n")" || die "cannot write into the test folder on $x"
    start=$SECONDS
    until [ "$(sh_on "$y" "cat $(q "$(test_dir "$y")/$n") 2>/dev/null")" = "marker-$RUNID-$x" ]; do
      tick
      if [ $((SECONDS - start)) -ge "$MARKER_TIMEOUT" ]; then
        rm_markers
        die "a marker file written on $x did not reach the test folder on $y within ${MARKER_TIMEOUT}s: the two folders do not sync to each other (different Dropbox accounts or folders? Dropbox paused?)"
      fi
      sleep 2
    done
  done
  rm_markers
  log "  marker files travelled A->B and B->A through the test folders"
}
rm_markers() {
  local x
  for x in A B; do sh_on "$x" "rm -f $(q "$(test_dir "$x")")/tmtest-marker-$(q "$RUNID")-A.txt $(q "$(test_dir "$x")")/tmtest-marker-$(q "$RUNID")-B.txt"; done
}

# clean_leftovers: --clean only. Removes tmtest-* entries in the two test folders.
clean_leftovers() {
  local x names n
  for x in A B; do
    valid_test_dir "$(test_dir "$x")" "$((1 - SELF_TEST))" || die "bad TEST_DIR_$x"
    phys_ok "$x" || die "test folder on $x does not resolve to $TEST_NAME"
    names="$(sh_on "$x" "ls -A $(q "$(test_dir "$x")") | grep '^tmtest-'")"
    while IFS= read -r n; do
      [ -n "$n" ] || continue
      case "$n" in */* | *..*) continue ;; tmtest-*) ;; *) continue ;; esac
      log "  removing $x: $n"
      sh_on "$x" "rm -rf $(q "$(test_dir "$x")/$n")"
    done <<EOF
$names
EOF
  done
  log "clean done"
}

run_scenario() {
  local id="$1" r x
  PKG="tmtest-$id-$RUNID.vault"
  SCN_FAILS="" SCN_SKIP="" SCN_CC="n/a" SCN_PASS_LABEL="PASS"
  log ""
  log "== $id: $(scn_title "$id")  (package $PKG)"
  "s_$id"
  for x in A B; do
    dbx_running "$x" || dbx_open "$x" || {
      ABORT=1
      fail "Dropbox did not restart on $x after the scenario; run stopped"
      echo "!!! Dropbox is NOT running on $x and did not restart. The run is stopped." >&2
    }
  done
  if [ "$SCN_CC" != "n/a" ]; then log "  conflict copy seen: $SCN_CC"; fi
  if [ -n "$SCN_SKIP" ]; then
    r="SKIP"; log "SKIP $id: $SCN_SKIP"
  elif [ -z "$SCN_FAILS" ]; then
    r="$SCN_PASS_LABEL"; log "$r $id"
    if [ "$KEEP" = 0 ]; then remove_pkg A; remove_pkg B; [ "$SELF_TEST" = 1 ] && rm -rf "${ST:?}/cloud/$PKG"; fi
  else
    r="FAIL"; NFAIL=$((NFAIL + 1)); log "FAIL $id$SCN_FAILS"
    log "     package kept for inspection: A:$(pkg A)  B:$(pkg B)"
    SCN_FAILS="$(echo "$SCN_FAILS" | head -1 | sed 's/^ *//')"
  fi
  RESULTS="$RESULTS$id|$r|$(scn_title "$id")|$(echo "${SCN_SKIP:-$SCN_FAILS}" | cut -c1-100)$([ "$SCN_CC" != "n/a" ] && echo " conflict copy seen: $SCN_CC")
"
}

summary() {
  log ""
  log "== summary"
  printf '%-5s %-27s %s\n' ID RESULT NOTE
  printf '%s' "$RESULTS" | while IFS='|' read -r i r t n; do
    [ -n "$i" ] || continue
    printf '%-5s %-27s %s%s\n' "$i" "$r" "$t" "${n:+  ($n)}"
  done
  log ""
  if [ "$NFAIL" = 0 ]; then log "two-mac: all run scenarios passed"; else log "two-mac: $NFAIL scenario(s) FAILED"; fi
}

new_runid() { RUNID="$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 6)"; }
new_pw() { PW="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 28)"; }

run_main() {
  local s
  new_runid
  new_pw
  log "two-mac sync scenarios, run $RUNID (test password generated for this run only)"
  preflight
  for s in $WANT; do
    case " $ALL_SCENARIOS " in *" $s "*) run_scenario "$s" ;; *) die "unknown scenario $s (known: $ALL_SCENARIOS)" ;; esac
    if [ "$ABORT" = 1 ]; then log "RUN STOPPED: Dropbox could not be restarted; remaining scenarios not run"; break; fi
  done
}

# ---- self-test (one Mac, no ssh, no Dropbox) -----------------------------------------------------
# "B" is a second directory run through the same script transport (rsh = local bash); "the cloud" is
# st_tick above. Besides the scenarios it checks the guards, a sync timeout report, and that the
# password never shows in a process command line or in any file/log.
st_setup() {
  V="${VAULT_BIN:-$ROOT/target/debug/vault}"
  [ -x "$V" ] || die "missing $V"
  ST="$(mktemp -d "${TMPDIR:-/tmp}/vault-two-mac-selftest.XXXXXX")" || die "mktemp"
  mkdir -p "$ST/state" "$ST/cloud" "$ST/A/$TEST_NAME" "$ST/B/$TEST_NAME" "$ST/home-A" "$ST/home-B"
  TEST_DIR_A="$ST/A/$TEST_NAME" TEST_DIR_B="$ST/B/$TEST_NAME"
  REPO_A="$ROOT" REPO_B="$ROOT" CLI_A="$V" CLI_B="$V"
  INIT_EXTRA="--kdf-test-params"
  EXTRA_ENV_A="VAULT_DEV_KDF=1 HOME=$ST/home-A" EXTRA_ENV_B="VAULT_DEV_KDF=1 HOME=$ST/home-B"
  SYNC_TIMEOUT=30 STABLE_SECS=2 POLL_SECS=1 ORDER_GAP=1 MARKER_TIMEOUT=10
  : >"$ST/state/online-A"; : >"$ST/state/online-B"
  mkdir -p "$ST/scratch-A" "$ST/scratch-B"; SCRATCH_A="$ST/scratch-A" SCRATCH_B="$ST/scratch-B"
  CONFIG_LOADED=1
  new_pw
}

self_test() {
  local ok=0 watch rc c V
  if [ -z "${VAULT_BIN:-}" ]; then (cd "$ROOT" && cargo build -q -p vault-cli) || die "cargo build -p vault-cli failed"; fi
  st_setup
  # sample the process table for the password while everything runs
  ( while :; do ps -axww -o command= | PWX="$PW" awk 'index($0, ENVIRON["PWX"]) {print "LEAK: " substr($0, 1, 60)}' >>"$ST/ps-leaks"; sleep 0.05; done ) &
  watch=$!
  {
    run_main
    self_checks
    summary
    echo "$NFAIL" >"$ST/nfail"
  } 2>&1 | tee "$ST/out.log"
  NFAIL="$(cat "$ST/nfail" 2>/dev/null || echo 1)"
  kill "$watch" 2>/dev/null
  wait "$watch" 2>/dev/null
  c=0
  [ -s "$ST/ps-leaks" ] && { echo "SELF-TEST FAIL: password seen in ps: $(head -1 "$ST/ps-leaks")"; c=1; }
  grep -rlaF -- "$PW" "$ST" >/dev/null 2>&1 && { echo "SELF-TEST FAIL: password found in a file or the log under $ST"; c=1; }
  [ "$c" = 0 ] && echo "self-test: password absent from ps samples, log and all files"
  [ "$NFAIL" = 0 ] && [ "$c" = 0 ] && ok=1
  rc=$((1 - ok))
  [ "$rc" = 0 ] && echo "SELF-TEST PASS" || echo "SELF-TEST FAIL"
  return "$rc"
}

check() { # check ID RESULT(0=ok) TITLE
  if [ "$2" = 0 ]; then RESULTS="${RESULTS}$1|PASS|$3|
"; log "PASS $1 $3"
  else RESULTS="${RESULTS}$1|FAIL|$3|
"; NFAIL=$((NFAIL + 1)); log "FAIL $1 $3"; fi
}

self_checks() {
  local rc=0 save n out pid i ln
  log ""
  log "== self-checks of the script itself"
  # G1 guards
  valid_test_dir "/x/Dropbox/vault-two-mac-test" 1 || rc=1 # a valid path is accepted
  valid_test_dir "/x/vault-two-mac-test" 0 || rc=1
  valid_test_dir "/x/Dropbox/other" 1 && rc=1
  valid_test_dir "/x/vault-two-mac-test/.." 0 && rc=1
  valid_test_dir "/x/Dropbox/vault-two-mac-test/" 1 && rc=1
  valid_test_dir "/x/Dropbox/../vault-two-mac-test" 1 && rc=1
  valid_test_dir "/x/NotDropbox/vault-two-mac-test2" 1 && rc=1
  valid_test_dir "relative/Dropbox/vault-two-mac-test" 1 && rc=1
  valid_test_dir "/x/folder/vault-two-mac-test" 1 && rc=1
  mkdir -p "$ST/wrongname" "$ST/links"
  ln -s "$ST/wrongname" "$ST/links/$TEST_NAME"
  valid_test_dir "$ST/links/$TEST_NAME" 0 && rc=1 # symlink to a wrongly named folder
  save="$TEST_DIR_A"; TEST_DIR_A="$ST/links/$TEST_NAME"
  phys_ok A && rc=1 # the physical check on the side also refuses it
  TEST_DIR_A="$save"
  phys_ok A || rc=1
  check G1 "$rc" "guard accepts a valid test folder, refuses wrong name, Dropbox, .., trailing slash, relative, symlink"
  # G2 remove refuses bad names
  rc=0
  save="$PKG"
  for n in evil tmtest-x "tmtest-x/../y.vault" "../tmtest-x.vault" "tmtest-a.vault/.." "" "x.vault" "tmtest-..vault"; do
    PKG="$n"
    remove_pkg A 2>/dev/null && rc=1
  done
  PKG="$save"
  check G2 "$rc" "remove refuses non-test package names"
  # G3 a timeout must fail with hashes and listings: B stays offline, A edits
  PKG="tmtest-neg-$RUNID.vault"
  cli A init $INIT_EXTRA >/dev/null 2>&1
  tick
  dbx_quit B
  add_item A Neg >/dev/null 2>&1
  save="$SYNC_TIMEOUT"; SYNC_TIMEOUT=3
  wait_sync 0; rc=$?
  SYNC_TIMEOUT="$save"
  dbx_open B
  case "$WAIT_MSG" in *"sha256 A="*"B="*) n=0 ;; *) n=1 ;; esac
  check G3 "$([ "$rc" = 1 ] && [ "$n" = 0 ] && echo 0 || echo 1)" "offline B: wait_sync fails and reports hashes"
  remove_pkg A; remove_pkg B
  # G4 a fake cloud that keeps copying while "offline" must be caught
  PKG="tmtest-leak-$RUNID.vault"
  SCN_FAILS=""
  setup_pair Leak >/dev/null 2>&1
  go_offline A B >/dev/null
  ST_LEAK=1
  edit_item A Leak --set username=la >/dev/null 2>&1
  edit_item B Leak --set url=lb >/dev/null 2>&1
  offline_check >/dev/null 2>&1; rc=$?
  ST_LEAK=0
  case "$SCN_FAILS" in *"sync was not paused"*) n=0 ;; *) n=1 ;; esac
  save="$SCN_FAILS"; SCN_FAILS=""
  check G4 "$([ "$rc" = 1 ] && [ "$n" = 0 ] && echo 0 || echo 1)" "offline_check reports 'sync was not paused' when the cloud keeps copying"
  go_online A B >/dev/null
  remove_pkg A; remove_pkg B
  # G6 --clean removes tmtest-* names with spaces, parentheses and an apostrophe, nothing else
  rc=0
  mkdir -p "$TEST_DIR_A/tmtest-x (B's conflicted copy).vault" "$TEST_DIR_B/tmtest-y (A's copy) 2.vault" "$TEST_DIR_A/tmtest-*star" "$TEST_DIR_A/keepme (1)"
  clean_leftovers >/dev/null 2>&1
  [ ! -e "$TEST_DIR_A/tmtest-x (B's conflicted copy).vault" ] || rc=1
  [ ! -e "$TEST_DIR_B/tmtest-y (A's copy) 2.vault" ] || rc=1
  [ ! -e "$TEST_DIR_A/tmtest-*star" ] || rc=1
  [ -d "$TEST_DIR_A/keepme (1)" ] || rc=1
  rmdir "$TEST_DIR_A/keepme (1)" 2>/dev/null
  check G6 "$rc" "--clean removes tmtest-* names with spaces, parentheses, apostrophe, glob chars; keeps other files"
  # G7 unreadable vault.bin is reported as a read error, not as "sync was not paused"
  PKG="tmtest-none-$RUNID.vault"
  SCN_FAILS=""
  offline_check >/dev/null 2>&1; rc=$?
  case "$SCN_FAILS" in *"cannot read vault.bin"*) n=0 ;; *) n=1 ;; esac
  SCN_FAILS=""
  check G7 "$([ "$rc" = 1 ] && [ "$n" = 0 ] && echo 0 || echo 1)" "offline_check reports a read error when both hashes are none"
  # G5 interrupted run: cleanup runs once, restarts Dropbox, prints the Dropbox line once, exit 130
  out="$ST/probe.out"
  bash "$0" --interrupt-probe >"$out" 2>&1 &
  pid=$!
  i=0
  until grep -q '^ready' "$out" 2>/dev/null || [ "$i" -ge 40 ]; do sleep 0.5; i=$((i + 1)); done
  kill -TERM "$pid" 2>/dev/null # TERM: a background job ignores SIGINT; the script traps both alike
  sleep 0.05
  kill -TERM "$pid" 2>/dev/null # a second signal must not cut cleanup short
  wait "$pid"; rc=$?
  ln="$(grep -c '^Dropbox:' "$out")"
  if [ "$rc" = 130 ] && [ "$ln" = 1 ] && grep -q '^Dropbox: A=running B=running$' "$out"; then rc=0; else rc=1; fi
  check G5 "$rc" "interrupt: cleanup once, Dropbox restarted, final Dropbox line printed once, exit 130"
}

# ---- main -------------------------------------------------------------------------------------
if [ "$PROBE" = 1 ]; then # hidden child of self-check G5: sit "offline" until signalled
  st_setup
  DBX_TOUCHED=1
  dbx_quit B
  echo ready
  sleep 60 &
  wait $!
  exit 0
fi

if [ "$SELF_TEST" = 1 ]; then
  self_test
  exit $?
fi

load_config() { # read only the expected variable names; reject any other assignment
  local v bad out
  bad="$(grep -E '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=' "$CONFIG" |
    sed -E 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=.*/\2/' | sort -u |
    while read -r v; do case " $CFG_VARS " in *" $v "*) ;; *) printf '%s ' "$v" ;; esac; done)"
  [ -z "$bad" ] || die "unknown variable(s) in $CONFIG: $bad(allowed: $CFG_VARS)"
  # evaluate the file in a subshell and take back only the allowed names
  out="$( ( . "$CONFIG" >/dev/null 2>&1; for v in $CFG_VARS; do printf '%s=%q\n' "$v" "${!v-}"; done ) )" || die "cannot read $CONFIG"
  eval "$out"
}

CONFIG="$TM/config.local"
[ -f "$CONFIG" ] || die "missing $CONFIG (copy $TM/config.example)"
load_config
[ -n "$REPO_B" ] && [ -n "$TEST_DIR_A" ] && [ -n "$TEST_DIR_B" ] && [ -n "$SSH_B" ] || die "SSH_B, REPO_B, TEST_DIR_A, TEST_DIR_B must be set in $CONFIG"
for v in SYNC_TIMEOUT STABLE_SECS POLL_SECS ORDER_GAP CLOCK_SKEW_MAX; do
  case "$(eval "echo \$$v")" in '' | *[!0-9]*) die "$v must be a whole number of seconds" ;; esac
done
[ "$ORDER_GAP" -ge 10 ] || die "ORDER_GAP must be at least 10 (seconds between two actions whose order matters)"
CTL_DIR="$(mktemp -d /tmp/vtm.XXXXXX)" || die "cannot create the ssh control dir"
CONFIG_LOADED=1
if [ "$CLEAN" = 1 ]; then
  [ "$(rsh 'echo ok' </dev/null 2>/dev/null)" = ok ] || die "ssh to $SSH_B failed non-interactively"
  clean_leftovers
  exit 0
fi
run_main
summary
[ "$NFAIL" = 0 ] && [ "$ABORT" = 0 ]
