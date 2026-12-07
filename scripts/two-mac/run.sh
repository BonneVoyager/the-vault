#!/usr/bin/env bash
# Two-Mac sync scenarios (S1-S6, S10 of docs/two-device-sync-checklist.md) over ssh and a real
# Dropbox folder, driven through the vault CLI. The script never starts, stops or controls Dropbox:
# "offline" edits happen on a scratch copy outside the synced folder and are put back at the same moment. Bash 3.2 compatible (macOS /bin/bash).
# Usage: scripts/two-mac/run.sh [--keep] [S1 S2 ...]
#        scripts/two-mac/run.sh --clean          (remove tmtest-* leftovers of a killed run, then exit)
#        scripts/two-mac/run.sh --self-test      (one Mac, no ssh, no Dropbox; fake cloud)
# Exit status: 0 all PASS/SKIP, 1 a scenario FAILED, 3 no failure but some INCONCLUSIVE, 2 setup/usage error.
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
SYNC_TIMEOUT=300 STABLE_SECS=15 POLL_SECS=3 ORDER_GAP=10 CLOCK_SKEW_MAX=5
INIT_EXTRA="" EXTRA_ENV_A="" EXTRA_ENV_B="" ST=""
SCRATCH_A="" SCRATCH_B="" CLEANED=0
PW="" ITEM_PW="item-pw-0" CLI_PKG="" PKG="" WAIT_MSG="" FV=""
SCN_SKIP="" RESULTS="" NFAIL=0 NINC=0 CONFIG_LOADED=0 CTL_DIR="" ST_SERIALISE=0
SCN_INCONCL="" SCN_CCS="" OFFLINE=0 PRE_A="" PRE_B="" SA="" SB=""
SEEN_CC="" SETTLE_H1="" PB_A="" PB_B="" PB_BGP="" PB_FIFO="" PB_ACK="" ST_ABORT=0 SCN_GAPS="" RES2=""
ST_DROP=0 MAX_ATTEMPTS=6 LEFTOVER_HINT=0 ROW_ID="" SCN_PASS_EXTRA="" MARKER_TIMEOUT=60 PATH_A="" PATH_B=""
CFG_VARS="SSH_B REPO_A REPO_B TEST_DIR_A TEST_DIR_B CLI_A CLI_B SYNC_TIMEOUT STABLE_SECS POLL_SECS ORDER_GAP CLOCK_SKEW_MAX MAX_ATTEMPTS"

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
spkg() { echo "$(test_dir "$1")/$PKG"; } # the synced package in the test folder
off_dir() { echo "$(scratch "$1")/offline-$PKG"; } # the scratch copy used while "offline"
# pkg SIDE: the package the CLI works on: the probe package, the scratch copy while offline, else the synced one.
pkg() { if [ -n "$CLI_PKG" ]; then echo "$CLI_PKG"; elif [ "$OFFLINE" = 1 ]; then off_dir "$1"; else spkg "$1"; fi; }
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

# ---- "offline" without touching Dropbox ---------------------------------------------------------
# Quitting the Dropbox app does not pause sync (the File Provider processes keep running), so the
# script never controls Dropbox. "Offline" = the package is copied to the scratch dir (outside every
# synced folder) and the CLI edits that copy. "Online" = both edited vault.bin files are put back with
# the product's own write pattern (temp file `.vault.bin.tmp-<8 hex>` in the package, then an atomic
# rename over vault.bin), on both Macs at nearly the same moment. For the provider that is "both
# devices changed vault.bin from the same parent revision".
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time() * 1000'; }
hex8() { LC_ALL=C tr -dc '0-9a-f' </dev/urandom | head -c 8; }
# blob_copy_snippet SRC_DIR DST_DIR: shell code (one line) that copies the regular files `*.bin` directly
# inside SRC_DIR into DST_DIR without overwriting and without following links. Refuses (non-zero) when
# SRC_DIR or DST_DIR is a symlink or DST_DIR exists and is not a directory; SRC_DIR absent = nothing to do.
blob_copy_snippet() {
  local s d t
  s="$(q "$1")"; d="$(q "$2")"
  # a failed copy fails the snippet; an existing name (file or link) is left alone, not an error
  t='( set -o pipefail; s=%s; d=%s; if [ -L "$s" ]; then exit 1; fi; [ -d "$s" ] || exit 0; if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then exit 1; fi; mkdir -p "$d" && find "$s" -maxdepth 1 -type f -name \*.bin -print0 | while IFS= read -r -d "" f; do b="${f##*/}"; if [ -e "$d/$b" ] || [ -L "$d/$b" ]; then continue; fi; cp -n "$f" "$d/" || exit 1; done )'
  # shellcheck disable=SC2059
  printf "$t" "$s" "$d"
}
off_hash() { local h; h="$(sh_on "$1" "shasum -a 256 $(q "$(off_dir "$1")/vault.bin") 2>/dev/null | awk '{print \$1}'")"; echo "${h:-none}"; }

offline_discard() { # remove the scratch copies (only under the scratch dir, only offline-tmtest-*.vault)
  local x od
  for x in A B; do
    od="$(off_dir "$x")"
    case "$od" in
      "$(scratch "$x")"/offline-tmtest-*.vault) [ -n "$(scratch "$x")" ] && sh_on "$x" "rm -rf $(q "$od")" ;;
    esac
  done
}

# offline_begin: both Macs must be converged and stable (the caller did that); copy the package
# (vault.bin, attachments/ if present) to each Mac's scratch dir and switch the CLI to the copy.
offline_begin() {
  local x src od
  PRE_A="$(fhash A)"; PRE_B="$(fhash B)"
  if [ "$PRE_A" = none ] || [ "$PRE_A" != "$PRE_B" ]; then
    fail "not converged before going offline (A=$PRE_A B=$PRE_B)"
    return 1
  fi
  for x in A B; do
    src="$(spkg "$x")"; od="$(off_dir "$x")"
    step "$x goes offline: the package is copied to scratch (outside Dropbox); edits go to the copy"
    sh_on "$x" "rm -rf $(q "$od") && mkdir -p $(q "$od") && cp $(q "$src/vault.bin") $(q "$od")/ && $(blob_copy_snippet "$src/attachments" "$od/attachments")" ||
      { fail "could not copy the package to scratch on $x"; return 1; }
  done
  OFFLINE=1
}

# putback_cleanup: idempotent; kills and reaps B's background session, closes the go fifo, and removes
# THIS run's prepared temp files (exact names tracked in PB_A/PB_B, only <test dir>/tmtest-*.vault/.vault.bin.tmp-<8 hex>).
# Called on every failure path, at the end of putback and from the exit/interrupt trap.
putback_cleanup() {
  local x t
  exec 9>&-
  if [ -n "$PB_BGP" ]; then
    pkill -P "$PB_BGP" 2>/dev/null
    kill "$PB_BGP" 2>/dev/null
    wait "$PB_BGP" 2>/dev/null
    PB_BGP=""
  fi
  [ -z "$PB_FIFO$PB_ACK" ] || rm -f "$PB_FIFO" "$PB_ACK"
  PB_FIFO="" PB_ACK=""
  for x in A B; do
    if [ "$x" = A ]; then t="$PB_A"; else t="$PB_B"; fi
    [ -n "$t" ] || continue
    case "$t" in
      "$(test_dir "$x")"/tmtest-*.vault/.vault.bin.tmp-????????) sh_on "$x" "rm -f $(q "$t")" ;;
    esac
    if [ "$x" = A ]; then PB_A=""; else PB_B=""; fi
  done
}
pb_fail() { fail "$1"; putback_cleanup; offline_discard; }

# putback: tmp files first (the product's temp name), then both atomic renames back to back. B's
# rename is started through the open ssh connection: its bash session waits on a fifo ("go" is one
# byte) and renames ONLY on "go" within 60 s; on EOF, a wrong line or a timeout it deletes its temp
# file and does nothing else. A's local rename follows at once. The window between the renames is
# measured and printed. This is a raw rename: it bypasses the app's own save path (which re-reads the
# file on disk and merges before writing), so the conflict is created the hard way, on purpose.
putback() {
  local x hx i tf ta tk bound t_a t_b
  OFFLINE=0 SEEN_CC="" SETTLE_H1=""
  SA="$(off_hash A)"; SB="$(off_hash B)"
  step "offline files: A=${SA%"${SA#????????}"} B=${SB%"${SB#????????}"}"
  if [ "$SA" = none ] || [ "$SB" = none ] || [ "$SA" = "$SB" ]; then
    pb_fail "the offline edits did not produce two different vault.bin files (A=$SA B=$SB)"
    return 1
  fi
  if [ "$(fhash A)" != "$PRE_A" ] || [ "$(fhash B)" != "$PRE_B" ]; then
    pb_fail "the synced vault.bin changed while 'offline' (something else wrote into the test folder)"
    return 1
  fi
  for x in A B; do
    hx="$(hex8)"
    if [ "$x" = A ]; then PB_A="$(spkg A)/.vault.bin.tmp-$hx"; else PB_B="$(spkg B)/.vault.bin.tmp-$hx"; fi
    # blobs first (never overwriting), then the temp file the rename will use
    sh_on "$x" "$(blob_copy_snippet "$(off_dir "$x")/attachments" "$(spkg "$x")/attachments") && cp $(q "$(off_dir "$x")/vault.bin") $(q "$(spkg "$x")/.vault.bin.tmp-$hx")" ||
      { pb_fail "could not prepare the temp file on $x"; return 1; }
  done
  t_a="$PB_A"; t_b="$PB_B"
  step "temp files prepared (.vault.bin.tmp-<8 hex> beside vault.bin on both Macs); firing both renames"
  PB_FIFO="$(scratch A)/go.fifo"; PB_ACK="$(scratch A)/ack.txt"
  rm -f "$PB_FIFO"; mkfifo "$PB_FIFO"; : >"$PB_ACK"
  ( run_script B "echo ready; IFS= read -r -t 60 go && [ \"\$go\" = go ] && mv -f $(q "$t_b") $(q "$(spkg B)/vault.bin") && echo done || { rm -f $(q "$t_b"); echo aborted; }" <"$PB_FIFO" >"$PB_ACK" 2>&1 ) &
  PB_BGP=$!
  exec 9>"$PB_FIFO"
  i=0
  until grep -q '^ready' "$PB_ACK" 2>/dev/null || [ "$i" -ge 150 ]; do sleep 0.1; i=$((i + 1)); done
  if ! grep -q '^ready' "$PB_ACK"; then pb_fail "B's rename session did not start: $(head -c 200 "$PB_ACK")"; return 1; fi
  if [ "$SELF_TEST" = 1 ] && [ "$ST_ABORT" = 1 ]; then pb_fail "put-back aborted (self-test hook)"; return 1; fi
  if [ "$SELF_TEST" = 1 ] && [ "$ST_SERIALISE" -gt 0 ]; then
    # fake cloud: deliver A's file to B before B's rename lands (the provider serialises the writes)
    ST_SERIALISE=$((ST_SERIALISE - 1))
    tf="$(now_ms)"
    mv -f "$t_a" "$(spkg A)/vault.bin" || { pb_fail "A's rename failed"; return 1; }
    ta="$(now_ms)"; PB_A=""
    st_tick
    printf 'go\n' >&9
  else
    tf="$(now_ms)"
    printf 'go\n' >&9
    mv -f "$t_a" "$(spkg A)/vault.bin" || { pb_fail "A's rename failed"; return 1; }
    ta="$(now_ms)"; PB_A=""
  fi
  exec 9>&-
  i=0
  until grep -q '^done\|^aborted' "$PB_ACK" 2>/dev/null || [ "$i" -ge 400 ]; do sleep 0.05; i=$((i + 1)); done
  tk="$(now_ms)"
  if ! grep -q '^done' "$PB_ACK"; then pb_fail "B's rename did not complete: $(head -c 200 "$PB_ACK")"; return 1; fi
  PB_B=""
  bound=$((ta - tf)); [ $((tk - tf)) -gt "$bound" ] && bound=$((tk - tf))
  SCN_GAPS="$SCN_GAPS $bound"
  step "put-back: renames fired within <= ${bound} ms of each other (A done +$((ta - tf)) ms, B acknowledged +$((tk - tf)) ms after B's go signal)"
  putback_cleanup
  offline_discard
}

# settle: wait for the Macs to agree; conflicted copies are sampled at every poll from the put-back on,
# and if none was seen yet, keep looking for STABLE_SECS more (a copy can arrive late).
settle() {
  local extra=0 late=0
  step "wait until vault.bin and the set of conflicted copies are identical on both Macs and stable ${STABLE_SECS}s (timeout ${SYNC_TIMEOUT}s)"
  wait_sync 1 || { fail "$WAIT_MSG"; return 1; }
  while [ -z "$SEEN_CC" ] && [ "$extra" -lt "$STABLE_SECS" ]; do
    tick; sleep "$POLL_SECS"; extra=$((extra + POLL_SECS))
    sample_cc
    [ -z "$SEEN_CC" ] || late=1
  done
  if [ "$late" = 1 ]; then
    step "a conflicted copy arrived late; waiting for it to settle"
    wait_sync 1 || { fail "$WAIT_MSG"; return 1; }
  fi
  SETTLE_H1="$(fhash A)"
  step "conflict copy seen so far: $([ -n "$SEEN_CC" ] && echo yes || echo no)"
}
sample_cc() { local n; n="$(conflicts A)$(conflicts B)"; [ -z "$n" ] || SEEN_CC="$SEEN_CC$n"; }

offline_end() { putback && settle && merge_round; }

# judge: call after the assertions of one offline block. Returns 1 when the scenario must stop.
# A PASS always means "a conflicted copy was produced (seen at any time) and merged correctly".
#  - failures plus a serialised outcome (no conflict, surviving file = one side's file): INCONCLUSIVE.
#  - no conflicted copy at all: INCONCLUSIVE, whatever the assertions say.
#  - any other failure stays a FAIL.
# INCONCLUSIVE says nothing about the product: the script's simultaneous put-back did not produce a conflict.
judge() {
  local blk=no ser=0
  [ -z "$SEEN_CC" ] || blk=yes
  if [ "$blk" = no ] && { [ "$SETTLE_H1" = "$SA" ] || [ "$SETTLE_H1" = "$SB" ]; }; then ser=1; fi
  SCN_CCS="$SCN_CCS $blk"
  if [ -n "$SCN_FAILS" ]; then
    if [ "$blk" = no ] && [ "$ser" = 1 ]; then
      SCN_INCONCL="the script's simultaneous put-back did not produce a conflict (the provider delivered one write before the other was seen)"
      SCN_FAILS=""
    fi
    return 1
  fi
  if [ "$blk" = no ]; then
    SCN_INCONCL="the script's simultaneous put-back did not produce a conflict (the provider delivered one write before the other was seen)"
    return 1
  fi
  return 0
}

# Fake cloud for the self-test (always "online", like the real provider): one cloud copy of the package per scenario, a last-synced hash per
# side, Dropbox-style outcomes. Files move with the lab's copy_pkg (tmp + rename).
st_raw_hash() { local h; h="$(shasum -a 256 "$(spkg "$1")/vault.bin" 2>/dev/null | awk '{print $1}')"; echo "${h:-none}"; }
st_cloud_hash() { local h; h="$(shasum -a 256 "$ST/cloud/$PKG/vault.bin" 2>/dev/null | awk '{print $1}')"; echo "${h:-none}"; }
st_tick() {
  local cloud="$ST/cloud/$PKG" x o h base ch stamp f n got
  for f in "$TEST_DIR_A"/tmtest-marker-* "$TEST_DIR_B"/tmtest-marker-*; do # marker files travel both ways
    [ -f "$f" ] || continue
    n="$(basename "$f")"
    [ -f "$TEST_DIR_A/$n" ] || cp "$f" "$TEST_DIR_A/$n"
    [ -f "$TEST_DIR_B/$n" ] || cp "$f" "$TEST_DIR_B/$n"
  done
  [ "$ST_DROP" = 1 ] && return 0
  [ -n "$PKG" ] || return 0
  mkdir -p "$cloud/cc"
  for x in A B; do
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
fhash() { local h; h="$(sh_on "$1" "shasum -a 256 $(q "$(spkg "$1")/vault.bin") 2>/dev/null | awk '{print \$1}'")"; echo "${h:-none}"; }
conflicts() { sh_on "$1" "ls -A $(q "$(spkg "$1")") 2>/dev/null | grep -i 'conflicted copy'"; }
listing() { sh_on "$1" "ls -laA $(q "$(spkg "$1")") 2>&1; echo '-- test folder:'; ls -laA $(q "$(test_dir "$1")") 2>&1"; }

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
    [ -z "$ca$cb" ] || SEEN_CC="$SEEN_CC$ca$cb" # remember any conflicted copy ever seen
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

# converge: both online assumed. Settle (copies allowed), then the CLI `sync` stands in for the app's
# merge: A, wait, B, wait. Fails the scenario with what was seen.
converge() {
  step "wait until vault.bin is identical on both Macs and stable ${STABLE_SECS}s (timeout ${SYNC_TIMEOUT}s)"
  wait_sync 1 || { fail "$WAIT_MSG"; return 1; }
  merge_round || return 1
}
merge_round() {
  local x o r=0
  while :; do
    for x in A B; do
      step "$x: vault sync (stands in for the app's automatic merge)"
      o="$(cli "$x" sync 2>&1)" || { fail "sync on $x failed: $o"; return 1; }
      wait_sync 1 || { fail "after sync on $x: $WAIT_MSG"; return 1; }
    done
    [ -z "$(conflicts A)$(conflicts B)" ] && break
    r=$((r + 1))
    if [ "$r" -ge 3 ]; then fail "a conflicted copy is still present after 3 rounds of sync: A='$(conflicts A | tr '\n' ';')' B='$(conflicts B | tr '\n' ';')'"; return 1; fi
    step "a conflicted copy is present (again); syncing once more"
  done
  wait_sync 0 || { fail "after the last sync: $WAIT_MSG"; return 1; }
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
    bad="$(sh_on "$x" "ls -A $(q "$(spkg "$x")") 2>/dev/null" | while IFS= read -r n; do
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
  fa="$(sh_on A "xxd -s 4 -l 2 -p $(q "$(spkg A)/vault.bin")")"
  fb="$(sh_on B "xxd -s 4 -l 2 -p $(q "$(spkg B)/vault.bin")")"
  step "format version bytes: A=$fa B=$fb"
  expect_eq "$fa" "$fb" "format version of vault.bin"
  assert_clean
}

s_S2() {
  local x
  setup_pair Login1 || return 0
  offline_begin || return 0
  edit_item A Login1 --set username=alice || return 0
  edit_item B Login1 --set url=https://example.org || return 0
  offline_end || return 0
  for x in A B; do
    expect_field "$x" Login1 username alice
    expect_field "$x" Login1 url https://example.org
  done
  same_hash
  judge || return 0
  assert_clean
}

s_S3() {
  local x
  SCN_PASS_EXTRA="history not checked"
  setup_pair Login1 || return 0
  step "round 1: A first, B ${ORDER_GAP}s later; B must win"
  offline_begin || return 0
  set_password A Login1 from-A-1 || return 0
  gap
  set_password B Login1 from-B-2 || return 0
  offline_end || return 0
  for x in A B; do expect_field "$x" Login1 password from-B-2; done
  same_hash
  judge || return 0
  step "round 2 (3.7): roles reversed, B first, A later; A must win"
  offline_begin || return 0
  set_password B Login1 from-B-3 || return 0
  gap
  set_password A Login1 from-A-4 || return 0
  offline_end || return 0
  for x in A B; do expect_field "$x" Login1 password from-A-4; done
  same_hash
  judge || return 0
  step "NOTE: the losing values stay in password history, but the CLI cannot show history; not asserted here (check 3.5 in the app)"
  assert_clean
}

s_S4() {
  local x
  setup_pair Login2 || return 0
  add_item A Login3 || return 0
  converge || return 0
  offline_begin || return 0
  step "order 1 on Login2: A deletes, then B edits ${ORDER_GAP}s later (edit is later: item must live)"
  cli A rm Login2 >/dev/null 2>&1 || { fail "A rm Login2"; return 0; }
  gap
  edit_item B Login2 --set username=bob-edit || return 0
  step "order 2 on Login3: B edits, then A deletes ${ORDER_GAP}s later (delete is later: item must be gone)"
  edit_item B Login3 --set username=bob-early || return 0
  gap
  cli A rm Login3 >/dev/null 2>&1 || { fail "A rm Login3"; return 0; }
  offline_end || return 0
  for x in A B; do
    expect_eq "$(titles "$x")" "Login2 " "$x items"
    expect_field "$x" Login2 username bob-edit
  done
  same_hash
  judge || return 0
  assert_clean
}

s_S5() {
  local x
  setup_pair Login1 || return 0
  offline_begin || return 0
  edit_item A Login1 --title Login1-renamed || return 0
  edit_item B Login1 --favorite || return 0
  offline_end || return 0
  for x in A B; do
    expect_eq "$(titles "$x")" "Login1-renamed " "$x title"
    expect_eq "$(cli "$x" list --favorites 2>/dev/null | awk -F'  ' '{print $2}' | tr '\n' ' ')" "Login1-renamed " "$x favourites"
  done
  same_hash
  judge || return 0
  assert_clean
}

s_S6() {
  local x t
  if ! cli_has_flag edit --untag || ! cli_has_flag edit --icon; then
    SCN_SKIP="CLI edit has no --untag/--icon"
    return 0
  fi
  setup_pair Login1 --tag one --tag two || return 0
  offline_begin || return 0
  edit_item A Login1 --untag one || return 0
  edit_item A Login1 --tag one || return 0
  edit_item B Login1 --icon 'letter:#abcdef' || return 0
  offline_end || return 0
  for x in A B; do
    t="$(tags_of "$x" Login1)"
    step "$x tags: $t"
    case "$t" in two*one*) ;; *) fail "$x tags not in order two, one: '$t'" ;; esac
    cli "$x" get Login1 2>/dev/null | grep -q '^Icon: letter #abcdef' || fail "$x lost the icon change"
  done
  same_hash
  judge || return 0
  assert_clean
}

s_S10() {
  local x
  setup_pair Login1 || return 0
  offline_begin || return 0
  edit_item A Login1 --set username=alice10 || return 0
  edit_item B Login1 --set url=https://example.org/10 || return 0
  putback || return 0
  settle || return 0
  judge || return 0 # no conflicted copy: INCONCLUSIVE
  step "conflicted copies seen: $(conflicts A | tr '\n' ';')$(conflicts B | tr '\n' ';')"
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
  p="$(spkg "$1")"
  valid_test_dir "$(dirname "$p")" 0 || { echo "refusing to remove $p" >&2; return 1; }
  case "$PKG" in tmtest-*.vault) ;; *) echo "refusing to remove $p" >&2; return 1 ;; esac
  case "$PKG" in */* | *..*) echo "refusing to remove $p" >&2; return 1 ;; esac
  sh_on "$1" "rm -rf $(q "$p")"
}

cleanup() {
  trap '' INT TERM # a second Ctrl-C must not cut the cleanup short
  [ "$CLEANED" = 1 ] && return 0
  CLEANED=1
  [ "$PROBE" = 1 ] && echo cleanup-ran
  local x s
  putback_cleanup
  for x in A B; do
    s="$(scratch "$x")"
    case "$s" in */vault-two-mac-scratch.*) sh_on "$x" "rm -rf $(q "$s")" ;; esac
  done
  if [ -n "$CTL_DIR" ]; then
    ssh -o "ControlPath=$CTL_DIR/c" -O exit "$SSH_B" >/dev/null 2>&1
    case "$CTL_DIR" in /tmp/vtm.*) rm -rf "$CTL_DIR" ;; esac
    CTL_DIR=""
  fi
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

# check_skew T0 TB T1: TB is B's reply to `date +%s`, remote data: validated before any arithmetic.
check_skew() {
  local t0="$1" tb="$2" t1="$3" skew
  [[ $tb =~ ^[0-9]{1,12}$ ]] || die "B's reply to 'date +%s' is not a plain number of seconds"
  skew=$((10#$tb - (t0 + t1) / 2)); [ "$skew" -lt 0 ] && skew=$((-skew))
  log "  clock skew between A and B: ${skew}s (limit ${CLOCK_SKEW_MAX}s)"
  [ "$skew" -le "$CLOCK_SKEW_MAX" ] || die "clocks differ by ${skew}s"
}

preflight() {
  local x ca cb t0 t1 tb fa fb pr o s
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
      case "$s" in # the reply of a remote command is data: only an absolute path of the expected shape
        /*/vault-two-mac-scratch.?*) ;;
        *) die "unexpected scratch dir reply from $x" ;;
      esac
      case "$s" in *[[:cntrl:]]*) die "unexpected scratch dir reply from $x" ;; esac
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
  check_skew "$t0" "$tb" "$t1"
  command -v perl >/dev/null || die "perl is needed on A for millisecond timestamps"
  sh_on B 'command -v perl >/dev/null' || die "perl is needed on B"
  log "  (the script does not look at or control the Dropbox app; the marker test below proves files are delivered)"
  for x in A B; do
    o="$(sh_on "$x" "ls -A $(q "$(test_dir "$x")") | grep '^tmtest-' | grep -v '^tmtest-marker-'" | tr '\n' ' ')"
    [ -z "$o" ] || { LEFTOVER_HINT=1; log "  WARNING: leftovers of an earlier run on $x: $o (run.sh --clean removes them; never done automatically)"; }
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
    # never through a planted file or symlink: refuse when the name exists, and write under noclobber
    sh_on "$x" "p=$(q "$(test_dir "$x")/$n"); if [ -e \"\$p\" ] || [ -L \"\$p\" ]; then exit 1; fi; set -o noclobber; printf %s marker-$RUNID-$x >\"\$p\"" || die "cannot write into the test folder on $x (marker name already taken?)"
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

# run_scenario ID: run it up to MAX_ATTEMPTS times while the result is INCONCLUSIVE (each attempt is a
# new package; the earlier ones are removed). Results: PASS (with a label saying what was exercised),
# SKIP, INCONCLUSIVE, FAIL.
run_scenario() {
  local id="$1" attempt=1 r label note cc n_yes n_no w
  while :; do
    PKG="tmtest-$id-$RUNID-$attempt.vault"
    SCN_FAILS="" SCN_SKIP="" SCN_INCONCL="" SCN_CCS="" SCN_PASS_EXTRA="" OFFLINE=0 SEEN_CC="" SETTLE_H1="" SCN_GAPS=""
    log ""
    log "== $id: $(scn_title "$id")  (attempt $attempt of $MAX_ATTEMPTS, package $PKG)"
    "s_$id"
    OFFLINE=0
    offline_discard
    if [ -n "$SCN_INCONCL" ] && [ -z "$SCN_FAILS" ] && [ -z "$SCN_SKIP" ] && [ "$attempt" -lt "$MAX_ATTEMPTS" ]; then
      log "  attempt $attempt of $MAX_ATTEMPTS INCONCLUSIVE: $SCN_INCONCL"
      log "  waiting for both Macs to be converged and idle before attempt $((attempt + 1))"
      wait_sync 0 || log "  (not idle yet: $(echo "$WAIT_MSG" | head -1 | cut -c1-120); continuing)"
      remove_pkg A; remove_pkg B
      sleep "$STABLE_SECS"
      if [ "$SELF_TEST" = 1 ]; then rm -rf "${ST:?}/cloud/$PKG"; fi
      attempt=$((attempt + 1))
      continue
    fi
    break
  done
  n_yes=0; n_no=0
  for w in $SCN_CCS; do if [ "$w" = yes ]; then n_yes=$((n_yes + 1)); else n_no=$((n_no + 1)); fi; done
  cc="none"; [ -z "$SCN_CCS" ] || cc="yes in $n_yes of $((n_yes + n_no)) block(s)"
  note=""
  if [ -n "$SCN_SKIP" ]; then
    r="SKIP"; note="$SCN_SKIP"; log "SKIP $id: $SCN_SKIP"
  elif [ -n "$SCN_FAILS" ]; then
    r="FAIL"; NFAIL=$((NFAIL + 1)); LEFTOVER_HINT=1
    log "FAIL $id$SCN_FAILS"
    log "     package kept for inspection: A:$(spkg A)  B:$(spkg B)"
    note="$(echo "$SCN_FAILS" | head -1 | sed 's/^ *//' | cut -c1-100)"
  elif [ -n "$SCN_INCONCL" ]; then
    r="INCONCLUSIVE"; NINC=$((NINC + 1)); LEFTOVER_HINT=1
    log "INCONCLUSIVE $id after $attempt attempt(s): $SCN_INCONCL. Not a failure of the product; rerun."
    note="$SCN_INCONCL"
  else
    if [ -z "$SCN_CCS" ]; then r="PASS"
    else r="PASS (merge exercised$([ -n "$SCN_PASS_EXTRA" ] && echo "; $SCN_PASS_EXTRA"))"; fi
    log "$r $id"
    if [ "$KEEP" = 0 ]; then
      remove_pkg A; remove_pkg B
      if [ "$SELF_TEST" = 1 ]; then rm -rf "${ST:?}/cloud/$PKG"; fi
    fi
  fi
  [ "$cc" = none ] || log "  conflict copy seen: $cc; attempts: $attempt"
  RES2="$RES2${ROW_ID:-$id}|$r|$attempt|${SCN_GAPS:-n/a}
"
  RESULTS="$RESULTS${ROW_ID:-$id}|$r|$(scn_title "$id")|$note$([ "$cc" != none ] && echo " [conflict copy: $cc; attempts: $attempt]")
"
}

summary() {
  log ""
  log "== summary"
  printf '%-5s %-52s %s\n' ID RESULT NOTE
  printf '%s' "$RESULTS" | while IFS='|' read -r i r t n; do
    [ -n "$i" ] || continue
    printf '%-5s %-52s %s%s\n' "$i" "$r" "$t" "${n:+  ($n)}"
  done
  log ""
  printf '%-12s %-9s %s\n' ID ATTEMPTS "PUT-BACK GAP (ms, upper bound, of the last attempt; one value per offline block)"
  printf '%s' "$RES2" | while IFS='|' read -r i r a g; do
    [ -n "$i" ] || continue
    printf '%-12s %-9s %s\n' "$i" "$a" "${g# }"
  done
  log ""
  if [ "$NFAIL" != 0 ]; then log "two-mac: $NFAIL scenario(s) FAILED"
  elif [ "$NINC" != 0 ]; then log "two-mac: no failure, but $NINC scenario(s) INCONCLUSIVE (the script's put-back produced no conflict; says nothing about the product); rerun"
  else log "two-mac: all run scenarios passed"; fi
  log "Dropbox was not started, stopped or controlled by this script."
  if [ "$LEFTOVER_HINT" = 1 ]; then log "Leftover tmtest-* items exist in the test folders: run scripts/two-mac/run.sh --clean to remove them."; fi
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
  SYNC_TIMEOUT=30 STABLE_SECS=2 POLL_SECS=1 ORDER_GAP=1 MARKER_TIMEOUT=10 MAX_ATTEMPTS=3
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
  # G3 a timeout must fail with hashes and listings: the fake cloud delivers nothing, A edits
  PKG="tmtest-neg-$RUNID.vault"
  cli A init $INIT_EXTRA >/dev/null 2>&1
  tick
  ST_DROP=1
  add_item A Neg >/dev/null 2>&1
  save="$SYNC_TIMEOUT"; SYNC_TIMEOUT=3
  wait_sync 0; rc=$?
  SYNC_TIMEOUT="$save"
  ST_DROP=0
  case "$WAIT_MSG" in *"sha256 A="*"B="*) n=0 ;; *) n=1 ;; esac
  check G3 "$([ "$rc" = 1 ] && [ "$n" = 0 ] && echo 0 || echo 1)" "undelivered file: wait_sync fails and reports hashes"
  remove_pkg A; remove_pkg B; rm -rf "${ST:?}/cloud/$PKG"
  # G4 while "offline" the edits land in the scratch copy; the synced vault.bin stays untouched
  PKG="tmtest-off-$RUNID.vault"
  SCN_FAILS=""
  setup_pair Off >/dev/null 2>&1
  n="$(fhash A)"
  offline_begin >/dev/null 2>&1
  edit_item A Off --set username=zz >/dev/null 2>&1
  rc=0
  [ "$(fhash A)" = "$n" ] || rc=1
  [ "$(off_hash A)" != "$n" ] && [ "$(off_hash A)" != none ] || rc=1
  OFFLINE=0; offline_discard
  [ ! -e "$(off_dir A)" ] || rc=1
  SCN_FAILS=""
  check G4 "$rc" "offline edits go to the scratch copy; the synced vault.bin is untouched; the copy is discarded"
  remove_pkg A; remove_pkg B; rm -rf "${ST:?}/cloud/$PKG"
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
  # G7 serialised delivery in attempt 1 (no conflict, one edit lost): INCONCLUSIVE, retried, then PASS
  save="$NFAIL"
  ST_SERIALISE=1 ROW_ID="S2 retry" run_scenario S2 >"$ST/g7.out" 2>&1
  rc=1
  grep -q "attempt 1 of 3 INCONCLUSIVE" "$ST/g7.out" && grep -q "^PASS (merge exercised) S2" "$ST/g7.out" && [ "$NFAIL" = "$save" ] && rc=0
  check G7 "$rc" "serialised delivery -> INCONCLUSIVE, automatic retry, then PASS (merge exercised)"
  # G8 serialised every time: INCONCLUSIVE after all attempts, never FAIL
  save="$NFAIL"; n="$NINC"
  ST_SERIALISE=3 ROW_ID="S5 inconcl." run_scenario S5 >"$ST/g8.out" 2>&1
  rc=1
  grep -q "^INCONCLUSIVE S5 after 3 attempt" "$ST/g8.out" && [ "$NFAIL" = "$save" ] && [ "$NINC" = $((n + 1)) ] && rc=0
  NINC="$n" # expected here; must not turn the self-test red
  check G8 "$rc" "serialised 3 times -> INCONCLUSIVE after 3 attempts, not FAIL"
  # G9 S3 with the first round serialised: the expected winner lands last, assertions pass, but no conflict
  # was produced, so it is INCONCLUSIVE (retried), never a PASS
  save="$NFAIL"
  ST_SERIALISE=1 ROW_ID="S3 serial." run_scenario S3 >"$ST/g9.out" 2>&1
  rc=1
  grep -q "attempt 1 of 3 INCONCLUSIVE" "$ST/g9.out" && grep -q "^PASS (merge exercised; history not checked) S3" "$ST/g9.out" && ! grep -q "ordering only" "$ST/g9.out" && [ "$NFAIL" = "$save" ] && rc=0
  check G9 "$rc" "S3 serialised though the expected side lands last -> INCONCLUSIVE, retry, then PASS (merge exercised)"
  # G10 an aborted put-back leaves B's vault.bin untouched, no temp file and no waiting session
  PKG="tmtest-abort-$RUNID.vault"
  SCN_FAILS=""
  setup_pair Ab >/dev/null 2>&1
  rc=0
  n="$(fhash B)"
  offline_begin >/dev/null 2>&1
  edit_item A Ab --set username=aa >/dev/null 2>&1
  edit_item B Ab --set url=bb >/dev/null 2>&1
  ST_ABORT=1
  putback >/dev/null 2>&1 && rc=1
  ST_ABORT=0
  i=0
  while pgrep -f "$RUNID.*vault.bin.tmp-" >/dev/null 2>&1 && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  pgrep -f "$RUNID.*vault.bin.tmp-" >/dev/null 2>&1 && rc=1
  [ "$(fhash B)" = "$n" ] || rc=1
  [ "$(fhash A)" = "$n" ] || rc=1
  [ -z "$(ls -A "$(spkg A)" "$(spkg B)" | grep 'vault.bin.tmp-')" ] || rc=1
  [ -z "$PB_A$PB_B$PB_BGP$PB_FIFO" ] || rc=1
  [ ! -e "$(off_dir A)" ] || rc=1
  SCN_FAILS=""
  check G10 "$rc" "aborted put-back: B's vault.bin untouched, no temp file, no waiting session, no scratch copy"
  remove_pkg A; remove_pkg B; rm -rf "${ST:?}/cloud/$PKG"
  # G5 interrupted run: cleanup runs once, scratch and ST removed, exit 130
  out="$ST/probe.out"
  bash "$0" --interrupt-probe >"$out" 2>&1 &
  pid=$!
  i=0
  until grep -q '^ready' "$out" 2>/dev/null || [ "$i" -ge 40 ]; do sleep 0.5; i=$((i + 1)); done
  ln="$(sed -n 's/^ST=//p' "$out")"
  kill -TERM "$pid" 2>/dev/null # TERM: a background job ignores SIGINT; the script traps both alike
  sleep 0.05
  kill -TERM "$pid" 2>/dev/null # a second signal must not cut cleanup short
  wait "$pid"; rc=$?
  if [ "$rc" = 130 ] && [ "$(grep -c '^cleanup-ran' "$out")" = 1 ] && [ -n "$ln" ] && [ ! -e "$ln" ]; then rc=0; else rc=1; fi
  check G5 "$rc" "interrupt: cleanup runs once, temp dirs removed, exit 130"
}

# ---- main -------------------------------------------------------------------------------------
if [ "${VAULT_TWO_MAC_SOURCE_ONLY:-0}" = 1 ]; then # tests source the functions; an executed run must not look like a pass
  if [ "${BASH_SOURCE[0]}" = "$0" ]; then echo "error: VAULT_TWO_MAC_SOURCE_ONLY is only for sourcing this file; nothing was run" >&2; exit 2; fi
  return 0
fi
if [ "$PROBE" = 1 ]; then # hidden child of self-check G5: wait until signalled
  st_setup
  echo "ST=$ST"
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
for v in SYNC_TIMEOUT STABLE_SECS POLL_SECS ORDER_GAP CLOCK_SKEW_MAX MAX_ATTEMPTS; do
  case "$(eval "echo \$$v")" in '' | *[!0-9]*) die "$v must be a whole number of seconds" ;; esac
done
[ "$STABLE_SECS" -ge 10 ] || die "STABLE_SECS must be at least 10"
[ "$SYNC_TIMEOUT" -ge 120 ] && [ "$SYNC_TIMEOUT" -ge $((STABLE_SECS * 4)) ] || die "SYNC_TIMEOUT must be at least 120 and at least 4 x STABLE_SECS"
[ "$POLL_SECS" -ge 1 ] || die "POLL_SECS must be at least 1"
[ "$MAX_ATTEMPTS" -ge 1 ] && [ "$MAX_ATTEMPTS" -le 20 ] || die "MAX_ATTEMPTS must be between 1 and 20"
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
if [ "$NFAIL" != 0 ]; then exit 1; fi
if [ "$NINC" != 0 ]; then exit 3; fi
exit 0
