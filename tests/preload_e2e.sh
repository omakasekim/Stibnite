#!/bin/sh
# End-to-end test of the preload shim: runs real programs under it and
# checks that allowed calls go through and denied calls fail with the right
# errno and are logged.
#
#   zig build && zig build e2e-bins && sh tests/preload_e2e.sh [PREFIX]
#
# PREFIX defaults to zig-out. Needs python3 (HTTP listener, JSON check);
# curl, cat, sh and date are used on Linux when present. On macOS, SIP strips
# DYLD_INSERT_LIBRARIES from system binaries, so only the self-built probe
# programs (and a non-system curl, if one is on PATH) are run under the shim.
set -u
PREFIX=${1:-zig-out}
PREFIX=$(cd "$PREFIX" && pwd -P)
OS=$(uname -s)
if [ "$OS" = Darwin ]; then
    LIB=$PREFIX/lib/libstibnite_preload.dylib
    VAR=DYLD_INSERT_LIBRARIES
else
    LIB=$PREFIX/lib/libstibnite_preload.so
    VAR=LD_PRELOAD
fi
PROBE=$PREFIX/test/preload_probe
FPROBE=$PREFIX/test/preload_probe_fortify
for f in "$LIB" "$PROBE" "$FPROBE"; do
    [ -e "$f" ] || { echo "missing $f (run zig build && zig build e2e-bins)"; exit 2; }
done

W=$(mktemp -d)
W=$(cd "$W" && pwd -P) # macOS: /var -> /private/var; rules see resolved paths
LOG=$W/audit.jsonl
PORT=$((20000 + $$ % 20000))
pass=0
fail=0
SERVER=

cleanup() {
    [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT INT TERM

ok() { pass=$((pass + 1)); echo "  ok   $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; }

# check DESC EXPECTED_PREFIX COMMAND...: run COMMAND, compare stdout prefix.
check() {
    desc=$1
    want=$2
    shift 2
    got=$("$@" 2>/dev/null | head -n 1)
    case "$got" in
    "$want"*) ok "$desc" ;;
    *) bad "$desc (wanted '$want', got '$got')" ;;
    esac
}

# expect_rc DESC RC COMMAND...
expect_rc() {
    desc=$1
    want=$2
    shift 2
    "$@" >/dev/null 2>&1
    rc=$?
    if [ "$rc" = "$want" ]; then ok "$desc"; else bad "$desc (exit $rc, wanted $want)"; fi
}

# logged PATTERN DESC: the audit log has a line containing PATTERN.
logged() {
    if grep -F -- "$1" "$LOG" >/dev/null 2>&1; then ok "log: $2"; else bad "log: $2 (no line with $1)"; fi
}

shim() { env "$VAR=$LIB" STIBNITE_POLICY="$POLICY" STIBNITE_LOG="$LOG" "$@"; }

ERR_ACCES=$(python3 -c 'import errno; print(errno.EACCES)')
ERR_REFUSED=$(python3 -c 'import errno; print(errno.ECONNREFUSED)')

mkdir -p "$W/out" "$W/secret" "$W/www"
echo "public data" >"$W/pub.txt"
echo "top secret" >"$W/secret/key"
echo "hello from stibnite" >"$W/www/index.html"
ln -s "$W/secret/key" "$W/link-to-secret"

python3 -m http.server --bind 127.0.0.1 "$PORT" --directory "$W/www" >/dev/null 2>&1 &
SERVER=$!
i=0
until "$PROBE" connect 127.0.0.1 "$PORT" >/dev/null 2>&1; do
    i=$((i + 1))
    [ $i -gt 100 ] && { echo "HTTP listener did not start"; exit 2; }
    sleep 0.1
done

echo "== $OS $(uname -m): $LIB"

# ---------------------------------------------------------------------------
echo "-- files: read-only filesystem, deny $W/secret/**, writable $W/out/**"
POLICY=$W/fs.policy
cat >"$POLICY" <<EOF
filesystem read-only
network deny
allow write $W/out/**
deny any $W/secret/**
EOF
check "control: probe reads secret without the shim" "ok" "$PROBE" open "$W/secret/key" r
check "open read allowed" "ok" shim "$PROBE" open "$W/pub.txt" r
check "open read of denied path -> EACCES" "err $ERR_ACCES" shim "$PROBE" open "$W/secret/key" r
check "symlink to denied path is judged by its target" "err $ERR_ACCES" shim "$PROBE" open "$W/link-to-secret" r
check "relative path resolved against the real cwd" "err $ERR_ACCES" sh -c "cd '$W/secret' && exec env $VAR='$LIB' STIBNITE_POLICY='$POLICY' STIBNITE_LOG='$LOG' '$PROBE' open key r"
check "create outside writable tree -> EACCES" "err $ERR_ACCES" shim "$PROBE" open "$W/new.txt" c
[ ! -e "$W/new.txt" ] && ok "denied create left no file" || bad "denied create left a file"
check "create inside writable tree" "ok" shim "$PROBE" open "$W/out/a.txt" c
check "openat read allowed" "ok" shim "$PROBE" openat "$W" pub.txt r
check "openat on dirfd into denied dir -> EACCES" "err $ERR_ACCES" shim "$PROBE" openat "$W/secret" key r
check "openat create in read-only dir -> EACCES" "err $ERR_ACCES" shim "$PROBE" openat "$W" x.txt c
check "creat outside writable tree -> EACCES" "err $ERR_ACCES" shim "$PROBE" creat "$W/c.txt"
check "creat inside writable tree" "ok" shim "$PROBE" creat "$W/out/c.txt"
check "fopen r of denied path -> EACCES" "err $ERR_ACCES" shim "$PROBE" fopen "$W/secret/key" r
check "fopen w outside writable tree -> EACCES" "err $ERR_ACCES" shim "$PROBE" fopen "$W/f.txt" w
check "fopen a inside writable tree" "ok" shim "$PROBE" fopen "$W/out/f.txt" a
check "fortified two-arg open of denied path -> EACCES" "err $ERR_ACCES" shim "$FPROBE" open2 "$W/secret/key" r
check "fortified two-arg open allowed" "ok" shim "$FPROBE" open2 "$W/pub.txt" r
ln -s "$W/planted.txt" "$W/out/dangling"
ln -s ../planted2.txt "$W/out/dangling-relative"
ln -s "$W/out/later.txt" "$W/out/dangling-inside"
check "create through a dangling link out of the writable tree -> EACCES" "err $ERR_ACCES" shim "$PROBE" open "$W/out/dangling" c
check "create through a relative dangling link -> EACCES" "err $ERR_ACCES" shim "$PROBE" open "$W/out/dangling-relative" c
{ [ ! -e "$W/planted.txt" ] && [ ! -e "$W/planted2.txt" ]; } && ok "denied link targets were not created" || bad "a denied link target was created"
check "create through a dangling link inside the writable tree" "ok" shim "$PROBE" open "$W/out/dangling-inside" c
printf 'deny any %s/**\n' "$W/out" >"$W/deep.policy"
check "unresolvable working directory fails closed" "err $ERR_ACCES" env "$VAR=$LIB" STIBNITE_POLICY="$W/deep.policy" "$PROBE" deep "$W/out" x.txt
check "log lines never go into a file that reused the log descriptor" "ok size 0" shim "$PROBE" reuse "$W/pub.txt" "$W/out/reused.txt"
check "fork while other threads open files" "ok" env "$VAR=$LIB" STIBNITE_POLICY="$POLICY" "$PROBE" forks "$W/pub.txt"
if [ "$OS" = Darwin ]; then
    check "firmlink alias /System/Volumes/Data is judged as the real path" "err $ERR_ACCES" shim "$PROBE" open "/System/Volumes/Data$W/secret/key" r
    check "/.vol file id path is judged as the real path" "err $ERR_ACCES" shim "$PROBE" open "/.vol/$(stat -f '%d/%i' "$W/secret/key")" r
    check "different letter case is judged as the real path" "err $ERR_ACCES" shim "$PROBE" open "$W/SECRET/KEY" r
fi
if [ "$OS" = Linux ]; then
    if nm -D "$FPROBE" 2>/dev/null | grep -q '__open\(64\)\?_2'; then
        ok "fortified probe really imports __open_2/__open64_2"
    elif ! command -v nm >/dev/null 2>&1; then
        echo "  skip nm not installed, fortified import not checked"
    else
        bad "fortified probe does not import __open_2 (fortify inactive?)"
    fi
    check "cat allowed file" "public data" shim cat "$W/pub.txt"
    expect_rc "cat denied file fails" 1 shim cat "$W/secret/key"
    if shim cat "$W/secret/key" 2>&1 | grep -q "Permission denied"; then ok "cat reports Permission denied"; else bad "cat did not report Permission denied"; fi
    expect_rc "sh redirect inside writable tree" 0 shim sh -c "echo hi > '$W/out/sh.txt'"
    expect_rc "sh redirect outside writable tree fails" 2 shim sh -c "echo hi > '$W/sh.txt'"
    [ ! -e "$W/sh.txt" ] && ok "denied sh redirect left no file" || bad "denied sh redirect left a file"
    # Relative STIBNITE_POLICY and STIBNITE_LOG, and a child started after a chdir.
    mkdir "$W/other"
    relative() { (cd "$W" && env "$VAR=$LIB" STIBNITE_POLICY=fs.policy STIBNITE_LOG=relative.jsonl sh -c "cd '$W/other' && cat '$1'"); }
    check "relative policy file still applies after a chdir" "public data" relative "$W/pub.txt"
    echo "filesystem read-write" >"$W/other/fs.policy"
    expect_rc "policy of the same name in the new directory is not used" 1 relative "$W/secret/key"
    { [ ! -e "$W/other/relative.jsonl" ] && grep -q '"target":"'"$W/secret/key"'"' "$W/relative.jsonl"; } && ok "relative log file stays one file after a chdir" || bad "relative log file was split by a chdir"
fi
logged "\"syscall\":\"open\",\"target\":\"$W/secret/key\",\"target_truncated\":false,\"verdict\":\"deny\",\"reason\":\"rule\",\"rule\":1" "open of secret denied by rule 1"
logged "\"syscall\":\"openat\",\"target\":\"$W/x.txt\",\"target_truncated\":false,\"verdict\":\"deny\",\"reason\":\"read_only_fs\"" "openat create denied as read_only_fs"
logged "\"target\":\"$W/out/a.txt\",\"target_truncated\":false,\"verdict\":\"allow\",\"reason\":\"rule\",\"rule\":0" "allowed create logged with rule 0"

# ---------------------------------------------------------------------------
echo "-- network: loopback allowed, everything else blocked"
POLICY=$W/net-allow.policy
cat >"$POLICY" <<EOF
network deny
net allow 127.0.0.0/8
net allow ::1/128
EOF
check "connect 127.0.0.1 allowed" "ok" shim "$PROBE" connect 127.0.0.1 "$PORT"
check "connect 0.0.0.0 is judged as 127.0.0.1 and allowed" "ok" shim "$PROBE" connect 0.0.0.0 "$PORT"
check "connect to 192.0.2.1 blocked -> ECONNREFUSED" "err $ERR_REFUSED" shim "$PROBE" connect 192.0.2.1 80
logged "\"syscall\":\"connect\",\"target\":\"192.0.2.1:80\",\"target_truncated\":false,\"verdict\":\"deny\",\"reason\":\"network_blocked\"" "TEST-NET connect denied as network_blocked"
CURL=
if command -v curl >/dev/null 2>&1; then
    CURL=$(command -v curl)
    case "$OS:$CURL" in Darwin:/usr/bin/* | Darwin:/bin/*) CURL= ;; esac
fi
if [ -n "$CURL" ]; then
    check "curl to allowed loopback server" "hello from stibnite" shim "$CURL" -s "http://127.0.0.1:$PORT/"
    expect_rc "curl to blocked address fails to connect (7)" 7 shim "$CURL" -s --max-time 5 "http://192.0.2.1:80/"
else
    echo "  skip curl: none usable under the shim on this host"
fi

echo "-- network: loopback denied (0.2.1 unspecified-address rule)"
POLICY=$W/net-deny.policy
cat >"$POLICY" <<EOF
network allow
net deny 127.0.0.0/8
net deny ::1/128
EOF
check "control: connect 0.0.0.0 without the shim reaches the server" "ok" "$PROBE" connect 0.0.0.0 "$PORT"
check "connect 127.0.0.1 denied -> ECONNREFUSED" "err $ERR_REFUSED" shim "$PROBE" connect 127.0.0.1 "$PORT"
check "connect 0.0.0.0 denied as loopback" "err $ERR_REFUSED" shim "$PROBE" connect 0.0.0.0 "$PORT"
check "connect :: denied as ::1" "err $ERR_REFUSED" shim "$PROBE" connect :: "$PORT"
check "connect ::ffff:0.0.0.0 denied as loopback" "err $ERR_REFUSED" shim "$PROBE" connect ::ffff:0.0.0.0 "$PORT"
logged "\"target\":\"127.0.0.1:$PORT\",\"target_truncated\":false,\"verdict\":\"deny\",\"reason\":\"rule\",\"rule\":0" "0.0.0.0 logged as 127.0.0.1 denied by rule 0"
logged "\"target\":\"[::1]:$PORT\",\"target_truncated\":false,\"verdict\":\"deny\",\"reason\":\"rule\",\"rule\":1" ":: logged as ::1 denied by rule 1"
if [ -n "$CURL" ]; then
    check "control: curl http://0.0.0.0 without the shim" "hello from stibnite" "$CURL" -s "http://0.0.0.0:$PORT/"
    expect_rc "curl http://0.0.0.0 under the shim is refused (7)" 7 shim "$CURL" -s "http://0.0.0.0:$PORT/"
    expect_rc "curl http://127.0.0.1 under the shim is refused (7)" 7 shim "$CURL" -s "http://127.0.0.1:$PORT/"
fi

# ---------------------------------------------------------------------------
echo "-- clock, defaults and failure modes"
POLICY=$W/clock.policy
printf 'epoch 1772928000\ntick-ms 10\n' >"$POLICY"
check "virtual CLOCK_REALTIME" "ok 1772928000" env STIBNITE_CLOCK=virtual "$VAR=$LIB" STIBNITE_POLICY="$POLICY" "$PROBE" clock
check "virtual time() and gettimeofday()" "ok 1772928000 1772928000" env STIBNITE_CLOCK=virtual "$VAR=$LIB" STIBNITE_POLICY="$POLICY" "$PROBE" now
real_now=$(date +%s)
got=$(env "$VAR=$LIB" STIBNITE_POLICY="$POLICY" "$PROBE" clock | cut -d' ' -f2)
[ "${got:-0}" -ge "$real_now" ] && ok "real clock untouched without STIBNITE_CLOCK" || bad "real clock changed ($got < $real_now)"
if [ "$OS" = Linux ] && command -v date >/dev/null; then
    check "date under virtual clock" "1772928000" env STIBNITE_CLOCK=virtual "$VAR=$LIB" STIBNITE_POLICY="$POLICY" date +%s
fi
check "no policy: network blocked by default" "err $ERR_REFUSED" env "$VAR=$LIB" "$PROBE" connect 127.0.0.1 "$PORT"
check "no policy: files allowed by default" "ok" env "$VAR=$LIB" "$PROBE" open "$W/secret/key" r
expect_rc "missing policy file fails closed (126)" 126 env "$VAR=$LIB" STIBNITE_POLICY="$W/nope.policy" "$PROBE" open "$W/pub.txt" r
printf 'bogus\n' >"$W/bad.policy"
expect_rc "invalid policy fails closed (126)" 126 env "$VAR=$LIB" STIBNITE_POLICY="$W/bad.policy" "$PROBE" open "$W/pub.txt" r
if env "$VAR=$LIB" STIBNITE_POLICY="$W/bad.policy" "$PROBE" clock 2>&1 | grep -q "invalid STIBNITE_POLICY: line 1: unknown directive"; then
    ok "invalid policy message names the line"
else
    bad "invalid policy message"
fi

if python3 - "$LOG" <<'EOF'; then ok "every log line is valid JSON with a pid"; else bad "log contains invalid JSON"; fi
import json, sys
lines = open(sys.argv[1]).read().splitlines()
assert lines, "empty log"
for l in lines:
    o = json.loads(l)
    assert isinstance(o["pid"], int) and o["verdict"] in ("allow", "deny"), l
print(f"  ({len(lines)} log lines)")
EOF

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
