# Stibnite

C-ABI Dynamic Hooking & Syscall Boundary Interceptor

A single-source tracing harness and deterministic mocking runtime that injects between native POSIX C-ABI boundaries via `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`.

## Architecture

- Syscall Boundary Interception: Traps `open`, `openat`, `connect`, and `clock_gettime` (the libc entry points, see the limits below) to enforce deterministic sandboxing policies and audit kernel boundary crossings.
- Deterministic Time Mocking: Intercepts time queries to advance along a virtual, step-based epoch, eliminating flakiness and race conditions in regression test suites.
- Outbound Network Quarantine: Blocks rogue external socket connection attempts while auditing destination endpoints.
- First-Class C Interop: Built using Zig's native C calling convention (`export fn`), compiling seamlessly to dynamic shared libraries across Linux, macOS, and Windows.

`zig build` produces two libraries. `libstibnite_preload` (`.so` / `.dylib`) is the shim you preload: it defines `open`, `openat`, `connect`, `creat`, `fopen`, `clock_gettime`, `time` and `gettimeofday` (plus `open64`, `openat64`, `creat64`, `fopen64` and the `_FORTIFY_SOURCE` entry points `__open_2`, `__open64_2`, `__openat_2`, `__openat64_2` on Linux), asks the policy engine, and forwards allowed calls to the real libc function. `libstibnite` exports the same engine as the `stibnite_intercept_*` decision functions below, for programs that want to embed it.

## Running Programs Under the Shim (0.3.0)

```bash
zig build -Doptimize=ReleaseFast

# Linux
LD_PRELOAD=$PWD/zig-out/lib/libstibnite_preload.so \
  STIBNITE_POLICY=examples/ci.policy STIBNITE_LOG=stderr \
  curl -s http://93.184.216.34/        # exits 7: connect denied (network_blocked), one JSON line per decision on stderr

# macOS (only for binaries outside SIP, see below)
DYLD_INSERT_LIBRARIES=$PWD/zig-out/lib/libstibnite_preload.dylib \
  STIBNITE_POLICY=my.policy ./my-test-binary
```

| Variable | Meaning |
| --- | --- |
| `STIBNITE_POLICY` | Policy file in the `stibnite eval` format below. If it cannot be read or does not parse, the process exits with status 126 and a message naming the line, so a typo never runs a program unsandboxed. Without it the engine defaults apply: network denied, filesystem read-write. |
| `STIBNITE_LOG` | `stderr` or a file path (opened with `O_APPEND` on a high descriptor, and reopened if the program closes or reuses that descriptor, so log lines never land in a file of the program). Each decision is written as one JSON line: the audit fields described below plus `pid`. |
| `STIBNITE_CLOCK` | `virtual` makes `clock_gettime(CLOCK_REALTIME)`, `time` and `gettimeofday` return the deterministic virtual clock (`epoch`, `tick-ms`; every read advances it by one tick). Other clocks are untouched. |

How a call is judged:

- A denied `open`/`openat`/`creat`/`fopen` fails with `EACCES` and creates nothing. A denied `connect` fails with `ECONNREFUSED`. Allowed calls go to the real function (`dlsym(RTLD_NEXT, ...)` on Linux, the `__DATA,__interpose` section on macOS) with the original arguments.
- Paths are judged as the kernel will see them: relative paths are joined with the real working directory (or, for `openat`, the directory of the descriptor via `/proc/self/fd` or `F_GETPATH`), and symlinks in existing components are resolved with `realpath`, so a link to a denied file is denied. A file that does not exist yet is judged under its resolved parent directory, and a symlink to a missing file by the target that `O_CREAT` would create. If the location cannot be determined (for example a working directory deeper than PATH_MAX), the open is denied as `unresolved_dirfd`. On macOS the kernel's own full path is used, so `/System/Volumes/Data/...`, `/.vol/<device>/<inode>` and a different letter case are judged as the real file. Rules must therefore use resolved paths: `/private/tmp/**` and `/private/var/folders/**` on macOS, `/run/**` rather than `/var/run/**` on most Linux systems. A rule written with a symlinked directory never matches.
- Sockets are decoded with the host ABI (an `abi` directive in the policy is overridden). The 0.2.1 rule applies to real connects too: `0.0.0.0`, `::` and `::ffff:0.0.0.0` are judged and logged as `127.0.0.1` / `::1`.
- The shim is inherited by child processes through the environment, and each process reads the policy at load time. A relative `STIBNITE_POLICY` or `STIBNITE_LOG` is replaced by its absolute path, so a child started in another directory reads the same policy and writes to the same log. Give `LD_PRELOAD` itself an absolute path: the loader skips a library it cannot find and runs the program without the shim.

Limits, stated plainly:

- This is a policy layer for cooperative programs, not a security boundary. Statically linked programs, programs that make raw system calls (Go binaries, for example), `io_uring`, `openat2`, setuid binaries (the loader ignores `LD_PRELOAD`) and calls libc makes internally (for example glibc's DNS resolver opening its own sockets, `mkstemp` creating its file or `opendir` listing a directory) are not seen. A path can also change between the check and the real open, and a hard link has a name of its own.
- `filesystem read-only` covers opening files. Calls that change the filesystem without `open` (`unlink`, `rename`, `mkdir`, `truncate`, `chmod`, ...) are not gated, and neither are sends without `connect` (`sendto`, `sendmsg`; on macOS also `connectx`).
- macOS System Integrity Protection removes `DYLD_INSERT_LIBRARIES` for Apple-signed system binaries (`/bin`, `/usr/bin`, ...), so `/bin/cat` or `/usr/bin/curl` run unsandboxed. Use binaries you built or installed yourself.
- Only `fopen` among the stdio functions is gated; `freopen` and `fdopen` are not.

`tests/preload_e2e.sh` checks all of this against real programs: on Linux it runs `cat`, `sh` redirections, `date` and `curl` plus two probe programs (one built with `_FORTIFY_SOURCE=2` so it calls `__open_2`) under `LD_PRELOAD`, with allow and deny cases for files, symlinks, `openat` on a descriptor, loopback and `0.0.0.0` connects, the virtual clock and descriptor reuse, forking from a multi-threaded program and fail-closed policy loading (64 checks). On macOS it runs the probe programs under `DYLD_INSERT_LIBRARIES` (51 checks). CI runs it on Ubuntu x86_64 and macOS arm64; it was also run in a Debian 12 arm64 container.

```bash
zig build && zig build e2e-bins && sh tests/preload_e2e.sh
```

## Exported C-ABI Interface

```c
void stibnite_configure(int32_t block_net, int32_t read_only, uint32_t tick_ms);
uint64_t stibnite_get_total_calls(void);
uint64_t stibnite_get_blocked_calls(void);
void stibnite_reset(void);

int32_t stibnite_intercept_connect(int32_t sockfd);
int32_t stibnite_intercept_clock_gettime(int64_t* out_sec, int64_t* out_nsec);
int32_t stibnite_intercept_open(const char* path, int32_t flags);

/* Added in 0.2.0 */
const char* stibnite_version(void);
int32_t stibnite_intercept_openat(int32_t dirfd, const char* path, int32_t flags);
int32_t stibnite_intercept_connect_addr(int32_t sockfd, const void* addr, uint32_t addrlen);
int32_t stibnite_add_path_rule(const char* pattern, int32_t allow, int32_t access);
void stibnite_clear_path_rules(void);
int32_t stibnite_add_net_rule(const char* rule, int32_t allow);
void stibnite_clear_net_rules(void);
int32_t stibnite_set_cwd(const char* path);
int32_t stibnite_set_epoch(int64_t sec);
uint64_t stibnite_audit_count(void);
size_t stibnite_audit_json(char* buf, size_t len);
void stibnite_audit_clear(void);
```

The full declarations are in `include/stibnite.h`, which `zig build` installs to `zig-out/include/`. The 0.1.0 functions keep their names and signatures. As of 0.2.0 they reject NULL pointers by returning -1 instead of crashing, and every export is serialized by an internal spinlock, so multi-threaded hosts are safe.

## Building and Testing

```bash
# Run unit tests and the C-ABI test program
zig build test

# Build native binary and interposition shared library
zig build -Doptimize=ReleaseFast
```

`zig build test` runs 48 Zig tests (unit, property, differential and fuzz-style) and then `tests/abi_test.c`. That C program links against the built shared library and checks every export (60 checks) using the host's own `fcntl.h` and `sockaddr` structures.

## 0.2.1: Network Rules See the Real Destination

- connect(2) to the unspecified address reaches the local host on Linux, Darwin and the BSDs (the kernel substitutes loopback or a local address). In 0.2.0 a rule such as `net deny 127.0.0.0/8` could be bypassed by connecting to `0.0.0.0`, `::` or `::ffff:0.0.0.0` instead. These destinations are now judged and audited as `127.0.0.1` and `::1`. The `windows` ABI is unchanged, because Winsock refuses such a connect with `WSAEADDRNOTAVAIL`.
- The `linux` ABI accepts a 24-byte `sockaddr_in6` (the RFC 2133 layout without `sin6_scope_id`), which the Linux kernel also accepts. 0.2.0 denied it as `unsupported_address`. The other ABIs still require 28 bytes.

## 0.2.0: Policy Engine, Audit Trail and `eval`

### Path rules

- Paths are canonicalized lexically before any decision. Repeated slashes and `.` segments are removed, `..` is resolved and clamped at `/`, and relative paths are joined with a virtual working directory (`stibnite_set_cwd`, default `/`). As a result, `/tmp/../etc/shadow` is judged as `/etc/shadow`.
- Rules are glob patterns over canonical absolute paths. `*` and `?` match within one segment. A whole `**` segment matches zero or more segments, so `/tmp/**` covers `/tmp` and everything under it. Each rule applies to `read`, `write` or `any` access, and the last matching rule wins. If no rule matches, the `read_only` switch decides. Matching is greedy with a single backtrack point, so it costs O(pattern x path) and has no exponential blowup.
- The open(2) flags are decoded per ABI (Linux, Darwin/BSD, Windows CRT). A request counts as a write if it has write access, `O_CREAT`, `O_TRUNC`, `O_APPEND` or Linux `O_TMPFILE`. This fixes a 0.1.0 gap: on Linux, `O_RDONLY|O_CREAT` (0x40) was treated as a read.
- `openat` treats `AT_FDCWD` (-100 on Linux, -2 on Darwin) as the working directory. A relative path under any other directory descriptor cannot be resolved, so it is denied (`unresolved_dirfd`). Empty paths, NULL and paths longer than PATH_MAX are denied as well.

### Network rules

- `stibnite_intercept_connect_addr` decodes the raw `struct sockaddr` for Linux, Darwin, FreeBSD, OpenBSD/NetBSD and Windows layouts. It supports AF_INET, AF_INET6 and AF_UNIX (including Linux abstract sockets). The decoder checks against the caller's `addrlen` and never trusts `sa_len`.
- IPv4-mapped IPv6 destinations (`::ffff:a.b.c.d`) are normalized to IPv4, so a dual-stack socket cannot bypass an IPv4 rule. Since 0.2.1, `0.0.0.0` and `::` are judged as `127.0.0.1` and `::1` (except for the `windows` ABI).
- Rule syntax: `10.0.0.0/8`, `::1/128@8080`, `*@53` (any IP on port 53) or `unix`. Prefixes with host bits set (`10.1.0.0/8`) are rejected as ambiguous. The last matching rule wins, and the `block_net` switch is the fallback.

### Audit trail

Every open, openat and connect decision is recorded in a 256-entry ring with a sequence number, the canonical target, the verdict, the reason (`default_policy`, `rule`, `read_only_fs`, `network_blocked`, `invalid_argument`, `path_too_long`, `unresolved_dirfd` or `unsupported_address`), the deciding rule index and the decoded flag bits. Clock reads are not recorded.

`stibnite_audit_json(buf, len)` follows snprintf conventions. It writes at most `len - 1` bytes plus a NUL and returns the full length needed, so `stibnite_audit_json(NULL, 0)` gives the required size. Non-UTF-8 bytes in paths become U+FFFD, so the output is always valid JSON.

```c
#include <fcntl.h>
#include "stibnite.h"

stibnite_configure(1, 1, 10);                        /* block net, read-only fs */
stibnite_add_path_rule("/tmp/**", 1, STIBNITE_ACCESS_WRITE);
stibnite_add_path_rule("/home/*/.ssh/**", 0, STIBNITE_ACCESS_ANY);
stibnite_add_net_rule("127.0.0.0/8", 1);
stibnite_intercept_open("/tmp/a/b.log", O_WRONLY | O_CREAT | O_TRUNC);  /* 3: allowed */
stibnite_intercept_open("/tmp/../home/ci/.ssh/id_rsa", O_RDONLY);        /* -1: denied */
size_t need = stibnite_audit_json(NULL, 0);
```

### `stibnite eval`

`eval` replays a trace of calls against a policy file without running anything. You can use it to review a sandbox policy or to gate CI with `--fail-on-deny`, which sets exit code 2 when any call was denied.

```bash
zig build -Doptimize=ReleaseFast
./zig-out/bin/stibnite eval --policy examples/ci.policy --trace examples/ci.trace
./zig-out/bin/stibnite eval --policy examples/ci.policy --trace examples/ci.trace --json
./zig-out/bin/stibnite eval --policy examples/ci.policy --trace examples/ci.trace --fail-on-deny; echo $?   # prints 2
```

Text output for the bundled example:

```
policy  abi=linux network=deny filesystem=read-only tick_ms=10 cwd=/home/ci/project path_rules=3 net_rules=3
line  syscall        verdict  reason              target
   2  open           allow    default_policy      /etc/hosts
   3  open           allow    rule#0              /tmp/build.log
   4  open           allow    rule#1              /home/ci/project/zig-out/bin/app
   5  open           deny     read_only_fs        /home/ci/project/src/cache.bin
   6  openat         deny     rule#2              /home/ci/.ssh/id_ed25519
   7  connect        allow    rule#0              127.0.0.1:5432
   8  connect        allow    rule#0              127.0.0.1:6379
   9  connect        deny     network_blocked     93.184.216.34:443
  10  connect        allow    rule#2              [2001:4860:4860::8888]:53
  11  clock_gettime  allow    -                   1772928000.000000000
  12  clock_gettime  allow    -                   1772928000.010000000
summary events=11 allowed=8 denied=3 total_calls=11 blocked_calls=3
```

Policy directives, one per line (`#` starts a comment):

| Directive | Meaning |
| --- | --- |
| `network allow\|deny` | fallback for connect |
| `filesystem read-only\|read-write` | fallback for write-intent opens |
| `tick-ms N` / `epoch SECONDS` | virtual clock step and start |
| `cwd /abs/path` | base for relative paths |
| `abi linux\|darwin\|freebsd\|openbsd\|windows` | flag and sockaddr encoding |
| `allow\|deny read\|write\|any PATTERN` | path rule |
| `net allow\|deny RULE` | network rule |

Trace operations are `open PATH [FLAGS]`, `openat DIRFD|AT_FDCWD PATH [FLAGS]`, `connect ENDPOINT` (`a.b.c.d:port`, `[v6]:port`, `unix:/path`, `unix:@name`), `connect-fd FD` and `clock`. FLAGS can be symbolic (`O_WRONLY|O_CREAT|O_TRUNC`) or numeric (`0x241`), and is encoded in the policy's ABI. Tokens are separated by whitespace, so paths cannot contain spaces. Errors report `file:line`. With `--json`, the output contains the parsed policy, one object per event (`line`, `seq`, `syscall`, `target`, `verdict`, `reason`, `rule`, `write_intent`, `write_access`, `create`, `truncate`, `append`, `time_ns`) and a summary. For clock events, `time_ns` is the value returned and `seq` is 0, because clock reads are not recorded in the audit ring.

`stibnite` with no arguments, or `stibnite demo`, runs the original 0.1.0 demo. Its nanosecond field is now zero-padded (`1772928000.010000000s`), where 0.1.0 printed a signed value (`1772928000.+10000000s`).

## License

MIT License - Copyright (c) 2026 Jeong Hoon Kim
