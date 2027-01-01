# Changelog

All notable changes to this project will be documented in this file.

## [0.4.1] - 2027-01-02

### Fixed
- Security: with a relative `STIBNITE_POLICY` (as in the README example), a child process started after a `chdir` looked for the policy in its own directory. It exited with status 126, or ran under another file of the same name there. A relative `STIBNITE_LOG` was split over several files in the same way. Both variables are now replaced by absolute paths when the shim loads.

### Changed
- README: rules need resolved paths on Linux as well, and `mkstemp` and `opendir` are named among the calls libc makes internally.
- End-to-end checks for relative paths (Linux 61 -> 64).

## [0.4.0] - 2026-12-24

### Fixed
- Security: creating a file through a dangling symlink inside a writable directory (`out/link -> /elsewhere/new`) was judged by the name of the link, so the target was created outside the allowed tree. Such links are now followed and the target is judged.
- Security (macOS): `/System/Volumes/Data/<path>` and `/.vol/<device>/<inode>` name the same files as the ordinary path but did not match its rules. Paths are now taken from the kernel (`getattrlist`, `ATTR_CMN_FULLPATH`).
- Security: a relative path under a working directory longer than PATH_MAX was judged against the virtual working directory of the policy. It is now denied as `unresolved_dirfd`.
- Audit log lines could be written into a file of the program: a program that closed or replaced the log descriptor (`closefrom`, `exec 3>file`) and opened its own file received the JSON lines in it. The log lives on a descriptor of 200 or more, its identity is checked before every write, and it is reopened when needed.
- A child forked while another thread was in an intercepted call could hang forever on the inherited engine lock. The lock is now taken around `fork`.
- `stibnite` ended in a stack trace when its output was closed; it is now one line and exit status 1.

### Added
- The virtual clock also covers `time`, `gettimeofday` and Linux `CLOCK_REALTIME_COARSE`.
- On a libc without the `*64` symbols the shim forwards those calls to the plain functions instead of failing with `ENOSYS`.
- End-to-end checks for all of the above (Linux 53 -> 61, macOS 40 -> 51).

### Changed
- README lists calls that are not gated: `unlink`, `rename`, `mkdir`, `truncate`, `sendto`, `sendmsg`, `connectx`, and hard links.

## [0.3.0] - 2026-12-22

### Added
- Real preload shim `libstibnite_preload` (`.so` on Linux, `.dylib` on macOS). It defines `open`, `openat`, `creat`, `fopen`, `connect` and `clock_gettime` (Linux also `open64`, `openat64`, `creat64`, `fopen64`, `__open_2`, `__open64_2`, `__openat_2`, `__openat64_2`), asks the policy engine, and forwards allowed calls to the real function through `dlsym(RTLD_NEXT, ...)` on Linux or a `__DATA,__interpose` section on macOS. Denied opens fail with `EACCES`, denied connects with `ECONNREFUSED`.
- Configuration through `STIBNITE_POLICY` (the `stibnite eval` policy format; unreadable or invalid policy exits 126), `STIBNITE_LOG` (`stderr` or a file, one JSON audit line per decision with `pid`) and `STIBNITE_CLOCK=virtual` (deterministic `CLOCK_REALTIME`).
- Paths are judged after resolving them against the real cwd or the `openat` descriptor and following symlinks with `realpath`, so a symlink to a denied file is denied.
- `tests/preload_e2e.sh` and `zig build e2e-bins`: runs `cat`, `sh`, `date`, `curl` and two probe programs (one with `_FORTIFY_SOURCE=2`) under the shim with allow and deny cases, including `0.0.0.0` / `::` loopback denial. 53 checks on Linux, 40 on macOS; CI runs it on Ubuntu and macOS.
- Engine entry points for the shim in `src/preload.zig` with 2 new tests (48 Zig tests).

### Changed
- README: the 0.2.1 note that the library does not define the libc symbols is replaced by documentation of the shim, its environment variables and its limits (static binaries, raw syscalls, libc-internal calls, SIP on macOS).
- `libstibnite` and its `stibnite_*` C-ABI are unchanged apart from the version string.

## [0.2.1] - 2026-12-22

### Fixed
- Security: a network rule that denied loopback (`127.0.0.0/8`, `::1/128`) could be bypassed by connecting to the unspecified address (`0.0.0.0`, `::`, `::ffff:0.0.0.0`), which Linux, Darwin and the BSDs route to the local host. The decoder now turns these into `127.0.0.1` and `::1` before rules run, so rules and the audit trail see the real destination. The `windows` ABI is unchanged (Winsock rejects such a connect).
- The `linux` ABI denied a 24-byte `sockaddr_in6` (RFC 2133 layout, no `sin6_scope_id`) as `unsupported_address` although the Linux kernel accepts it; it is now decoded. Other ABIs still require 28 bytes.
- The CLI version test compared against a hard-coded version string; it now uses `interceptor.version`.

### Added
- Tests for both fixes in Zig (46 tests) and in `tests/abi_test.c` (60 checks).
- README note that the library exports decision functions and does not define the libc symbols itself.

## [0.2.0] - 2026-11-20

### Added
- Path policy engine: lexical canonicalization (`.`/`..`/`//`, clamped at `/`, relative paths joined with a virtual cwd) and glob rules (`*`, `?`, whole-segment `**`) with read/write/any access and last-match-wins semantics. The matcher is greedy with O(pattern x path) worst-case cost, and differential tests check it against an exhaustive reference matcher.
- Per-ABI open(2) flag decoding for Linux, Darwin/BSD and the Windows CRT. `O_CREAT`, `O_TRUNC`, `O_APPEND` and Linux `O_TMPFILE` count as write intent.
- Network policy engine: raw `struct sockaddr` decoding for the Linux, Darwin, FreeBSD, OpenBSD/NetBSD and Windows layouts (AF_INET, AF_INET6, AF_UNIX including abstract sockets), and CIDR/port rules (`10.0.0.0/8`, `::1/128@8080`, `*@53`, `unix`). IPv4-mapped IPv6 destinations are normalized to IPv4.
- Audit trail: a 256-entry ring of decisions with sequence number, canonical target, verdict, reason code, deciding rule and flag bits, exported as JSON with snprintf-style sizing. Invalid UTF-8 in paths becomes U+FFFD.
- New C-ABI exports: `stibnite_version`, `stibnite_intercept_openat`, `stibnite_intercept_connect_addr`, `stibnite_add_path_rule`, `stibnite_clear_path_rules`, `stibnite_add_net_rule`, `stibnite_clear_net_rules`, `stibnite_set_cwd`, `stibnite_set_epoch`, `stibnite_audit_count`, `stibnite_audit_json` and `stibnite_audit_clear`, plus the header `include/stibnite.h` (installed with the library).
- `stibnite eval --policy FILE --trace FILE [--json] [--fail-on-deny]` replays a syscall trace against a policy file. Errors report `file:line`, and `--fail-on-deny` exits with 2. Example files are in `examples/`.
- `stibnite demo`, `stibnite version` and `stibnite help` subcommands.
- Tests: the suite grew from 3 to 44 Zig tests (property, differential and fuzz-style tests for canonicalization, globbing, sockaddr decoding, CIDR parsing, JSON escaping and policy/trace parsing, plus a multi-threaded counter test). A C program (`tests/abi_test.c`, 54 checks) links the shared library and uses the host's `fcntl.h` and socket structures.

### Fixed
- On Linux, `O_RDONLY|O_CREAT` (0x40) was not treated as a write, so a read-only sandbox let it create files. The 0.1.0 check used the Darwin value of `O_CREAT`.
- The 0.1.0 exports dereferenced NULL pointers. `stibnite_intercept_open` and `stibnite_intercept_clock_gettime` now return -1 instead. Their names and signatures are unchanged.
- Global state is now guarded by a spinlock, so concurrent callers no longer tear counters.
- The virtual clock saturates instead of wrapping on overflow.
- The demo printed signed nanoseconds (`1772928000.+10000000s`). It now zero-pads unsigned nanoseconds (`1772928000.010000000s`).
- CI pinned `mlugg/setup-zig` to a commit that does not exist. It now uses v2.2.1 (`d1434d0`), and CI also runs an `eval` smoke test and `zig fmt --check`.

## 0.1.0 - 2026-11-08

### Added
- Initial release of Stibnite C-ABI dynamic hooking and syscall boundary interceptor.
- Deterministic virtual time mocking for reproducible clock_gettime test harnesses.
- Granular network (connect) and filesystem (open/openat) policy enforcement.
- Cross-platform dynamic library target for LD_PRELOAD and DYLD_INSERT_LIBRARIES.
