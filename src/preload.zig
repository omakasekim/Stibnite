// Copyright (c) 2026 jk9576. All rights reserved.
// Stibnite: C-ABI Dynamic Hooking & Syscall Boundary Interceptor
// Licensed under the MIT License.
//
// Engine entry points for the preload shim (src/preload.c). The shim
// defines the libc symbols (open, openat, connect, ...), resolves the real
// ones and asks these functions for a verdict. Everything here runs under
// the same global lock as the stibnite_* exports, so the policy, counters
// and audit ring are shared with them.

const std = @import("std");
const interceptor = @import("interceptor.zig");
const script = @import("script.zig");
const audit = interceptor.audit;

fn cspan(p: ?[*:0]const u8) ?[]const u8 {
    return if (p) |ptr| std.mem.span(ptr) else null;
}

/// The engine lock, for the shim's pthread_atfork handlers and its log.
pub export fn stibnite_preload_lock() void {
    _ = interceptor.lock();
}

pub export fn stibnite_preload_unlock() void {
    interceptor.unlock();
}

/// Apply a policy file (the `stibnite eval` format) to the global state.
/// The shim always judges with the host ABI, so an `abi` directive is
/// accepted but overridden. On error returns -1 and writes a NUL-terminated
/// "line N: message" into `err_buf`.
pub export fn stibnite_preload_apply_policy(text: ?[*]const u8, len: usize, err_buf: ?[*]u8, err_len: usize) i32 {
    const s = interceptor.lock();
    defer interceptor.unlock();
    return applyPolicy(s, if (text) |p| p[0..len] else "", if (err_buf) |b| b[0..err_len] else &.{});
}

fn applyPolicy(s: *interceptor.HarnessState, text: []const u8, err_out: []u8) i32 {
    var diag: script.Diag = .{};
    script.applyPolicy(s, text, &diag) catch {
        if (err_out.len > 0) {
            var w = std.Io.Writer.fixed(err_out[0 .. err_out.len - 1]);
            w.print("line {d}: {s}", .{ diag.line, diag.message }) catch {};
            err_out[w.end] = 0;
        }
        return -1;
    };
    s.sock_abi = .native;
    s.flag_abi = .native;
    return 0;
}

/// Judge an open-family call. `path` is the absolute path the shim resolved;
/// a relative path means it could not, and is denied, because the virtual
/// working directory of the policy says nothing about the real one. `is_openat` != 0 records the
/// call as openat and makes `dirfd` meaningful. Returns 1 to allow, 0 to
/// deny. When `log_len` is non-null, one JSON line (with trailing newline)
/// describing the decision is written to `log_buf` and its length stored
/// (0 if it did not fit).
pub export fn stibnite_preload_decide_open(
    path: ?[*:0]const u8,
    flags: i32,
    dirfd: i32,
    is_openat: i32,
    pid: i32,
    log_buf: ?[*]u8,
    log_cap: usize,
    log_len: ?*usize,
) i32 {
    const s = interceptor.lock();
    defer interceptor.unlock();
    const fd: ?i32 = if (is_openat != 0) dirfd else null;
    const p = cspan(path);
    const relative = if (p) |t| t.len > 0 and t[0] != '/' else false;
    const at_cwd = fd == null or fd == interceptor.at_fdcwd_linux or fd == interceptor.at_fdcwd_darwin;
    const ev = if (relative and at_cwd) s.denyUnresolved(p.?, flags, fd) else s.decideOpen(p, flags, fd);
    if (log_len) |l| l.* = renderLine(&ev, pid, if (log_buf) |b| b[0..log_cap] else &.{});
    return @intFromBool(ev.allowed);
}

/// Judge a connect(2) on the raw sockaddr bytes. Same return and logging
/// convention as stibnite_preload_decide_open.
pub export fn stibnite_preload_decide_connect(
    sockfd: i32,
    addr: ?*const anyopaque,
    addrlen: u32,
    pid: i32,
    log_buf: ?[*]u8,
    log_cap: usize,
    log_len: ?*usize,
) i32 {
    const bytes: ?[]const u8 = if (addr) |a| @as([*]const u8, @ptrCast(a))[0..addrlen] else null;
    const s = interceptor.lock();
    defer interceptor.unlock();
    const ev = s.decideConnect(sockfd, bytes);
    if (log_len) |l| l.* = renderLine(&ev, pid, if (log_buf) |b| b[0..log_cap] else &.{});
    return @intFromBool(ev.allowed);
}

/// `{"pid":N,<audit event fields>}\n`, or 0 bytes if it does not fit, so a
/// log never receives a truncated JSON object.
fn renderLine(ev: *const audit.AuditEvent, pid: i32, out: []u8) usize {
    var w = std.Io.Writer.fixed(out);
    w.print("{{\"pid\":{d},", .{pid}) catch return 0;
    ev.writeJsonFields(&w) catch return 0;
    w.writeAll("}\n") catch return 0;
    return w.end;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const netpolicy = interceptor.netpolicy;

test "preload: policy errors carry the line, abi is forced to the host" {
    interceptor.stibnite_reset();
    defer interceptor.stibnite_reset();
    var err: [128]u8 = undefined;
    const bad = "network deny\nbogus directive\n";
    try testing.expectEqual(@as(i32, -1), stibnite_preload_apply_policy(bad.ptr, bad.len, &err, err.len));
    try testing.expectEqualStrings("line 2: unknown directive", std.mem.sliceTo(&err, 0));
    // A one-byte buffer still gets a terminator and no overflow.
    var tiny: [1]u8 = .{'x'};
    try testing.expectEqual(@as(i32, -1), stibnite_preload_apply_policy(bad.ptr, bad.len, &tiny, tiny.len));
    try testing.expectEqual(@as(u8, 0), tiny[0]);
    const other_abi = if (@import("builtin").os.tag == .linux) "abi darwin\n" else "abi linux\n";
    try testing.expectEqual(@as(i32, 0), stibnite_preload_apply_policy(other_abi.ptr, other_abi.len, null, 0));
    try testing.expectEqualStrings(netpolicy.SockAbi.native.name, interceptor.global_state.sock_abi.name);
    try testing.expectEqual(@import("pathpolicy.zig").FlagAbi.native, interceptor.global_state.flag_abi);
}

test "preload: open and connect verdicts with JSON log lines" {
    interceptor.stibnite_reset();
    defer interceptor.stibnite_reset();
    const policy =
        \\filesystem read-only
        \\network allow
        \\deny any /secret/**
        \\allow write /tmp/**
        \\net deny 127.0.0.0/8
    ;
    try testing.expectEqual(@as(i32, 0), stibnite_preload_apply_policy(policy.ptr, policy.len, null, 0));
    var log: [4096]u8 = undefined;
    var n: usize = 0;
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_open("/secret/key", 0, -100, 0, 42, &log, log.len, &n));
    try testing.expect(n > 0 and log[n - 1] == '\n');
    try testing.expect(try std.json.validate(testing.allocator, log[0 .. n - 1]));
    try testing.expect(std.mem.startsWith(u8, log[0..n], "{\"pid\":42,"));
    try testing.expect(std.mem.find(u8, log[0..n], "\"verdict\":\"deny\",\"reason\":\"rule\",\"rule\":0") != null);
    try testing.expect(std.mem.find(u8, log[0..n], "\"syscall\":\"open\"") != null);

    const wr = try @import("pathpolicy.zig").encodeFlags(.native, "O_WRONLY|O_CREAT");
    try testing.expectEqual(@as(i32, 1), stibnite_preload_decide_open("/tmp/x", wr, 7, 1, 1, null, 0, null));
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_open("/var/x", wr, -100, 1, 1, &log, log.len, &n));
    try testing.expect(std.mem.find(u8, log[0..n], "\"syscall\":\"openat\"") != null);
    try testing.expect(std.mem.find(u8, log[0..n], "read_only_fs") != null);
    // Relative path under an unknown dirfd fails closed.
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_open("x", 0, 9, 1, 1, null, 0, null));
    // So does one whose working directory the shim could not determine.
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_open("tmp/x", 0, -100, 0, 1, &log, log.len, &n));
    try testing.expect(std.mem.find(u8, log[0..n], "\"reason\":\"unresolved_dirfd\"") != null);
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_open("tmp/x", 0, -100, 1, 1, null, 0, null));
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_open(null, 0, -100, 0, 1, null, 0, null));

    // 0.0.0.0 is judged as 127.0.0.1 and hits the loopback deny rule.
    var raw: [64]u8 = undefined;
    const len0 = try netpolicy.encodeSockaddr(.native, try netpolicy.parseEndpoint("0.0.0.0:8080"), &raw);
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_connect(3, &raw, @intCast(len0), 5, &log, log.len, &n));
    try testing.expect(std.mem.find(u8, log[0..n], "\"target\":\"127.0.0.1:8080\"") != null);
    const len1 = try netpolicy.encodeSockaddr(.native, try netpolicy.parseEndpoint("10.0.0.1:443"), &raw);
    try testing.expectEqual(@as(i32, 1), stibnite_preload_decide_connect(3, &raw, @intCast(len1), 5, null, 0, null));
    try testing.expectEqual(@as(i32, 0), stibnite_preload_decide_connect(3, null, 0, 5, null, 0, null));

    // Too small a log buffer yields no line rather than a truncated one.
    var small: [16]u8 = undefined;
    _ = stibnite_preload_decide_open("/tmp/y", 0, -100, 0, 1, &small, small.len, &n);
    try testing.expectEqual(@as(usize, 0), n);
    // Decisions land in the shared audit ring and counters.
    try testing.expectEqual(@as(u64, 11), interceptor.stibnite_audit_count());
    try testing.expectEqual(@as(u64, 8), interceptor.stibnite_get_blocked_calls());
}
