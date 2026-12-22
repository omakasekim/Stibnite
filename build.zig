const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Native executable harness
    const exe = b.addExecutable(.{
        .name = "stibnite",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(exe);

    // C-ABI Interposition Shared Library
    const lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "stibnite",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/interceptor.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    lib.installHeader(b.path("include/stibnite.h"), "stibnite.h");
    b.installArtifact(lib);

    // Preload shim: defines open/openat/connect/... and forwards after asking
    // the policy engine (LD_PRELOAD on Linux, DYLD_INSERT_LIBRARIES on macOS).
    const os = target.result.os.tag;
    const shim_supported = os == .linux or os.isDarwin();
    if (shim_supported) {
        const preload_mod = b.createModule(.{
            .root_source_file = b.path("src/preload.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        preload_mod.addCSourceFile(.{ .file = b.path("src/preload.c"), .flags = &.{ "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fno-delete-null-pointer-checks" } });
        if (os == .linux) preload_mod.linkSystemLibrary("dl", .{});
        const preload = b.addLibrary(.{ .linkage = .dynamic, .name = "stibnite_preload", .root_module = preload_mod });
        b.installArtifact(preload);

        // Probe programs for tests/preload_e2e.sh, installed to zig-out/test/.
        const e2e_step = b.step("e2e-bins", "Build the preload probe programs into zig-out/test");
        const probes = [_]struct { name: []const u8, opt: std.builtin.OptimizeMode, flags: []const []const u8 }{
            .{ .name = "preload_probe", .opt = optimize, .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_DEFAULT_SOURCE" } },
            .{ .name = "preload_probe_fortify", .opt = .ReleaseFast, .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_DEFAULT_SOURCE", "-D_FORTIFY_SOURCE=2" } },
        };
        for (probes) |p| {
            const exe_p = b.addExecutable(.{
                .name = p.name,
                .root_module = b.createModule(.{ .target = target, .optimize = p.opt, .link_libc = true }),
            });
            exe_p.root_module.addCSourceFile(.{ .file = b.path("tests/preload_probe.c"), .flags = p.flags });
            e2e_step.dependOn(&b.addInstallArtifact(exe_p, .{ .dest_dir = .{ .override = .{ .custom = "test" } } }).step);
        }
    }

    // Test runner (main.zig pulls in every module's tests)
    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests and the C-ABI test");
    test_step.dependOn(&run_unit_tests.step);

    // C program linked against the shared library through include/stibnite.h
    const abi_test = b.addExecutable(.{
        .name = "abi_test",
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    abi_test.root_module.addCSourceFile(.{ .file = b.path("tests/abi_test.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_DEFAULT_SOURCE" } });
    abi_test.root_module.addIncludePath(b.path("include"));
    abi_test.root_module.linkLibrary(lib);
    const run_abi_test = b.addRunArtifact(abi_test);
    run_abi_test.expectExitCode(0);
    test_step.dependOn(&run_abi_test.step);
}
