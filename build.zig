const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const term_mod = b.addModule("term", .{
        .root_source_file = b.path("src/term.zig"),
        .target = target,
        .optimize = optimize,
    });
    const seg_mod = b.addModule("seg", .{
        .root_source_file = b.path("src/seg.zig"),
        .target = target,
        .optimize = optimize,
    });
    const sim_mod = b.addModule("sim", .{
        .root_source_file = b.path("src/sim.zig"),
        .target = target,
        .optimize = optimize,
    });
    const net_mod = b.addModule("net", .{
        .root_source_file = b.path("src/net.zig"),
        .target = target,
        .optimize = optimize,
    });
    const git_mod = b.addModule("git", .{
        .root_source_file = b.path("src/git.zig"),
        .target = target,
        .optimize = optimize,
    });

    const root_mod = b.addModule("libjarv", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "term", .module = term_mod },
            .{ .name = "seg", .module = seg_mod },
            .{ .name = "sim", .module = sim_mod },
            .{ .name = "net", .module = net_mod },
            .{ .name = "git", .module = git_mod },
        },
    });

    // Optional C ABI static library for C/C++ consumers (e.g. ../hourality).
    const term_c_lib = b.addLibrary(.{
        .name = "jarvterm",
        .linkage = .static,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/term_c.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "term", .module = term_mod },
            },
        }),
    });
    term_c_lib.installHeader(b.path("include/jarvterm.h"), "jarvterm.h");
    b.installArtifact(term_c_lib);

    const test_step = b.step("test", "Run all libjarv unit tests");
    inline for (.{ term_mod, seg_mod, sim_mod, net_mod, git_mod, root_mod }) |m| {
        const t = b.addTest(.{ .root_module = m });
        test_step.dependOn(&b.addRunArtifact(t).step);
    }
}
