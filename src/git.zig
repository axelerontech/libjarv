//! Read-only Git queries. Paths in structured results are opaque bytes, not
//! quoted or decoded text. Query paths are working directories; pass the root
//! from findRepoRoot for repository-wide file queries. High-level queries
//! return CommandFailed on nonzero exits or signals, InvalidGitOutput on
//! malformed output, and propagate executor errors. Runner.run exposes the
//! raw exit status and stderr when diagnostics are needed.
const std = @import("std");
const Allocator = std.mem.Allocator;

/// Maximum captured bytes per stream (stdout and stderr independently).
pub const max_output_bytes: usize = 16 * 1024 * 1024;

pub const RunResult = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,

    pub fn deinit(self: RunResult, allocator: Allocator) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
    }
};

/// A synchronous Git executor. Implementations borrow cwd and args for the
/// duration of the call and allocate both output streams with the supplied
/// allocator. `args` does not include the executable or global options.
pub const Runner = struct {
    context: *const anyopaque,
    run_fn: *const fn (*const anyopaque, Allocator, []const u8, []const []const u8) anyerror!RunResult,

    pub fn run(self: Runner, allocator: Allocator, cwd: []const u8, args: []const []const u8) !RunResult {
        const result = try self.run_fn(self.context, allocator, cwd, args);
        errdefer result.deinit(allocator);
        if (result.stdout.len > max_output_bytes or result.stderr.len > max_output_bytes)
            return error.StreamTooLong;
        return result;
    }

    fn checked(self: Runner, allocator: Allocator, cwd: []const u8, args: []const []const u8) !RunResult {
        const result = try self.run(allocator, cwd, args);
        errdefer result.deinit(allocator);
        if (!result.term.success()) return error.CommandFailed;
        return result;
    }

    /// Return the absolute worktree root. Caller owns the returned path.
    pub fn findRepoRoot(self: Runner, allocator: Allocator, cwd: []const u8) ![]u8 {
        const result = try self.checked(allocator, cwd, &.{ "rev-parse", "--show-toplevel" });
        defer result.deinit(allocator);
        return allocator.dupe(u8, try line(result.stdout));
    }

    /// Return the full HEAD commit ID, not an abbreviation. Caller owns it.
    pub fn headCommit(self: Runner, allocator: Allocator, cwd: []const u8) ![]u8 {
        const result = try self.checked(allocator, cwd, &.{ "rev-parse", "--verify", "HEAD^{commit}" });
        defer result.deinit(allocator);
        const oid = try line(result.stdout);
        try validateOid(oid);
        return allocator.dupe(u8, oid);
    }

    /// Null means detached HEAD; an unborn branch still has a name. The
    /// caller owns a non-null result.
    pub fn currentBranch(self: Runner, allocator: Allocator, cwd: []const u8) !?[]u8 {
        const result = try self.run(allocator, cwd, &.{ "symbolic-ref", "--quiet", "HEAD" });
        defer result.deinit(allocator);
        switch (result.term) {
            .exited => |code| switch (code) {
                0 => {
                    const ref = try line(result.stdout);
                    const prefix = "refs/heads/";
                    if (ref.len <= prefix.len or !std.mem.startsWith(u8, ref, prefix)) return error.InvalidGitOutput;
                    return try allocator.dupe(u8, ref[prefix.len..]);
                },
                1 => return null,
                else => {},
            },
            else => {},
        }
        return error.CommandFailed;
    }

    pub fn statusPorcelain(self: Runner, allocator: Allocator, cwd: []const u8) !Records(FileStatus) {
        const result = try self.checked(allocator, cwd, &.{ "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none" });
        defer allocator.free(result.stderr);
        errdefer allocator.free(result.stdout);
        var cursor: Cursor = .{ .remaining = result.stdout };
        var items: std.ArrayList(FileStatus) = .empty;
        defer items.deinit(allocator);
        while (try cursor.next()) |record| {
            if (record.len < 4 or record[2] != ' ') return error.InvalidGitOutput;
            const x, const y = .{ record[0], record[1] };
            if (!validStatus(x, y)) return error.InvalidGitOutput;
            const path = record[3..];
            // Porcelain v1 -z reports the destination before the source.
            const original = if (x == 'R' or x == 'C' or y == 'R' or y == 'C') try cursor.path() else null;
            try items.append(allocator, .{ .index = x, .worktree = y, .path = path, .original_path = original });
        }
        return .{ .items = try items.toOwnedSlice(allocator), .storage = result.stdout };
    }

    /// Enumerate unique paths in Git's output order, including cached paths
    /// that are missing from disk. Untracked ignored files are excluded.
    pub fn listTrackedAndUntrackedFiles(self: Runner, allocator: Allocator, cwd: []const u8) !Records([]const u8) {
        const result = try self.checked(allocator, cwd, &.{ "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--full-name" });
        defer allocator.free(result.stderr);
        errdefer allocator.free(result.stdout);
        var cursor: Cursor = .{ .remaining = result.stdout };
        var items: std.ArrayList([]const u8) = .empty;
        defer items.deinit(allocator);
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);
        while (cursor.remaining.len != 0) {
            const path = try cursor.path();
            if (!(try seen.getOrPut(allocator, path)).found_existing) try items.append(allocator, path);
        }
        return .{ .items = try items.toOwnedSlice(allocator), .storage = result.stdout };
    }

    pub fn diffNameStatus(self: Runner, allocator: Allocator, cwd: []const u8, scope: DiffScope) !Records(NameStatus) {
        const args: []const []const u8 = switch (scope) {
            .worktree => &.{ "diff", "--name-status", "-z", "--find-renames", "--" },
            .staged => &.{ "diff", "--name-status", "-z", "--find-renames", "--cached", "--" },
        };
        const result = try self.checked(allocator, cwd, args);
        defer allocator.free(result.stderr);
        errdefer allocator.free(result.stdout);
        var cursor: Cursor = .{ .remaining = result.stdout };
        var items: std.ArrayList(NameStatus) = .empty;
        defer items.deinit(allocator);
        while (try cursor.next()) |status| {
            if (status.len == 0) return error.InvalidGitOutput;
            const kind = std.enums.fromInt(DiffKind, status[0]) orelse return error.InvalidGitOutput;
            const pair = kind == .renamed or kind == .copied;
            const score: ?u8 = if (status.len == 1) null else blk: {
                if (!pair and kind != .modified) return error.InvalidGitOutput;
                const digits = status[1..];
                if (digits.len > 3) return error.InvalidGitOutput;
                for (digits) |digit| if (!std.ascii.isDigit(digit)) return error.InvalidGitOutput;
                const score = std.fmt.parseInt(u8, digits, 10) catch return error.InvalidGitOutput;
                if (score > 100) return error.InvalidGitOutput;
                break :blk score;
            };
            if (pair and score == null) return error.InvalidGitOutput;
            const first = try cursor.path();
            // Unlike status porcelain, diff reports the source first.
            const path = if (pair) try cursor.path() else first;
            try items.append(allocator, .{ .kind = kind, .score = score, .path = path, .original_path = if (pair) first else null });
        }
        return .{ .items = try items.toOwnedSlice(allocator), .storage = result.stdout };
    }

    /// Return up to count commits reachable from HEAD, newest first in Git's
    /// default traversal order. A zero count does not invoke Git.
    pub fn recentLog(self: Runner, allocator: Allocator, cwd: []const u8, count: u31) !Records(LogEntry) {
        if (count == 0) return .{ .items = &.{}, .storage = &.{} };
        var buf: [10]u8 = undefined;
        const count_arg = std.fmt.bufPrint(&buf, "{d}", .{count}) catch unreachable;
        const result = try self.checked(allocator, cwd, &.{ "log", "-z", "--format=%H%x00%s", "--encoding=UTF-8", "--no-notes", "--no-show-signature", "--max-count", count_arg, "HEAD", "--" });
        defer allocator.free(result.stderr);
        errdefer allocator.free(result.stdout);
        var cursor: Cursor = .{ .remaining = result.stdout };
        var items: std.ArrayList(LogEntry) = .empty;
        defer items.deinit(allocator);
        while (try cursor.next()) |oid| {
            if (items.items.len == count) return error.InvalidGitOutput;
            try validateOid(oid);
            const subject = (try cursor.next()) orelse return error.InvalidGitOutput;
            try items.append(allocator, .{ .commit = oid, .subject = subject });
        }
        return .{ .items = try items.toOwnedSlice(allocator), .storage = result.stdout };
    }
};

/// Executes Git directly, never through a shell. The executor and optional
/// environment must outlive the Runner view.
pub const ProcessRunner = struct {
    io: std.Io,
    environ_map: ?*const std.process.Environ.Map = null,
    output_limit: usize = max_output_bytes,

    pub fn runner(self: *const ProcessRunner) Runner {
        return .{ .context = self, .run_fn = execute };
    }

    fn execute(context: *const anyopaque, allocator: Allocator, cwd: []const u8, args: []const []const u8) !RunResult {
        const self: *const ProcessRunner = @ptrCast(@alignCast(context));
        const prefix = [_][]const u8{ "git", "--no-pager", "--no-optional-locks" };
        const argv = try allocator.alloc([]const u8, prefix.len + args.len);
        defer allocator.free(argv);
        @memcpy(argv[0..prefix.len], &prefix);
        @memcpy(argv[prefix.len..], args);
        const cap = @min(self.output_limit, max_output_bytes);
        const result = try std.process.run(allocator, self.io, .{
            .argv = argv,
            .cwd = .{ .path = cwd },
            .stdout_limit = .limited(cap),
            .stderr_limit = .limited(cap),
            .environ_map = self.environ_map,
        });
        errdefer {
            allocator.free(result.stdout);
            allocator.free(result.stderr);
        }
        if (result.stdout.len > cap or result.stderr.len > cap) return error.StreamTooLong;
        return .{ .term = result.term, .stdout = result.stdout, .stderr = result.stderr };
    }
};

/// Scripted executor for deterministic tests; matching requests consume steps
/// in order (including injected failures). Mismatches do not consume steps.
pub const FakeRunner = struct {
    pub const Step = struct {
        cwd: []const u8,
        args: []const []const u8,
        stdout: []const u8 = "",
        stderr: []const u8 = "",
        term: std.process.Child.Term = .{ .exited = 0 },
        failure: ?anyerror = null,
    };

    steps: []const Step,
    consumed: usize = 0,

    pub fn runner(self: *FakeRunner) Runner {
        return .{ .context = self, .run_fn = execute };
    }

    pub fn done(self: FakeRunner) bool {
        return self.consumed == self.steps.len;
    }

    fn execute(context: *const anyopaque, allocator: Allocator, cwd: []const u8, args: []const []const u8) !RunResult {
        const self: *FakeRunner = @ptrCast(@alignCast(@constCast(context)));
        if (self.done()) return error.UnexpectedGitCommand;
        const step = self.steps[self.consumed];
        if (!std.mem.eql(u8, cwd, step.cwd) or args.len != step.args.len) return error.UnexpectedGitCommand;
        for (args, step.args) |actual, expected| {
            if (!std.mem.eql(u8, actual, expected)) return error.UnexpectedGitCommand;
        }
        self.consumed += 1;
        if (step.failure) |failure| return failure;
        if (step.stdout.len > max_output_bytes or step.stderr.len > max_output_bytes) return error.StreamTooLong;
        const stdout = try allocator.dupe(u8, step.stdout);
        errdefer allocator.free(stdout);
        return .{ .term = step.term, .stdout = stdout, .stderr = try allocator.dupe(u8, step.stderr) };
    }
};

/// Items and all borrowed string fields remain valid until deinit. Deinit
/// exactly once using the allocator passed to the query.
pub fn Records(comptime T: type) type {
    return struct {
        items: []const T,
        storage: []const u8,

        pub fn deinit(self: @This(), allocator: Allocator) void {
            allocator.free(self.items);
            allocator.free(self.storage);
        }
    };
}

pub const FileStatus = struct {
    /// The two porcelain XY columns, including literal space, '?' and '!'.
    index: u8,
    worktree: u8,
    /// Destination for a rename or copy.
    path: []const u8,
    original_path: ?[]const u8,
};

pub const DiffScope = enum {
    /// Compare the working tree against the index (unstaged changes).
    worktree,
    /// Compare the index against HEAD, or an empty tree before the first commit.
    staged,
};
pub const DiffKind = enum(u8) {
    added = 'A',
    copied = 'C',
    deleted = 'D',
    modified = 'M',
    renamed = 'R',
    type_changed = 'T',
    unmerged = 'U',
    unknown = 'X',
    broken_pair = 'B',
};
pub const NameStatus = struct {
    kind: DiffKind,
    /// Similarity for rename/copy; dissimilarity for a rewrite.
    score: ?u8,
    path: []const u8,
    original_path: ?[]const u8,
};
pub const LogEntry = struct { commit: []const u8, subject: []const u8 };

const Cursor = struct {
    remaining: []const u8,

    fn next(self: *Cursor) !?[]const u8 {
        if (self.remaining.len == 0) return null;
        const end = std.mem.indexOfScalar(u8, self.remaining, 0) orelse return error.InvalidGitOutput;
        const field = self.remaining[0..end];
        self.remaining = self.remaining[end + 1 ..];
        return field;
    }

    fn path(self: *Cursor) ![]const u8 {
        const value = (try self.next()) orelse return error.InvalidGitOutput;
        if (value.len == 0) return error.InvalidGitOutput;
        return value;
    }
};

fn line(output: []const u8) ![]const u8 {
    // Remove only Git's terminating LF; paths may themselves contain LF or spaces.
    if (output.len < 2 or output[output.len - 1] != '\n' or std.mem.indexOfScalar(u8, output, 0) != null)
        return error.InvalidGitOutput;
    return output[0 .. output.len - 1];
}

fn validateOid(oid: []const u8) !void {
    if (oid.len != 40 and oid.len != 64) return error.InvalidGitOutput;
    for (oid) |byte| if (!std.ascii.isHex(byte)) return error.InvalidGitOutput;
}

fn validStatus(x: u8, y: u8) bool {
    if (x == '?' or x == '!') return x == y;
    const valid = " MTADRCU";
    return !(x == ' ' and y == ' ') and std.mem.indexOfScalar(u8, valid, x) != null and std.mem.indexOfScalar(u8, valid, y) != null;
}

const testing = std.testing;
const test_oid = "0123456789abcdef0123456789abcdef01234567";
const test_oid_sha256: [64]u8 = @splat('a');
const status_args = &.{ "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none" };
const files_args = &.{ "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--full-name" };
const diff_args = &.{ "diff", "--name-status", "-z", "--find-renames", "--" };

fn expectFile(expected: FileStatus, actual: FileStatus) !void {
    try testing.expectEqual(expected.index, actual.index);
    try testing.expectEqual(expected.worktree, actual.worktree);
    try testing.expectEqualStrings(expected.path, actual.path);
    if (expected.original_path) |path| {
        try testing.expectEqualStrings(path, actual.original_path orelse return error.MissingOriginalPath);
    } else try testing.expectEqual(null, actual.original_path);
}

fn expectDiff(expected: NameStatus, actual: NameStatus) !void {
    try testing.expectEqual(expected.kind, actual.kind);
    try testing.expectEqual(expected.score, actual.score);
    try testing.expectEqualStrings(expected.path, actual.path);
    if (expected.original_path) |path| {
        try testing.expectEqualStrings(path, actual.original_path orelse return error.MissingOriginalPath);
    } else try testing.expectEqual(null, actual.original_path);
}

test "fake runner separates repository, detached HEAD, command, and transport results" {
    const allocator = testing.allocator;
    var fake: FakeRunner = .{ .steps = &.{
        .{ .cwd = "nested", .args = &.{ "rev-parse", "--show-toplevel" }, .stdout = "/repo with space\n\n" },
        .{ .cwd = "repo", .args = &.{ "rev-parse", "--verify", "HEAD^{commit}" }, .stdout = test_oid ++ "\n" },
        .{ .cwd = "repo", .args = &.{ "symbolic-ref", "--quiet", "HEAD" }, .stdout = "refs/heads/topic/nested\n" },
        .{ .cwd = "repo", .args = &.{ "symbolic-ref", "--quiet", "HEAD" }, .term = .{ .exited = 1 } },
        .{ .cwd = "repo", .args = &.{ "symbolic-ref", "--quiet", "HEAD" }, .term = .{ .exited = 128 }, .stderr = "fatal" },
        .{ .cwd = "repo", .args = &.{ "rev-parse", "--show-toplevel" }, .failure = error.StreamTooLong },
    } };
    const git = fake.runner();
    try testing.expectError(error.UnexpectedGitCommand, git.findRepoRoot(allocator, "wrong"));
    const root = try git.findRepoRoot(allocator, "nested");
    defer allocator.free(root);
    try testing.expectEqualStrings("/repo with space\n", root);
    const oid = try git.headCommit(allocator, "repo");
    defer allocator.free(oid);
    try testing.expectEqualStrings(test_oid, oid);
    const branch = (try git.currentBranch(allocator, "repo")) orelse return error.UnexpectedDetachedHead;
    defer allocator.free(branch);
    try testing.expectEqualStrings("topic/nested", branch);
    try testing.expectEqual(null, try git.currentBranch(allocator, "repo"));
    try testing.expectError(error.CommandFailed, git.currentBranch(allocator, "repo"));
    try testing.expectError(error.StreamTooLong, git.findRepoRoot(allocator, "repo"));
    try testing.expect(fake.done());
}

test "fake runner parses NUL records without normalizing path bytes" {
    const allocator = testing.allocator;
    var fake: FakeRunner = .{ .steps = &.{
        .{ .cwd = "repo", .args = status_args, .stdout = " M space and\ttab\x00R  new\nname\x00old\xffname\x00?? untracked \x00UU conflict\x00" },
        .{ .cwd = "repo", .args = files_args, .stdout = "a\x00b\n\x00a\x00c\xff\x00" },
        .{ .cwd = "repo", .args = diff_args, .stdout = "M\x00space and\ttab\x00R099\x00old\xffname\x00new\nname\x00C100\x00source\x00copy\x00" },
        .{ .cwd = "repo", .args = &.{ "log", "-z", "--format=%H%x00%s", "--encoding=UTF-8", "--no-notes", "--no-show-signature", "--max-count", "2", "HEAD", "--" }, .stdout = test_oid ++ "\x00subject\x00" ++ test_oid_sha256 ++ "\x00\x00" },
    } };
    const git = fake.runner();
    const status = try git.statusPorcelain(allocator, "repo");
    defer status.deinit(allocator);
    try testing.expectEqual(4, status.items.len);
    try expectFile(.{ .index = ' ', .worktree = 'M', .path = "space and\ttab", .original_path = null }, status.items[0]);
    try expectFile(.{ .index = 'R', .worktree = ' ', .path = "new\nname", .original_path = "old\xffname" }, status.items[1]);
    try expectFile(.{ .index = '?', .worktree = '?', .path = "untracked ", .original_path = null }, status.items[2]);
    try expectFile(.{ .index = 'U', .worktree = 'U', .path = "conflict", .original_path = null }, status.items[3]);

    const files = try git.listTrackedAndUntrackedFiles(allocator, "repo");
    defer files.deinit(allocator);
    try testing.expectEqual(3, files.items.len);
    for ([_][]const u8{ "a", "b\n", "c\xff" }, files.items) |expected, actual| try testing.expectEqualStrings(expected, actual);

    const diff = try git.diffNameStatus(allocator, "repo", .worktree);
    defer diff.deinit(allocator);
    try testing.expectEqual(3, diff.items.len);
    try expectDiff(.{ .kind = .modified, .score = null, .path = "space and\ttab", .original_path = null }, diff.items[0]);
    try expectDiff(.{ .kind = .renamed, .score = 99, .path = "new\nname", .original_path = "old\xffname" }, diff.items[1]);
    try expectDiff(.{ .kind = .copied, .score = 100, .path = "copy", .original_path = "source" }, diff.items[2]);

    const log = try git.recentLog(allocator, "repo", 2);
    defer log.deinit(allocator);
    try testing.expectEqual(2, log.items.len);
    try testing.expectEqualStrings(test_oid, log.items[0].commit);
    try testing.expectEqualStrings("subject", log.items[0].subject);
    try testing.expectEqualStrings(&test_oid_sha256, log.items[1].commit);
    try testing.expectEqualStrings("", log.items[1].subject);
    const empty = try git.recentLog(allocator, "repo", 0);
    defer empty.deinit(allocator);
    try testing.expectEqual(0, empty.items.len);
    try testing.expect(fake.done());
}

test "fake runner rejects malformed and truncated data without returning partial results" {
    const allocator = testing.allocator;
    var fake: FakeRunner = .{ .steps = &.{
        .{ .cwd = "repo", .args = status_args, .stdout = "?? valid\x00R  missing-source\x00" },
        .{ .cwd = "repo", .args = status_args, .stdout = "?? no-nul" },
        .{ .cwd = "repo", .args = status_args, .stdout = "?M invalid\x00" },
        .{ .cwd = "repo", .args = files_args, .stdout = "valid\x00\x00" },
        .{ .cwd = "repo", .args = diff_args, .stdout = "R101\x00a\x00b\x00" },
        .{ .cwd = "repo", .args = diff_args, .stdout = "R100\x00a\x00" },
        .{ .cwd = "repo", .args = &.{ "rev-parse", "--verify", "HEAD^{commit}" }, .stdout = "not-an-oid\n" },
    } };
    const git = fake.runner();
    for (0..3) |_| try testing.expectError(error.InvalidGitOutput, git.statusPorcelain(allocator, "repo"));
    try testing.expectError(error.InvalidGitOutput, git.listTrackedAndUntrackedFiles(allocator, "repo"));
    for (0..2) |_| try testing.expectError(error.InvalidGitOutput, git.diffNameStatus(allocator, "repo", .worktree));
    try testing.expectError(error.InvalidGitOutput, git.headCommit(allocator, "repo"));
    try testing.expect(fake.done());
}

fn indexWithAllocator(allocator: Allocator) !void {
    var fake: FakeRunner = .{ .steps = &.{.{
        .cwd = "repo",
        .args = files_args,
        .stdout = "a\x00b\x00c\x00d\x00e\x00f\x00g\x00h\x00i\x00j\x00b\x00",
        .stderr = "Git warning",
    }} };
    const files = try fake.runner().listTrackedAndUntrackedFiles(allocator, "repo");
    defer files.deinit(allocator);
    try testing.expectEqual(10, files.items.len);
    try testing.expect(fake.done());
}

test "file indexing releases all allocations on OOM" {
    try testing.checkAllAllocationFailures(testing.allocator, indexWithAllocator, .{});
}

fn setupGit(git: Runner, root: []const u8, args: []const []const u8) !void {
    const result = try git.run(testing.allocator, root, args);
    defer result.deinit(testing.allocator);
    if (!result.term.success()) {
        std.debug.print("git {s}: {s}\n", .{ args[0], result.stderr });
        return error.GitTestSetupFailed;
    }
}

test "real git discovers, indexes and reports repository changes" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];
    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("GIT_CONFIG_NOSYSTEM", "1");
    const config_path = try std.fs.path.join(allocator, &.{ root, "nonexistent-gitconfig" });
    defer allocator.free(config_path);
    try env.put("GIT_CONFIG_GLOBAL", config_path);
    const process: ProcessRunner = .{ .io = io, .environ_map = &env };
    const git = process.runner();
    try setupGit(git, root, &.{ "init", "--quiet", "--template=", "--object-format=sha1", "--initial-branch=main" });
    try testing.expectError(error.CommandFailed, git.headCommit(allocator, root));
    const branch = (try git.currentBranch(allocator, root)) orelse return error.UnexpectedDetachedHead;
    defer allocator.free(branch);
    try testing.expectEqualStrings("main", branch);
    try tmp.dir.createDir(io, "nested", .default_dir);
    const nested = try std.fs.path.join(allocator, &.{ root, "nested" });
    defer allocator.free(nested);
    const discovered = try git.findRepoRoot(allocator, nested);
    defer allocator.free(discovered);
    try testing.expectEqualStrings(root, discovered);

    try tmp.dir.writeFile(io, .{ .sub_path = ".gitignore", .data = "*.ignored\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "old name", .data = "rename without editing\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tracked", .data = "before\n" });
    try setupGit(git, root, &.{ "add", "--", ".gitignore", "old name", "tracked" });
    const commit = [_][]const u8{ "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "--quiet", "-m" };
    try setupGit(git, root, &(commit ++ .{"initial"}));
    const clean = try git.statusPorcelain(allocator, root);
    defer clean.deinit(allocator);
    try testing.expectEqual(0, clean.items.len);
    const initial = try git.headCommit(allocator, root);
    defer allocator.free(initial);
    try setupGit(git, root, &.{ "mv", "--", "old name", "new name" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tracked", .data = "after\n" });
    const untracked = "nested" ++ std.fs.path.sep_str ++ "untracked file";
    try tmp.dir.writeFile(io, .{ .sub_path = untracked, .data = "include\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "work.ignored", .data = "exclude\n" });

    const status = try git.statusPorcelain(allocator, root);
    defer status.deinit(allocator);
    try testing.expectEqual(3, status.items.len);
    try expectFile(.{ .index = 'R', .worktree = ' ', .path = "new name", .original_path = "old name" }, status.items[0]);
    try expectFile(.{ .index = ' ', .worktree = 'M', .path = "tracked", .original_path = null }, status.items[1]);
    try expectFile(.{ .index = '?', .worktree = '?', .path = "nested/untracked file", .original_path = null }, status.items[2]);
    const files = try git.listTrackedAndUntrackedFiles(allocator, root);
    defer files.deinit(allocator);
    try testing.expectEqual(4, files.items.len);
    for ([_][]const u8{ ".gitignore", "new name", "tracked", "nested/untracked file" }) |expected| {
        for (files.items) |actual| {
            if (std.mem.eql(u8, expected, actual)) break;
        } else return error.MissingIndexedPath;
    }
    const unstaged = try git.diffNameStatus(allocator, root, .worktree);
    defer unstaged.deinit(allocator);
    try testing.expectEqual(1, unstaged.items.len);
    try expectDiff(.{ .kind = .modified, .score = null, .path = "tracked", .original_path = null }, unstaged.items[0]);
    const staged = try git.diffNameStatus(allocator, root, .staged);
    defer staged.deinit(allocator);
    try testing.expectEqual(1, staged.items.len);
    try expectDiff(.{ .kind = .renamed, .score = 100, .path = "new name", .original_path = "old name" }, staged.items[0]);
    try setupGit(git, root, &(commit ++ .{"rename"}));
    const head = try git.headCommit(allocator, root);
    defer allocator.free(head);
    try testing.expect(!std.mem.eql(u8, head, initial));
    const log = try git.recentLog(allocator, root, 2);
    defer log.deinit(allocator);
    try testing.expectEqual(2, log.items.len);
    try testing.expectEqualStrings(head, log.items[0].commit);
    try testing.expectEqualStrings("rename", log.items[0].subject);
    try testing.expectEqualStrings(initial, log.items[1].commit);
    try testing.expectEqualStrings("initial", log.items[1].subject);
    try setupGit(git, root, &.{ "switch", "--quiet", "--detach", "HEAD" });
    try testing.expectEqual(null, try git.currentBranch(allocator, root));

    const tiny: ProcessRunner = .{ .io = io, .environ_map = &env, .output_limit = 2 };
    try testing.expectError(error.StreamTooLong, tiny.runner().headCommit(allocator, root));
    try testing.expectError(error.StreamTooLong, tiny.runner().run(allocator, root, &.{"--invalid-option-for-test"}));
}
