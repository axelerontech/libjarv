//! Building blocks for deterministic simulation tests. The scenario owns the
//! simulated state; this module supplies seeded decisions, diagnostics, and replay.
const std = @import("std");
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;

pub const default_seed: u64 = 1;

/// xoshiro256++ seeded from a single u64. Copying an Rng forks its stream.
pub const Rng = struct {
    prng: std.Random.Xoshiro256,

    pub fn init(seed: u64) Rng {
        return .{ .prng = .init(seed) };
    }

    pub fn next(self: *Rng) u64 {
        return self.prng.next();
    }

    /// Uniform over [min, max], including both endpoints.
    pub fn intRange(self: *Rng, comptime T: type, min: T, max: T) T {
        assert(min <= max);
        if (min == max) return min;
        return self.prng.random().intRangeAtMost(T, min, max);
    }

    /// Returns an index proportional to its integer weight. Zero-weight indices
    /// are never chosen; at least one weight must be positive.
    pub fn weightedChoice(self: *Rng, weights: []const u64) usize {
        var total: u128 = 0;
        for (weights) |weight| total += weight;
        assert(total != 0);

        var ticket = self.prng.random().uintLessThan(u128, total);
        for (weights, 0..) |weight, i| {
            if (ticket < weight) return i;
            ticket -= weight;
        }
        unreachable;
    }

    /// Probability in [0, 1]. Endpoint probabilities do not consume the stream.
    pub fn boolChance(self: *Rng, probability: f64) bool {
        assert(probability >= 0 and probability <= 1);
        if (probability == 0) return false;
        if (probability == 1) return true;
        return self.prng.random().float(f64) < probability;
    }

    /// Fills the entire buffer, without a terminator. A nonempty result matches
    /// [A-Za-z_][A-Za-z_0-9]*.
    pub fn fillIdentifier(self: *Rng, buf: []u8) void {
        const initial = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
        const rest = initial ++ "0123456789";
        if (buf.len == 0) return;

        buf[0] = initial[self.intRange(u8, 0, initial.len - 1)];
        for (buf[1..]) |*byte| byte.* = rest[self.intRange(u8, 0, rest.len - 1)];
    }
};

pub const VirtualClock = struct {
    time_ns: u64 = 0,

    pub fn now(self: VirtualClock) u64 {
        return self.time_ns;
    }

    /// An overflowing advance leaves the clock unchanged.
    pub fn advance(self: *VirtualClock, duration_ns: u64) error{Overflow}!void {
        self.time_ns = try std.math.add(u64, self.time_ns, duration_ns);
    }

    /// Only advances simulated time; never waits on the host clock.
    pub fn sleep(self: *VirtualClock, duration_ns: u64) error{Overflow}!void {
        try self.advance(duration_ns);
    }
};

pub const FaultKind = enum { io_error, timeout, corrupt, partial_write, drop, disconnect };

pub const FaultProfile = struct {
    /// Probability of any fault per opportunity, in [0, 1].
    chance: f64 = 0,
    /// Relative selection weights after a fault is chosen. Zero disables a kind.
    weights: Weights = .initFill(1),

    pub const Weights = std.enums.EnumArray(FaultKind, u64);
};

/// One independent random stream per injector. The scenario decides how to
/// apply a returned fault to the operation.
pub const FaultInjector = struct {
    rng: Rng,
    profile: FaultProfile,
    counts: Counts = .{},

    pub const Counts = struct {
        attempts: u64 = 0,
        injected: u64 = 0,
        by_kind: std.enums.EnumArray(FaultKind, u64) = .initFill(0),
    };

    pub fn init(seed: u64, profile: FaultProfile) FaultInjector {
        assert(profile.chance >= 0 and profile.chance <= 1);
        assert(profile.chance == 0 or !std.mem.allEqual(u64, &profile.weights.values, 0));
        return .{ .rng = .init(seed), .profile = profile };
    }

    pub fn reset(self: *FaultInjector, seed: u64) void {
        self.* = init(seed, self.profile);
    }

    pub fn inject(self: *FaultInjector) ?FaultKind {
        self.counts.attempts += 1;
        if (!self.rng.boolChance(self.profile.chance)) return null;

        const index = self.rng.weightedChoice(&self.profile.weights.values);
        const kind = FaultProfile.Weights.Indexer.keyForIndex(index);
        self.counts.injected += 1;
        self.counts.by_kind.getPtr(kind).* += 1;
        return kind;
    }
};

/// Bounded, allocation-free log backed by caller-owned storage.
pub const OpHistory = struct {
    storage: []Entry,
    next: usize = 0,
    len: usize = 0,
    total: u64 = 0,

    pub const Entry = struct {
        sequence: u64,
        time_ns: u64,
        name: []const u8,
        fault: ?FaultKind,
    };

    pub fn init(storage: []Entry) OpHistory {
        return .{ .storage = storage };
    }

    /// Name is borrowed and must remain unchanged while the entry is retained.
    /// A zero-capacity history counts entries without storing them.
    pub fn record(self: *OpHistory, time_ns: u64, name: []const u8, fault: ?FaultKind) void {
        assert(name.len != 0);
        const sequence = self.total;
        self.total += 1;
        if (self.storage.len == 0) return;

        self.storage[self.next] = .{ .sequence = sequence, .time_ns = time_ns, .name = name, .fault = fault };
        self.next = (self.next + 1) % self.storage.len;
        self.len = @min(self.len + 1, self.storage.len);
    }

    /// Chronological access: index 0 is the oldest retained entry.
    pub fn at(self: OpHistory, index: usize) Entry {
        assert(index < self.len);
        const oldest = if (self.len == self.storage.len) self.next else 0;
        return self.storage[(oldest + index) % self.storage.len];
    }

    pub fn discarded(self: OpHistory) u64 {
        return self.total - self.len;
    }
};

pub const Shrinker = struct {
    /// Delta debugging (ddmin). `fails(context, indices)` must return !bool and
    /// consistently recognize the same failure from fresh scenario state. The
    /// result preserves order and is 1-minimal, not necessarily globally smallest.
    /// Caller owns the returned slice.
    pub fn minimize(
        gpa: Allocator,
        initial: []const usize,
        context: anytype,
        comptime fails: anytype,
    ) ![]usize {
        if (!try fails(context, initial)) return error.NotFailing;
        if (initial.len == 0 or try fails(context, &.{})) return gpa.alloc(usize, 0);

        const storage = try gpa.dupe(usize, initial);
        errdefer gpa.free(storage);
        var active = storage;
        const scratch = try gpa.alloc(usize, initial.len);
        defer gpa.free(scratch);
        var granularity: usize = 2;

        reduce: while (active.len >= 2) {
            const base = active.len / granularity;
            const extra = active.len % granularity;
            for ([_]enum { subset, complement }{ .subset, .complement }) |mode| {
                // With two partitions both complements were already tested as subsets.
                if (mode == .complement and granularity == 2) break;
                var start: usize = 0;
                for (0..granularity) |part| {
                    const end = start + base + @intFromBool(part < extra);
                    const candidate = switch (mode) {
                        .subset => active[start..end],
                        .complement => blk: {
                            const remaining = scratch[0 .. active.len - (end - start)];
                            @memcpy(remaining[0..start], active[0..start]);
                            @memcpy(remaining[start..], active[end..]);
                            break :blk remaining;
                        },
                    };
                    if (try fails(context, candidate)) {
                        active = storage[0..candidate.len];
                        std.mem.copyForwards(usize, active, candidate);
                        granularity = if (mode == .subset) 2 else @max(granularity - 1, 2);
                        granularity = @min(granularity, active.len);
                        continue :reduce;
                    }
                    start = end;
                }
            }
            if (granularity == active.len) break;
            granularity = @min(granularity *| 2, active.len);
        }
        return gpa.realloc(storage, active.len);
    }
};

pub const CoverageTracker = struct {
    counters: std.StringArrayHashMapUnmanaged(u64) = .empty,

    pub const Requirement = struct {
        name: []const u8,
        minimum: u64 = 1,
    };

    pub const Miss = struct {
        requirement: Requirement,
        actual: u64,
    };

    pub fn deinit(self: *CoverageTracker, gpa: Allocator) void {
        for (self.counters.keys()) |key| gpa.free(key);
        self.counters.deinit(gpa);
        self.* = .{};
    }

    /// Records a hit and copies the name on its first occurrence.
    pub fn record(self: *CoverageTracker, gpa: Allocator, name: []const u8) Allocator.Error!void {
        assert(name.len != 0);
        if (self.counters.getPtr(name)) |hits| {
            hits.* += 1;
            return;
        }
        const key = try gpa.dupe(u8, name);
        errdefer gpa.free(key);
        try self.counters.putNoClobber(gpa, key, 1);
    }

    pub fn count(self: CoverageTracker, name: []const u8) u64 {
        return self.counters.get(name) orelse 0;
    }

    /// Check a nonempty list of positive hit thresholds in caller-supplied
    /// order, returning the first unmet requirement (null means all were met).
    pub fn firstMiss(self: CoverageTracker, requirements: []const Requirement) ?Miss {
        assert(requirements.len != 0);
        for (requirements) |requirement| {
            assert(requirement.name.len != 0 and requirement.minimum > 0);
            const actual = self.count(requirement.name);
            if (actual < requirement.minimum) return .{ .requirement = requirement, .actual = actual };
        }
        return null;
    }
};

pub const SweepRunner = struct {
    repetitions: usize = 2,

    pub const Observation = struct {
        passed: bool,
        /// Canonical scenario output. Compared byte-for-byte, not by hash.
        trace: []const u8 = &.{},
    };

    pub const Summary = struct {
        seeds_checked: usize = 0,
        failed_seeds: usize = 0,
        first_failed_seed: ?u64 = null,
    };

    pub const Mismatch = struct {
        seed: u64,
        seed_index: usize,
        /// Zero-based; repetition 0 is the baseline.
        repetition: usize,
        reason: Reason,

        pub const Reason = union(enum) {
            verdict: struct { baseline_passed: bool, replay_passed: bool },
            trace_offset: usize,
        };
    };

    pub const Result = union(enum) {
        complete: Summary,
        mismatch: Mismatch,
    };

    /// Runs every seed in order. `scenario(context, scratch, seed)` must return
    /// !Observation and start from fresh simulated state on every invocation.
    /// `scratch` is reset after each invocation is inspected. Scenario failures
    /// should be observed via `passed`; callback errors abort the sweep.
    pub fn run(
        self: SweepRunner,
        gpa: Allocator,
        seeds: []const u64,
        context: anytype,
        comptime scenario: anytype,
    ) !Result {
        if (seeds.len == 0) return error.NoSeeds;
        if (self.repetitions < 2) return error.NotEnoughRepetitions;

        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var summary: Summary = .{};
        for (seeds, 0..) |seed, seed_index| {
            const baseline: Observation = try scenario(context, arena.allocator(), seed);
            const trace = try gpa.dupe(u8, baseline.trace);
            defer gpa.free(trace);
            _ = arena.reset(.free_all);

            for (1..self.repetitions) |repetition| {
                defer _ = arena.reset(.free_all);
                const replay: Observation = try scenario(context, arena.allocator(), seed);
                const reason: Mismatch.Reason = if (baseline.passed != replay.passed)
                    .{ .verdict = .{ .baseline_passed = baseline.passed, .replay_passed = replay.passed } }
                else if (std.mem.findDiff(u8, trace, replay.trace)) |offset|
                    .{ .trace_offset = offset }
                else
                    continue;
                return .{ .mismatch = .{ .seed = seed, .seed_index = seed_index, .repetition = repetition, .reason = reason } };
            }
            summary.seeds_checked += 1;
            if (!baseline.passed) {
                summary.failed_seeds += 1;
                if (summary.first_failed_seed == null) summary.first_failed_seed = seed;
            }
        }
        return .{ .complete = summary };
    }
};

const testing = std.testing;

test "Rng xoshiro reference sequence and seed replay" {
    var rng = Rng.init(0);
    var replay = Rng.init(0);
    var other = Rng.init(1);
    for ([_]u64{ 0x53175d61490b23df, 0x61da6f3dc380d507, 0x5c0fdf91ec9a7bfc }) |expected| {
        try testing.expectEqual(expected, rng.next());
        try testing.expectEqual(expected, replay.next());
        try testing.expect(expected != other.next());
    }
}

test "Rng integer range includes endpoints and supports full width and singleton ranges" {
    var rng = Rng.init(default_seed);
    var replay = rng;
    try testing.expectEqual(@as(i8, -9), rng.intRange(i8, -9, -9));
    try testing.expectEqual(replay.next(), rng.intRange(u64, 0, std.math.maxInt(u64)));
    try testing.expectEqual(replay.intRange(i64, std.math.minInt(i64), std.math.maxInt(i64)), rng.intRange(i64, std.math.minInt(i64), std.math.maxInt(i64)));
    var seen: [5]bool = @splat(false);
    for (0..256) |_| {
        const value = rng.intRange(i32, -2, 2);
        try testing.expect(value >= -2 and value <= 2);
        seen[@intCast(value + 2)] = true;
    }
    try testing.expect(std.mem.allEqual(bool, &seen, true));
}

test "Rng weighted choices skip zero weights and accept large totals" {
    var rng = Rng.init(default_seed);
    const big = std.math.maxInt(u64);
    var counts: [4]usize = @splat(0);
    for (0..1024) |_| {
        const index = rng.weightedChoice(&.{ 0, big / 8, 0, big });
        counts[index] += 1;
    }
    try testing.expectEqual(0, counts[0]);
    try testing.expectEqual(0, counts[2]);
    try testing.expect(counts[1] > 0);
    try testing.expect(counts[1] < counts[3]);
    try testing.expectEqual(2, rng.weightedChoice(&.{ 0, 0, 99, 0 }));
}

test "Rng chance endpoints and empty identifiers do not consume randomness" {
    var rng = Rng.init(default_seed);
    var replay = rng;
    try testing.expect(!rng.boolChance(0));
    try testing.expect(rng.boolChance(1));
    rng.fillIdentifier(&.{});
    try testing.expectEqual(replay.next(), rng.next());

    var seen = [2]bool{ false, false };
    for (0..64) |_| {
        const decision = rng.boolChance(0.5);
        try testing.expectEqual(replay.boolChance(0.5), decision);
        seen[@intFromBool(decision)] = true;
    }
    try testing.expect(std.mem.allEqual(bool, &seen, true));

    var name: [32]u8 = undefined;
    var again: [32]u8 = undefined;
    rng.fillIdentifier(&name);
    replay.fillIdentifier(&again);
    try testing.expectEqualSlices(u8, &name, &again);
    try testing.expect(std.ascii.isAlphabetic(name[0]) or name[0] == '_');
    for (name[1..]) |c| try testing.expect(std.ascii.isAlphanumeric(c) or c == '_');
}

test "VirtualClock advances and sleeps without overflowing or going backward" {
    var clock: VirtualClock = .{};
    try testing.expectEqual(0, clock.now());
    try clock.advance(10);
    try clock.sleep(32);
    try clock.sleep(0);
    try testing.expectEqual(42, clock.now());
    const max = std.math.maxInt(u64);
    try clock.advance(max - 42);
    try testing.expectError(error.Overflow, clock.sleep(1));
    try testing.expectEqual(max, clock.now());
}

test "FaultInjector zero-rate and single-kind profiles update exact counts" {
    var disabled = FaultInjector.init(0, .{ .weights = .initFill(0) });
    var forced = FaultInjector.init(0, .{ .chance = 1, .weights = .initDefault(0, .{ .partial_write = 1 }) });
    for (0..16) |_| {
        try testing.expectEqual(null, disabled.inject());
        try testing.expectEqual(FaultKind.partial_write, forced.inject().?);
    }
    try testing.expectEqual(16, disabled.counts.attempts);
    try testing.expectEqual(0, disabled.counts.injected);
    try testing.expectEqual(16, forced.counts.attempts);
    try testing.expectEqual(16, forced.counts.injected);
    for (std.enums.values(FaultKind)) |kind| {
        try testing.expectEqual(@as(u64, if (kind == .partial_write) 16 else 0), forced.counts.by_kind.get(kind));
        try testing.expectEqual(0, disabled.counts.by_kind.get(kind));
    }
}

test "FaultInjector reset replays mixed decisions and tracks all kinds" {
    var injector = FaultInjector.init(0, .{ .chance = 0.6 });
    var decisions: [256]?FaultKind = undefined;
    var actual_by_kind: FaultProfile.Weights = .initFill(0);
    var actual_injected: u64 = 0;
    for (&decisions) |*decision| {
        decision.* = injector.inject();
        if (decision.*) |kind| {
            actual_injected += 1;
            actual_by_kind.getPtr(kind).* += 1;
        }
    }
    try testing.expect(actual_injected > 0 and actual_injected < decisions.len);
    for (actual_by_kind.values) |count| try testing.expect(count > 0);
    const expected = injector.counts;
    try testing.expectEqual(decisions.len, expected.attempts);
    try testing.expectEqual(actual_injected, expected.injected);
    try testing.expectEqual(actual_by_kind.values, expected.by_kind.values);

    injector.reset(0);
    try testing.expectEqual(@as(FaultInjector.Counts, .{}), injector.counts);
    for (decisions) |decision| try testing.expectEqual(decision, injector.inject());
    try testing.expectEqual(expected, injector.counts);
}

test "OpHistory retains recent records in chronological order through wraps" {
    var slots: [3]OpHistory.Entry = undefined;
    var history = OpHistory.init(&slots);
    try testing.expectEqual(0, history.len);
    history.record(10, "open", null);
    try testing.expectEqual(1, history.len);
    try testing.expectEqual(0, history.at(0).sequence);
    try testing.expectEqualStrings("open", history.at(0).name);
    for (0..6) |_| history.record(20, "write", .partial_write);
    history.record(30, "close", null);
    try testing.expectEqual(3, history.len);
    try testing.expectEqual(8, history.total);
    try testing.expectEqual(5, history.discarded());
    for (0..history.len) |i| try testing.expectEqual(5 + i, history.at(i).sequence);
    try testing.expectEqual(FaultKind.partial_write, history.at(0).fault.?);
    try testing.expectEqual(20, history.at(1).time_ns);
    try testing.expectEqualStrings("close", history.at(2).name);
    try testing.expectEqual(null, history.at(2).fault);
}

test "OpHistory supports zero and single entry capacities" {
    var empty = OpHistory.init(&.{});
    empty.record(0, "read", null);
    try testing.expectEqual(0, empty.len);
    try testing.expectEqual(1, empty.discarded());

    var one: [1]OpHistory.Entry = undefined;
    var history = OpHistory.init(&one);
    history.record(0, "read", null);
    history.record(0, "write", null);
    try testing.expectEqual(1, history.len);
    try testing.expectEqual(1, history.discarded());
    try testing.expectEqualStrings("write", history.at(0).name);
}

test "Shrinker reduces via subsets and complements while preserving index order" {
    const gpa = testing.allocator;
    const predicate = struct {
        fn fails(wanted: []const usize, indices: []const usize) !bool {
            var found: usize = 0;
            for (indices) |index| {
                if (index == wanted[found]) found += 1;
                if (found == wanted.len) return true;
            }
            return false;
        }
    }.fails;
    const initial = [_]usize{ 30, 8, 4, 20, 7, 42, 3, 5, 23 };
    for ([_][]const usize{ &.{8}, &.{ 30, 8, 4, 5, 23 }, &.{ 42, 3 }, &initial }) |wanted| {
        const reduced = try Shrinker.minimize(gpa, &initial, wanted, predicate);
        defer gpa.free(reduced);
        try testing.expectEqualSlices(usize, wanted, reduced);
    }
}

test "Shrinker yields a 1-minimal failure for non-monotone predicates" {
    const predicate = struct {
        fn fails(failing_masks: u8, indices: []const usize) !bool {
            var mask: u3 = 0;
            for (indices) |i| mask |= @as(u3, 1) << @as(u2, @intCast(i));
            return failing_masks & (@as(u8, 1) << mask) != 0;
        }
    }.fails;
    // Exhaust every possible failure relation on the subsets of {0, 1, 2}
    // that considers the initial input a failure.
    for (128..256) |bits| {
        const failing_masks: u8 = @intCast(bits);
        const reduced = try Shrinker.minimize(testing.allocator, &.{ 0, 1, 2 }, failing_masks, predicate);
        defer testing.allocator.free(reduced);
        try testing.expect(try predicate(failing_masks, reduced));
        for (0..reduced.len) |i| {
            var tmp: [3]usize = undefined;
            @memcpy(tmp[0..i], reduced[0..i]);
            @memcpy(tmp[i .. reduced.len - 1], reduced[i + 1 ..]);
            try testing.expect(!try predicate(failing_masks, tmp[0 .. reduced.len - 1]));
        }
    }
}

test "Shrinker handles empty sequences, non-failures, and callback errors" {
    const gpa = testing.allocator;
    const constant = struct {
        fn fails(result: bool, _: []const usize) !bool {
            return result;
        }
    }.fails;
    try testing.expectError(error.NotFailing, Shrinker.minimize(gpa, &.{7}, false, constant));
    try testing.expectError(error.NotFailing, Shrinker.minimize(gpa, &.{}, false, constant));
    for ([_][]const usize{ &.{}, &.{7} }) |initial| {
        const reduced = try Shrinker.minimize(gpa, initial, true, constant);
        defer gpa.free(reduced);
        try testing.expectEqual(0, reduced.len);
    }

    const callback = struct {
        fn fails(_: void, indices: []const usize) !bool {
            if (indices.len == 1) return error.ScenarioError;
            return indices.len != 0;
        }
    }.fails;
    try testing.expectError(error.ScenarioError, Shrinker.minimize(gpa, &.{ 1, 9 }, {}, callback));
}

test "CoverageTracker owns names and reports absent and insufficient hits" {
    var coverage: CoverageTracker = .{};
    defer coverage.deinit(testing.allocator);
    const required = [_]CoverageTracker.Requirement{ .{ .name = "read", .minimum = 2 }, .{ .name = "write" } };
    var name = "read".*;
    try coverage.record(testing.allocator, &name);
    name[0] = 'b';
    const first = coverage.firstMiss(&required).?;
    try testing.expectEqualStrings("read", first.requirement.name);
    try testing.expectEqual(1, first.actual);
    try testing.expectEqual(0, coverage.count(&name));

    try coverage.record(testing.allocator, "read");
    const second = coverage.firstMiss(&required).?;
    try testing.expectEqualStrings("write", second.requirement.name);
    try testing.expectEqual(0, second.actual);
    try coverage.record(testing.allocator, "write");
    try testing.expectEqual(null, coverage.firstMiss(&required));
}

test "SweepRunner replays seeded scenarios and distinguishes stable failures" {
    const Scenario = struct {
        order: [9]u64 = undefined,
        calls: usize = 0,

        fn run(self: *@This(), scratch: Allocator, seed: u64) !SweepRunner.Observation {
            self.order[self.calls] = seed;
            self.calls += 1;
            var rng = Rng.init(seed);
            var faults = FaultInjector.init(seed, .{ .chance = 0.5 });
            var clock: VirtualClock = .{};
            var slots: [4]OpHistory.Entry = undefined;
            var history = OpHistory.init(&slots);
            var coverage: CoverageTracker = .{};
            defer coverage.deinit(scratch);
            const trace = try scratch.alloc(u8, 32 * 3);
            for (0..32) |i| {
                const duration = rng.intRange(u8, 1, 10);
                const op = rng.intRange(u8, 0, 1);
                const name: []const u8 = if (op == 0) "read" else "write";
                const fault = faults.inject();
                try clock.sleep(duration);
                history.record(clock.now(), name, fault);
                try coverage.record(scratch, name);
                trace[i * 3 ..][0..3].* = .{ duration, op, if (fault) |kind| 1 + @as(u8, @backingInt(kind)) else 0 };
            }
            try testing.expectEqual(clock.now(), history.at(history.len - 1).time_ns);
            try testing.expectEqual(28, history.discarded());
            try testing.expectEqual(32, faults.counts.attempts);
            try testing.expectEqual(null, coverage.firstMiss(&.{ .{ .name = "read" }, .{ .name = "write" } }));
            return .{ .passed = seed != 42, .trace = trace };
        }
    };
    var scenario: Scenario = .{};
    const runner: SweepRunner = .{ .repetitions = 3 };
    const result = try runner.run(testing.allocator, &.{ 1, 42, 0 }, &scenario, Scenario.run);
    try testing.expectEqual(@as(SweepRunner.Summary, .{ .seeds_checked = 3, .failed_seeds = 1, .first_failed_seed = 42 }), result.complete);
    try testing.expectEqualSlices(u64, &.{ 1, 1, 1, 42, 42, 42, 0, 0, 0 }, &scenario.order);
}

test "SweepRunner reports the exact divergent seed, repetition, and trace offset" {
    const Scenario = struct {
        trace: [3]u8 = .{ 5, 6, 7 },
        calls: usize = 0,
        truncate: bool,

        fn run(self: *@This(), _: Allocator, seed: u64) !SweepRunner.Observation {
            self.calls += 1;
            const last_replay = seed == 11 and self.calls == 6;
            if (last_replay and self.truncate) return .{ .passed = true, .trace = self.trace[0..2] };
            if (last_replay) self.trace[1] = 9;
            return .{ .passed = true, .trace = &self.trace };
        }
    };
    const runner: SweepRunner = .{ .repetitions = 3 };
    for ([_]bool{ false, true }) |truncate| {
        var scenario: Scenario = .{ .truncate = truncate };
        const result = try runner.run(testing.allocator, &.{ 10, 11, 12 }, &scenario, Scenario.run);
        try testing.expectEqual(6, scenario.calls);
        try testing.expectEqual(11, result.mismatch.seed);
        try testing.expectEqual(1, result.mismatch.seed_index);
        try testing.expectEqual(2, result.mismatch.repetition);
        try testing.expectEqual(@as(usize, if (truncate) 2 else 1), result.mismatch.reason.trace_offset);
    }
}

test "SweepRunner reports changed verdict and propagates callback errors" {
    const scenario = struct {
        fn run(calls: *usize, scratch: Allocator, seed: u64) !SweepRunner.Observation {
            calls.* += 1;
            const trace = try scratch.dupe(u8, "unchanged");
            if (seed == 0 and calls.* == 2) return error.ScenarioError;
            return .{ .passed = calls.* == 1, .trace = trace };
        }
    }.run;
    const runner: SweepRunner = .{};
    var calls: usize = 0;
    try testing.expectError(error.NoSeeds, runner.run(testing.allocator, &.{}, &calls, scenario));
    try testing.expectError(error.NotEnoughRepetitions, (SweepRunner{ .repetitions = 1 }).run(testing.allocator, &.{1}, &calls, scenario));
    try testing.expectEqual(0, calls);
    const result = try runner.run(testing.allocator, &.{1}, &calls, scenario);
    try testing.expect(result.mismatch.reason.verdict.baseline_passed);
    try testing.expect(!result.mismatch.reason.verdict.replay_passed);
    calls = 0;
    try testing.expectError(error.ScenarioError, runner.run(testing.allocator, &.{0}, &calls, scenario));
}

test "allocating simulation helpers release storage on every allocation failure" {
    const test_impl = struct {
        fn fails(_: void, indices: []const usize) !bool {
            return std.mem.findScalar(usize, indices, 13) != null;
        }

        fn scenario(_: void, scratch: Allocator, _: u64) !SweepRunner.Observation {
            return .{ .passed = true, .trace = try scratch.dupe(u8, "stable trace") };
        }

        fn run(gpa: Allocator) !void {
            var coverage: CoverageTracker = .{};
            defer coverage.deinit(gpa);
            try coverage.record(gpa, "event");

            const result = try Shrinker.minimize(gpa, &.{ 12, 13, 14 }, {}, fails);
            defer gpa.free(result);
            try testing.expectEqualSlices(usize, &.{13}, result);

            const runner: SweepRunner = .{};
            const sweep = try runner.run(gpa, &.{ 1, 2 }, {}, scenario);
            try testing.expectEqual(2, sweep.complete.seeds_checked);
        }
    }.run;
    try testing.checkAllAllocationFailures(testing.allocator, test_impl, .{});
}
