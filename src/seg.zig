//! JIDX v2 term segments. All segment integers are little-endian; the CRC32
//! covers every byte except its own field. Terms are arbitrary byte strings.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const assert = std.debug.assert;

pub const magic = [4]u8{ 'J', 'I', 'D', 'X' };
pub const format_version: u16 = 2;
pub const header_size: usize = 12;
pub const footer_size: usize = 20;
pub const offset_table_entry_size: usize = 4;
pub const term_entry_overhead: usize = 14;
pub const max_term_length: usize = std.math.maxInt(u16);
pub const max_segment_bytes: usize = 1024 * 1024 * 1024;
pub const max_segment_terms: usize = 4 * 1024 * 1024;
pub const max_decoded_postings: usize = 32 * 1024 * 1024;

pub const Posting = struct {
    file_id: u32,
    line: u32,

    pub fn order(a: Posting, b: Posting) std.math.Order {
        return if (a.file_id == b.file_id) std.math.order(a.line, b.line) else std.math.order(a.file_id, b.file_id);
    }

    fn lessThan(_: void, a: Posting, b: Posting) bool {
        return a.order(b) == .lt;
    }
};

pub const TermEntry = struct {
    term: []const u8,
    postings: []const Posting,

    fn lessThan(_: void, a: TermEntry, b: TermEntry) bool {
        return std.mem.order(u8, a.term, b.term) == .lt;
    }
};

pub const SegmentHeader = struct {
    magic: [4]u8,
    version: u16,
    term_count: u32,
    flags: u16,
};

pub const SegmentFooter = struct {
    term_dict_offset: u64,
    offset_table_offset: u64,
    checksum: u32,
};

fn intSize(comptime T: type) usize {
    return @bitSizeOf(T) / 8;
}

fn readInt(comptime T: type, bytes: []const u8, pos: usize) T {
    assert(pos <= bytes.len and intSize(T) <= bytes.len - pos);
    return std.mem.readInt(T, bytes[pos..][0..comptime intSize(T)], .little);
}

fn writeInt(comptime T: type, bytes: []u8, pos: usize, value: T) void {
    assert(pos <= bytes.len and intSize(T) <= bytes.len - pos);
    std.mem.writeInt(T, bytes[pos..][0..comptime intSize(T)], value, .little);
}

fn appendInt(comptime T: type, out: *std.ArrayList(u8), value: T) void {
    var bytes: [intSize(T)]u8 = undefined;
    writeInt(T, &bytes, 0, value);
    out.appendSliceAssumeCapacity(&bytes);
}

pub fn crc32Ieee(bytes: []const u8) u32 {
    return std.hash.Crc32.hash(bytes);
}

fn postingsSorted(postings: []const Posting) bool {
    if (postings.len < 2) return true;
    for (postings[0 .. postings.len - 1], postings[1..]) |a, b| {
        if (a.order(b) == .gt) return false;
    }
    return true;
}

pub fn sortPostings(postings: []Posting) void {
    std.mem.sortUnstable(Posting, postings, {}, Posting.lessThan);
    assert(postingsSorted(postings));
}

fn sortDedupPostings(postings: []Posting) []Posting {
    sortPostings(postings);
    var n: usize = 0;
    for (postings) |p| {
        if (n != 0 and postings[n - 1].order(p) == .eq) continue;
        postings[n] = p;
        n += 1;
    }
    assert(n <= postings.len);
    return postings[0..n];
}

/// Inputs need not be sorted. Caller owns the returned sorted, unique slice.
pub fn mergeDedupPostings(gpa: Allocator, lists: []const []const Posting) ![]Posting {
    var total: usize = 0;
    for (lists) |list| {
        if (list.len > max_decoded_postings - total) return error.TooManyPostings;
        total += list.len;
    }
    var merged = try std.ArrayList(Posting).initCapacity(gpa, total);
    errdefer merged.deinit(gpa);
    for (lists) |list| merged.appendSliceAssumeCapacity(list);
    assert(merged.items.len == total);
    merged.shrinkRetainingCapacity(sortDedupPostings(merged.items).len);
    return merged.toOwnedSlice(gpa);
}

fn appendVarint(out: *std.ArrayList(u8), value: u32) void {
    var rest = value;
    while (rest >= 0x80) : (rest >>= 7) out.appendAssumeCapacity(@as(u8, @truncate(rest)) | 0x80);
    out.appendAssumeCapacity(@intCast(rest));
}

fn varintLength(value: u32) usize {
    const bits = 32 - @as(usize, @clz(value | 1));
    return (bits + 6) / 7;
}

fn postingDeltas(previous: Posting, current: Posting) Posting {
    assert(previous.order(current) != .gt);
    return .{
        .file_id = current.file_id - previous.file_id,
        .line = if (current.file_id == previous.file_id) current.line - previous.line else current.line,
    };
}

fn encodedLength(postings: []const Posting, limit: usize) !usize {
    if (postings.len > max_decoded_postings) return error.TooManyPostings;
    var previous: Posting = .{ .file_id = 0, .line = 0 };
    var length: usize = 0;
    for (postings) |p| {
        if (previous.order(p) == .gt) return error.UnsortedPostings;
        const deltas = postingDeltas(previous, p);
        const n = varintLength(deltas.file_id) + varintLength(deltas.line);
        if (n > limit - length) return error.SegmentTooLarge;
        length += n;
        previous = p;
    }
    assert(length <= limit);
    return length;
}

fn appendEncoded(out: *std.ArrayList(u8), postings: []const Posting, length: usize) void {
    const start = out.items.len;
    assert(length <= out.capacity - start);
    var previous: Posting = .{ .file_id = 0, .line = 0 };
    for (postings) |p| {
        const deltas = postingDeltas(previous, p);
        appendVarint(out, deltas.file_id);
        appendVarint(out, deltas.line);
        previous = p;
    }
    assert(out.items.len == start + length);
}

/// Encode lexicographically sorted postings (duplicates are allowed). Caller owns the bytes.
pub fn encodeDeltaPostings(gpa: Allocator, postings: []const Posting) ![]u8 {
    const length = try encodedLength(postings, max_segment_bytes);
    var bytes = try std.ArrayList(u8).initCapacity(gpa, length);
    errdefer bytes.deinit(gpa);
    appendEncoded(&bytes, postings, length);
    return bytes.toOwnedSlice(gpa);
}

const PostingDecoder = struct {
    bytes: []const u8,
    pos: usize = 0,
    previous: Posting = .{ .file_id = 0, .line = 0 },

    fn readVarint(self: *PostingDecoder) error{InvalidPostingStream}!u32 {
        // The reference reader accepts non-minimal uint64 varints, but both
        // deltas must fit in uint32. Check the tenth byte before shifting.
        var value: u64 = 0;
        for (0..10) |index| {
            if (self.pos == self.bytes.len) return error.InvalidPostingStream;
            const byte = self.bytes[self.pos];
            self.pos += 1;
            if (index == 9 and byte > 1) return error.InvalidPostingStream;
            value |= @as(u64, byte & 0x7f) << @as(u6, @intCast(index * 7));
            if (byte & 0x80 == 0) return std.math.cast(u32, value) orelse error.InvalidPostingStream;
        }
        unreachable; // A valid tenth byte must terminate the varint.
    }

    fn next(self: *PostingDecoder) error{InvalidPostingStream}!?Posting {
        assert(self.pos <= self.bytes.len);
        if (self.pos == self.bytes.len) return null;
        const file_delta = try self.readVarint();
        const line_delta = try self.readVarint();
        const file = @addWithOverflow(self.previous.file_id, file_delta);
        if (file[1] != 0) return error.InvalidPostingStream;
        const line = @addWithOverflow(if (file_delta == 0) self.previous.line else 0, line_delta);
        if (line[1] != 0) return error.InvalidPostingStream;
        const posting: Posting = .{ .file_id = file[0], .line = line[0] };
        assert(self.previous.order(posting) != .gt);
        self.previous = posting;
        return posting;
    }
};

fn countPostings(bytes: []const u8, limit: usize) !usize {
    assert(limit <= max_decoded_postings);
    var decoder: PostingDecoder = .{ .bytes = bytes };
    var count: usize = 0;
    while (try decoder.next()) |_| {
        if (count == limit) return error.TooManyPostings;
        count += 1;
    }
    assert(decoder.pos == bytes.len and count <= bytes.len / 2);
    return count;
}

/// Decode a complete stream; malformed streams never return partial results.
/// Caller owns the returned slice.
pub fn decodeDeltaPostings(gpa: Allocator, bytes: []const u8) ![]Posting {
    if (bytes.len > max_segment_bytes) return error.SegmentTooLarge;
    const out = try gpa.alloc(Posting, try countPostings(bytes, max_decoded_postings));
    var decoder: PostingDecoder = .{ .bytes = bytes };
    for (out) |*p| p.* = (decoder.next() catch unreachable).?;
    assert(decoder.pos == bytes.len);
    return out;
}

pub const SegmentWriter = struct {
    const Metadata = struct { posting_offset: u64, posting_len: u32 };

    /// Build a canonical v2 segment without mutating caller data. The caller
    /// owns the bytes. Duplicate terms are rejected (invalid in a v2 dictionary).
    pub fn build(gpa: Allocator, entries: []const TermEntry) ![]u8 {
        if (entries.len > max_segment_terms) return error.TooManyTerms;
        var trailing_size: usize = footer_size + entries.len * offset_table_entry_size;
        var total_postings: usize = 0;
        for (entries) |entry| {
            if (entry.term.len > max_term_length) return error.TermTooLong;
            const entry_size = term_entry_overhead + entry.term.len;
            if (entry_size > max_segment_bytes - header_size - trailing_size) return error.SegmentTooLarge;
            trailing_size += entry_size;
            if (entry.postings.len > max_decoded_postings - total_postings) return error.TooManyPostings;
            total_postings += entry.postings.len;
        }

        const sorted = try gpa.dupe(TermEntry, entries);
        defer gpa.free(sorted);
        std.mem.sortUnstable(TermEntry, sorted, {}, TermEntry.lessThan);
        if (sorted.len != 0) {
            for (sorted[0 .. sorted.len - 1], sorted[1..]) |a, b| {
                if (std.mem.eql(u8, a.term, b.term)) return error.DuplicateTerm;
            }
        }

        var bytes = try std.ArrayList(u8).initCapacity(gpa, header_size);
        errdefer bytes.deinit(gpa);
        bytes.appendSliceAssumeCapacity(&magic);
        appendInt(u16, &bytes, format_version);
        appendInt(u32, &bytes, @intCast(sorted.len));
        appendInt(u16, &bytes, 0); // flags
        assert(bytes.items.len == header_size);

        const metadata = try gpa.alloc(Metadata, sorted.len);
        defer gpa.free(metadata);
        var scratch: std.ArrayList(Posting) = .empty;
        defer scratch.deinit(gpa);
        for (sorted, metadata) |entry, *meta| {
            const postings: []const Posting = if (postingsSorted(entry.postings)) entry.postings else blk: {
                scratch.clearRetainingCapacity();
                try scratch.appendSlice(gpa, entry.postings);
                sortPostings(scratch.items);
                break :blk scratch.items;
            };
            const start = bytes.items.len;
            const length = try encodedLength(postings, max_segment_bytes - trailing_size - start);
            try bytes.ensureUnusedCapacity(gpa, length);
            appendEncoded(&bytes, postings, length);
            meta.* = .{ .posting_offset = start, .posting_len = @intCast(length) };
        }

        const dict_start = bytes.items.len;
        try bytes.ensureUnusedCapacity(gpa, trailing_size);
        for (sorted, metadata) |entry, meta| {
            appendInt(u16, &bytes, @intCast(entry.term.len));
            bytes.appendSliceAssumeCapacity(entry.term);
            appendInt(u64, &bytes, meta.posting_offset);
            appendInt(u32, &bytes, meta.posting_len);
        }

        const table_start = bytes.items.len;
        var relative: u32 = 0;
        for (sorted) |entry| {
            appendInt(u32, &bytes, relative);
            relative += @intCast(term_entry_overhead + entry.term.len);
        }
        assert(dict_start + relative == table_start);
        appendInt(u64, &bytes, dict_start);
        appendInt(u64, &bytes, table_start);
        appendInt(u32, &bytes, crc32Ieee(bytes.items));
        assert(bytes.items.len == dict_start + trailing_size);
        assert(bytes.items.len >= header_size + footer_size and bytes.items.len <= max_segment_bytes);
        return bytes.toOwnedSlice(gpa);
    }

    pub fn write(gpa: Allocator, io: Io, dir: Io.Dir, path: []const u8, entries: []const TermEntry) !void {
        const bytes = try build(gpa, entries);
        defer gpa.free(bytes);
        try atomicWrite(io, dir, path, bytes, true);
    }

    /// Writes `<first 16 lowercase SHA-256 hex digits>.seg` to dir and
    /// returns an allocated basename. An existing hashed file is reused.
    pub fn writeHashed(gpa: Allocator, io: Io, dir: Io.Dir, entries: []const TermEntry) ![]u8 {
        const bytes = try build(gpa, entries);
        defer gpa.free(bytes);
        const name = try gpa.dupe(u8, &hashedName(bytes));
        errdefer gpa.free(name);
        try atomicWrite(io, dir, name, bytes, false);
        return name;
    }
};

fn atomicWrite(io: Io, dir: Io.Dir, path: []const u8, bytes: []const u8, replace: bool) !void {
    if (path.len == 0) return error.InvalidPath;
    if (!replace) {
        if (dir.access(io, path, .{})) |_| return else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
    }
    var file = try dir.createFileAtomic(io, path, .{ .replace = replace });
    defer file.deinit(io);
    try file.file.writePositionalAll(io, bytes, 0);
    try file.file.sync(io);
    if (replace) {
        try file.replace(io);
    } else {
        file.link(io) catch |err| switch (err) {
            error.PathAlreadyExists => {}, // A concurrent writer published the same name.
            else => return err,
        };
    }
}

fn hashedName(bytes: []const u8) [20]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return std.fmt.bytesToHex(digest[0..8].*, .lower) ++ ".seg".*;
}

pub const SegmentReader = struct {
    bytes: []const u8,
    header: SegmentHeader,
    footer: SegmentFooter,
    owner: ?Allocator = null,

    const Entry = struct {
        term: []const u8,
        posting_offset: usize,
        posting_len: usize,
        start: usize,
        end: usize,
    };

    /// Validate a borrowed byte view with no allocation. Bytes must remain
    /// alive and immutable throughout the reader's lifetime.
    pub fn init(bytes: []const u8) !SegmentReader {
        if (bytes.len < header_size + footer_size) return error.TruncatedSegment;
        if (bytes.len > max_segment_bytes) return error.SegmentTooLarge;
        if (!std.mem.eql(u8, bytes[0..4], &magic)) return error.InvalidMagic;
        const header: SegmentHeader = .{
            .magic = bytes[0..4].*,
            .version = readInt(u16, bytes, 4),
            .term_count = readInt(u32, bytes, 6),
            .flags = readInt(u16, bytes, 10),
        };
        if (header.version != format_version) return error.UnsupportedVersion;
        if (header.term_count > max_segment_terms) return error.TooManyTerms;
        const footer_start = bytes.len - footer_size;
        const footer: SegmentFooter = .{
            .term_dict_offset = readInt(u64, bytes, footer_start),
            .offset_table_offset = readInt(u64, bytes, footer_start + 8),
            .checksum = readInt(u32, bytes, footer_start + 16),
        };
        if (crc32Ieee(bytes[0 .. bytes.len - 4]) != footer.checksum) return error.ChecksumMismatch;
        if (footer.term_dict_offset < header_size or footer.term_dict_offset > footer.offset_table_offset or
            footer.offset_table_offset > footer_start) return error.InvalidLayout;
        const table: usize = @intCast(footer.offset_table_offset);
        const dict: usize = @intCast(footer.term_dict_offset);
        if (footer_start - table != @as(usize, header.term_count) * offset_table_entry_size) return error.InvalidLayout;
        if (header.term_count > (table - dict) / term_entry_overhead) return error.InvalidLayout;

        const reader: SegmentReader = .{ .bytes = bytes, .header = header, .footer = footer };
        var previous: ?[]const u8 = null;
        var expected_entry = dict;
        var expected_posting: usize = header_size;
        var count: usize = 0;
        for (0..header.term_count) |index| {
            const entry = try reader.readEntry(index);
            if (entry.start != expected_entry or entry.posting_offset != expected_posting) return error.InvalidLayout;
            if (previous) |term| {
                if (std.mem.order(u8, term, entry.term) != .lt) return error.InvalidLayout;
            }
            count += try countPostings(reader.postingBytes(entry), max_decoded_postings - count);
            previous = entry.term;
            expected_entry = entry.end;
            expected_posting += entry.posting_len;
        }
        if (expected_entry != table or expected_posting != dict) return error.InvalidLayout;
        assert(count <= max_decoded_postings);
        return reader;
    }

    /// Load a file into owned memory using bounded I/O, then validate it.
    pub fn open(gpa: Allocator, io: Io, dir: Io.Dir, path: []const u8) !SegmentReader {
        const bytes = dir.readFileAlloc(io, path, gpa, .limited(max_segment_bytes + 1)) catch |err| switch (err) {
            error.StreamTooLong => return error.SegmentTooLarge,
            else => return err,
        };
        errdefer gpa.free(bytes);
        var reader = try init(bytes);
        reader.owner = gpa;
        return reader;
    }

    pub fn deinit(self: *SegmentReader) void {
        if (self.owner) |gpa| gpa.free(self.bytes);
        self.* = undefined;
    }

    fn readEntry(self: SegmentReader, index: usize) error{InvalidLayout}!Entry {
        assert(index < self.header.term_count);
        const table: usize = @intCast(self.footer.offset_table_offset);
        const dict: usize = @intCast(self.footer.term_dict_offset);
        const relative = readInt(u32, self.bytes, table + index * offset_table_entry_size);
        if (relative > table - dict - term_entry_overhead) return error.InvalidLayout;
        const start = dict + relative;
        const length = readInt(u16, self.bytes, start);
        if (length > table - start - term_entry_overhead) return error.InvalidLayout;
        const meta = start + 2 + length;
        const posting_offset = readInt(u64, self.bytes, meta);
        if (posting_offset < header_size or posting_offset > dict) return error.InvalidLayout;
        const posting_len = readInt(u32, self.bytes, meta + 8);
        if (posting_len > dict - posting_offset) return error.InvalidLayout;
        return .{
            .term = self.bytes[start + 2 .. meta],
            .posting_offset = @intCast(posting_offset),
            .posting_len = posting_len,
            .start = start,
            .end = meta + 12,
        };
    }

    fn postingBytes(self: SegmentReader, entry: Entry) []const u8 {
        assert(entry.posting_offset >= header_size);
        assert(entry.posting_offset + entry.posting_len <= self.footer.term_dict_offset);
        return self.bytes[entry.posting_offset..][0..entry.posting_len];
    }

    pub fn termCount(self: SegmentReader) usize {
        return self.header.term_count;
    }

    /// Borrow the term bytes. Index must be less than termCount().
    pub fn termAt(self: SegmentReader, index: usize) []const u8 {
        return (self.readEntry(index) catch unreachable).term;
    }

    /// Caller owns the list; its individual terms borrow the reader's bytes.
    pub fn allTerms(self: SegmentReader, gpa: Allocator) ![][]const u8 {
        const terms = try gpa.alloc([]const u8, self.termCount());
        for (terms, 0..) |*term, index| term.* = self.termAt(index);
        return terms;
    }

    fn find(self: SegmentReader, term: []const u8) ?Entry {
        var lo: usize = 0;
        var hi = self.termCount();
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const entry = self.readEntry(mid) catch unreachable;
            switch (std.mem.order(u8, entry.term, term)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return entry,
            }
        }
        return null;
    }

    /// Binary search over the on-disk offset table. Caller owns the returned
    /// postings; missing terms and empty posting lists both return an empty slice.
    pub fn lookup(self: SegmentReader, gpa: Allocator, term: []const u8) ![]Posting {
        const entry = self.find(term) orelse return gpa.alloc(Posting, 0);
        return decodeDeltaPostings(gpa, self.postingBytes(entry));
    }
};

pub const BloomFilter = struct {
    const bloom_magic = "JBLM";
    const bloom_version: u16 = 1;
    const bloom_header_size = 18;
    // The reference loader uses libjarvbase's default binary-file limit.
    const max_bloom_file_bytes = 512 * 1024 * 1024;

    gpa: Allocator,
    storage: []u8,
    bit_count: u64,
    hash_count: u32,

    pub fn init(gpa: Allocator, n: i32, false_positive_rate: f64) !BloomFilter {
        const items: f64 = @floatFromInt(@max(n, 1));
        const p = if (false_positive_rate > 0.0 and false_positive_rate < 1.0) false_positive_rate else 0.01;
        const ln2: f64 = 0.6931471805599453;
        const m = @ceil(-items * @log(p) / (ln2 * ln2));
        const k = @round((m / items) * ln2);
        const bit_count: u64 = @intFromFloat(@max(m, 1));
        const hash_count: u32 = @intFromFloat(@min(@max(k, 1), 64));
        const byte_count = std.math.cast(usize, (bit_count + 7) / 8) orelse return error.FilterTooLarge;
        const storage = try gpa.alloc(u8, byte_count + bloom_header_size);
        @memcpy(storage[0..4], bloom_magic);
        writeInt(u16, storage, 4, bloom_version);
        writeInt(u32, storage, 6, hash_count);
        writeInt(u64, storage, 10, bit_count);
        @memset(storage[bloom_header_size..], 0);
        return .{ .gpa = gpa, .storage = storage, .bit_count = bit_count, .hash_count = hash_count };
    }

    fn parse(gpa: Allocator, storage: []u8) !BloomFilter {
        if (storage.len < bloom_header_size) return error.TruncatedBloomFilter;
        if (!std.mem.eql(u8, storage[0..4], bloom_magic)) return error.InvalidMagic;
        if (readInt(u16, storage, 4) != bloom_version) return error.UnsupportedVersion;
        const hash_count = readInt(u32, storage, 6);
        const bit_count = readInt(u64, storage, 10);
        if (hash_count == 0 or hash_count > 64 or bit_count == 0 or bit_count > std.math.maxInt(u64) - 7)
            return error.InvalidBloomFilter;
        if ((bit_count + 7) / 8 != storage.len - bloom_header_size) return error.InvalidBloomFilter;
        return .{ .gpa = gpa, .storage = storage, .bit_count = bit_count, .hash_count = hash_count };
    }

    pub fn fromBytes(gpa: Allocator, data: []const u8) !BloomFilter {
        const storage = try gpa.dupe(u8, data);
        errdefer gpa.free(storage);
        return parse(gpa, storage);
    }

    /// Borrow the serialized JBLM bytes until deinit().
    pub fn bytes(self: BloomFilter) []const u8 {
        return self.storage;
    }

    pub fn load(gpa: Allocator, io: Io, dir: Io.Dir, path: []const u8) !BloomFilter {
        const storage = dir.readFileAlloc(io, path, gpa, .limited(max_bloom_file_bytes + 1)) catch |err| switch (err) {
            error.StreamTooLong => return error.FilterTooLarge,
            else => return err,
        };
        errdefer gpa.free(storage);
        return parse(gpa, storage);
    }

    pub fn save(self: BloomFilter, io: Io, dir: Io.Dir, path: []const u8) !void {
        try atomicWrite(io, dir, path, self.bytes(), true);
    }

    pub fn deinit(self: *BloomFilter) void {
        self.gpa.free(self.storage);
        self.* = undefined;
    }

    const Hashes = struct {
        h1: u64,
        h2: u64,

        fn init(term: []const u8) Hashes {
            var h1: u32 = 2166136261;
            var h2: u64 = 14695981039346656037;
            for (term) |byte| {
                h1 = (h1 ^ byte) *% 16777619;
                h2 = (h2 ^ byte) *% 1099511628211;
            }
            return .{ .h1 = h1, .h2 = h2 | 1 };
        }
    };

    const Address = struct { byte: usize, mask: u8 };

    fn address(self: BloomFilter, hashes: Hashes, i: u64) Address {
        assert(i < self.hash_count and self.hash_count <= 64 and self.bit_count > 0);
        const pos = (hashes.h1 +% (i *% hashes.h2)) % self.bit_count;
        const index = bloom_header_size + @as(usize, @intCast(pos / 8));
        assert(index < self.storage.len);
        return .{ .byte = index, .mask = @as(u8, 1) << @as(u3, @truncate(pos)) };
    }

    pub fn add(self: *BloomFilter, term: []const u8) void {
        const hashes = Hashes.init(term);
        for (0..self.hash_count) |i| {
            const loc = self.address(hashes, i);
            self.storage[loc.byte] |= loc.mask;
        }
        assert(self.mayContain(term));
    }

    pub fn mayContain(self: BloomFilter, term: []const u8) bool {
        const hashes = Hashes.init(term);
        for (0..self.hash_count) |i| {
            const loc = self.address(hashes, i);
            if (self.storage[loc.byte] & loc.mask == 0) return false;
        }
        return true;
    }
};

fn appendDecoded(gpa: Allocator, out: *std.ArrayList(Posting), bytes: []const u8) !void {
    assert(out.items.len <= max_decoded_postings);
    const count = try countPostings(bytes, max_decoded_postings - out.items.len);
    try out.ensureUnusedCapacity(gpa, count);
    var decoder: PostingDecoder = .{ .bytes = bytes };
    for (0..count) |_| out.appendAssumeCapacity((decoder.next() catch unreachable).?);
    assert(decoder.pos == bytes.len);
}

/// A namespace-indexed collection of immutable segments and pending postings.
/// Callers must synchronize access when mutating a set shared across threads.
pub const SegmentSet = struct {
    const Source = struct { path: []u8, reader: SegmentReader };
    const Buffer = std.StringArrayHashMapUnmanaged(std.ArrayList(Posting));
    const Namespace = struct {
        sources: std.ArrayList(Source) = .empty,
        pending: Buffer = .empty,
        pending_count: usize = 0,

        fn clearBuffer(self: *Namespace, gpa: Allocator) void {
            var it = self.pending.iterator();
            while (it.next()) |entry| {
                gpa.free(entry.key_ptr.*);
                entry.value_ptr.deinit(gpa);
            }
            self.pending.clearRetainingCapacity();
            self.pending_count = 0;
        }
    };

    gpa: Allocator,
    namespaces: std.StringHashMapUnmanaged(Namespace) = .empty,

    pub fn init(gpa: Allocator) SegmentSet {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *SegmentSet) void {
        var it = self.namespaces.iterator();
        while (it.next()) |entry| {
            const ns = entry.value_ptr;
            for (ns.sources.items) |*source| {
                source.reader.deinit();
                self.gpa.free(source.path);
            }
            ns.sources.deinit(self.gpa);
            ns.clearBuffer(self.gpa);
            ns.pending.deinit(self.gpa);
            self.gpa.free(entry.key_ptr.*);
        }
        self.namespaces.deinit(self.gpa);
        self.* = undefined;
    }

    fn getOrAddNamespace(self: *SegmentSet, name: []const u8) !*Namespace {
        const result = try self.namespaces.getOrPut(self.gpa, name);
        if (!result.found_existing) {
            result.key_ptr.* = self.gpa.dupe(u8, name) catch |err| {
                const removed = self.namespaces.remove(name);
                assert(removed);
                return err;
            };
            result.value_ptr.* = .{};
        }
        return result.value_ptr;
    }

    /// Transfer the reader to the set on success. If it borrows bytes, the
    /// caller still must keep them alive and immutable until removal/deinit.
    pub fn addSource(self: *SegmentSet, namespace: []const u8, path: []const u8, reader: SegmentReader) !void {
        const ns = try self.getOrAddNamespace(namespace);
        const owned_path = try self.gpa.dupe(u8, path);
        errdefer self.gpa.free(owned_path);
        try ns.sources.append(self.gpa, .{ .path = owned_path, .reader = reader });
    }

    pub fn addEntries(self: *SegmentSet, namespace: []const u8, path: []const u8, entries: []const TermEntry) !void {
        const bytes = try SegmentWriter.build(self.gpa, entries);
        errdefer self.gpa.free(bytes);
        var reader = SegmentReader.init(bytes) catch unreachable;
        reader.owner = self.gpa;
        try self.addSource(namespace, path, reader);
    }

    pub fn addFile(self: *SegmentSet, io: Io, dir: Io.Dir, namespace: []const u8, path: []const u8) !void {
        var reader = try SegmentReader.open(self.gpa, io, dir, path);
        errdefer reader.deinit();
        try self.addSource(namespace, path, reader);
    }

    /// Remove the first source with that path; never deletes the file.
    pub fn removeSource(self: *SegmentSet, namespace: []const u8, path: []const u8) !void {
        const ns = self.namespaces.getPtr(namespace) orelse return error.NotFound;
        for (ns.sources.items, 0..) |source, i| {
            if (!std.mem.eql(u8, path, source.path)) continue;
            var removed = ns.sources.orderedRemove(i);
            removed.reader.deinit();
            self.gpa.free(removed.path);
            return;
        }
        return error.NotFound;
    }

    pub fn addPosting(self: *SegmentSet, namespace: []const u8, term: []const u8, posting: Posting) !void {
        if (term.len > max_term_length) return error.TermTooLong;
        const ns = try self.getOrAddNamespace(namespace);
        if (ns.pending_count == max_decoded_postings) return error.TooManyPostings;
        if (ns.pending.getPtr(term)) |list| {
            try list.append(self.gpa, posting);
        } else {
            if (ns.pending.count() == max_segment_terms) return error.TooManyTerms;
            const owned_term = try self.gpa.dupe(u8, term);
            errdefer self.gpa.free(owned_term);
            var list = try std.ArrayList(Posting).initCapacity(self.gpa, 1);
            errdefer list.deinit(self.gpa);
            list.appendAssumeCapacity(posting);
            try ns.pending.putNoClobber(self.gpa, owned_term, list);
        }
        ns.pending_count += 1;
    }

    /// Remove matching pending postings only. Immutable sources are unaffected.
    pub fn removeBufferedFile(self: *SegmentSet, namespace: []const u8, file_id: u32) void {
        const ns = self.namespaces.getPtr(namespace) orelse return;
        var i: usize = 0;
        while (i < ns.pending.count()) {
            const list = &ns.pending.values()[i];
            var n: usize = 0;
            for (list.items) |p| {
                if (p.file_id == file_id) continue;
                list.items[n] = p;
                n += 1;
            }
            ns.pending_count -= list.items.len - n;
            list.shrinkRetainingCapacity(n);
            if (n == 0) {
                const key = ns.pending.keys()[i];
                list.deinit(self.gpa);
                ns.pending.swapRemoveAt(i);
                self.gpa.free(key);
            } else {
                i += 1;
            }
        }
    }

    /// Caller owns the results. Like the reference set, it deduplicates when
    /// combining multiple nonempty lists, but preserves duplicates in one list.
    pub fn lookup(self: *const SegmentSet, gpa: Allocator, namespace: []const u8, term: []const u8) ![]Posting {
        const ns = self.namespaces.getPtr(namespace) orelse return gpa.alloc(Posting, 0);
        var out: std.ArrayList(Posting) = .empty;
        errdefer out.deinit(gpa);
        var lists: usize = 0;
        for (ns.sources.items) |source| {
            const entry = source.reader.find(term) orelse continue;
            if (entry.posting_len == 0) continue;
            try appendDecoded(gpa, &out, source.reader.postingBytes(entry));
            lists += 1;
        }
        if (ns.pending.get(term)) |buffered| {
            assert(buffered.items.len != 0);
            if (buffered.items.len > max_decoded_postings - out.items.len) return error.TooManyPostings;
            try out.appendSlice(gpa, buffered.items);
            lists += 1;
            if (lists == 1) sortPostings(out.items);
        }
        if (lists > 1) out.shrinkRetainingCapacity(sortDedupPostings(out.items).len);
        return out.toOwnedSlice(gpa);
    }

    /// Publish and add a hashed segment, then clear the namespace buffer.
    /// A failed flush leaves pending data intact. Caller owns the basename.
    pub fn flushBuffer(self: *SegmentSet, io: Io, dir: Io.Dir, namespace: []const u8) ![]u8 {
        const ns = self.namespaces.getPtr(namespace) orelse return error.NotFound;
        if (ns.pending_count == 0) return error.NotFound;
        const entries = try self.gpa.alloc(TermEntry, ns.pending.count());
        defer self.gpa.free(entries);
        var it = ns.pending.iterator();
        for (entries) |*entry| {
            const item = it.next().?;
            entry.* = .{ .term = item.key_ptr.*, .postings = item.value_ptr.items };
        }
        assert(it.next() == null);
        const name = try SegmentWriter.writeHashed(self.gpa, io, dir, entries);
        errdefer self.gpa.free(name);
        // Preallocate source metadata before clearing the pending buffer.
        try ns.sources.ensureUnusedCapacity(self.gpa, 1);
        const path = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(path);
        const reader = try SegmentReader.open(self.gpa, io, dir, name);
        ns.sources.appendAssumeCapacity(.{ .path = path, .reader = reader });
        ns.clearBuffer(self.gpa);
        return name;
    }
};

const MergeCursor = struct {
    reader: *const SegmentReader,
    index: usize,
    entry: SegmentReader.Entry,

    fn order(_: void, a: MergeCursor, b: MergeCursor) std.math.Order {
        return std.mem.order(u8, a.entry.term, b.entry.term);
    }
};

/// Merge validated readers to a new segment. Postings are deduplicated and
/// postings for deleted file IDs are dropped; terms left empty are omitted.
/// The readers are borrowed and the caller owns the output bytes.
pub fn merge(gpa: Allocator, readers: []const SegmentReader, deleted_file_ids: []const u32) ![]u8 {
    if (readers.len == 0) return error.NoInputs;
    var deleted: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer deleted.deinit(gpa);
    for (deleted_file_ids) |id| try deleted.put(gpa, id, {});

    var queue: std.PriorityQueue(MergeCursor, void, MergeCursor.order) = .empty;
    defer queue.deinit(gpa);
    for (readers) |*reader| {
        if (reader.termCount() == 0) continue;
        try queue.push(gpa, .{ .reader = reader, .index = 0, .entry = reader.readEntry(0) catch unreachable });
    }

    var entries: std.ArrayList(TermEntry) = .empty;
    defer {
        for (entries.items) |entry| gpa.free(entry.postings);
        entries.deinit(gpa);
    }
    var postings: std.ArrayList(Posting) = .empty;
    defer postings.deinit(gpa);
    var total: usize = 0;
    while (queue.peek()) |head| {
        const term = head.entry.term;
        postings.clearRetainingCapacity();
        while (queue.peek()) |cursor| {
            if (!std.mem.eql(u8, cursor.entry.term, term)) break;
            _ = queue.pop().?;
            try appendDecoded(gpa, &postings, cursor.reader.postingBytes(cursor.entry));
            const next = cursor.index + 1;
            if (next < cursor.reader.termCount()) {
                const entry = cursor.reader.readEntry(next) catch unreachable;
                assert(std.mem.order(u8, term, entry.term) == .lt);
                try queue.push(gpa, .{ .reader = cursor.reader, .index = next, .entry = entry });
            }
        }
        const unique = sortDedupPostings(postings.items);
        var kept: usize = 0;
        for (unique) |p| {
            if (deleted.contains(p.file_id)) continue;
            unique[kept] = p;
            kept += 1;
        }
        if (kept == 0) continue;
        if (kept > max_decoded_postings - total) return error.TooManyPostings;
        if (entries.items.len == max_segment_terms) return error.TooManyTerms;
        const owned = try gpa.dupe(Posting, unique[0..kept]);
        errdefer gpa.free(owned);
        try entries.append(gpa, .{ .term = term, .postings = owned });
        total += kept;
    }
    assert(total <= max_decoded_postings);
    return SegmentWriter.build(gpa, entries.items);
}

fn mergeFileBytes(gpa: Allocator, io: Io, dir: Io.Dir, paths: []const []const u8, deleted_file_ids: []const u32) ![]u8 {
    if (paths.len == 0) return error.NoInputs;
    var readers = try std.ArrayList(SegmentReader).initCapacity(gpa, paths.len);
    defer {
        for (readers.items) |*reader| reader.deinit();
        readers.deinit(gpa);
    }
    for (paths) |path| readers.appendAssumeCapacity(try SegmentReader.open(gpa, io, dir, path));
    assert(readers.items.len == paths.len);
    return merge(gpa, readers.items, deleted_file_ids);
}

fn publishMerge(gpa: Allocator, io: Io, dir: Io.Dir, paths: []const []const u8, output: []const u8, bytes: []const u8) !void {
    if (output.len == 0) return error.InvalidPath;
    const normalized_output = try std.fs.path.resolveAlloc(gpa, &.{output});
    defer gpa.free(normalized_output);
    var retired: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer {
        var keys = retired.keyIterator();
        while (keys.next()) |key| gpa.free(key.*);
        retired.deinit(gpa);
    }
    for (paths) |path| {
        const normalized = try std.fs.path.resolveAlloc(gpa, &.{path});
        if (std.mem.eql(u8, normalized, normalized_output) or retired.contains(normalized)) {
            gpa.free(normalized);
            continue;
        }
        errdefer gpa.free(normalized);
        // Normalize only for comparison; unlink the actual input path.
        try retired.putNoClobber(gpa, normalized, path);
    }
    assert(retired.count() <= paths.len);
    try atomicWrite(io, dir, output, bytes, true);
    var values = retired.valueIterator();
    while (values.next()) |path| try dir.deleteFile(io, path.*);
}

/// File merge publishes atomically before retiring the inputs. A retirement
/// error can leave the published output and some inputs present. As in the
/// reference, output/input identity and repeats are compared lexically; don't
/// pass different aliases (e.g. symlinked directories) for the same path.
pub fn mergeSegments(gpa: Allocator, io: Io, dir: Io.Dir, paths: []const []const u8, output: []const u8, deleted_file_ids: []const u32) !void {
    const bytes = try mergeFileBytes(gpa, io, dir, paths, deleted_file_ids);
    defer gpa.free(bytes);
    try publishMerge(gpa, io, dir, paths, output, bytes);
}

/// Like mergeSegments, with a content-derived basename owned by the caller.
pub fn mergeSegmentsHashed(gpa: Allocator, io: Io, dir: Io.Dir, paths: []const []const u8, deleted_file_ids: []const u32) ![]u8 {
    const bytes = try mergeFileBytes(gpa, io, dir, paths, deleted_file_ids);
    defer gpa.free(bytes);
    const name = try gpa.dupe(u8, &hashedName(bytes));
    errdefer gpa.free(name);
    try publishMerge(gpa, io, dir, paths, name, bytes);
    return name;
}

// Golden bytes emitted by libjarvseg's build_segment_bytes and BloomFilter::save.
const reference_segment_hex = "4a49445802000400000000000000010700000080010303ffffffff0fffffffff0f" ++
    "00000c00000000000000020000000100610e000000000000000900000001007a17000000000000000a000000" ++
    "0100ff210000000000000000000000000000000e0000001d0000002c00000021000000000000005c000000000000008860456d";
const reference_bloom_hex = "4a424c4d0100060000003900000000000000c02034a824862000";
const reference_entries = [_]TermEntry{
    .{ .term = "z", .postings = &.{.{ .file_id = 0xffffffff, .line = 0xffffffff }} },
    .{ .term = "a", .postings = &.{
        .{ .file_id = 4, .line = 3 },
        .{ .file_id = 1, .line = 135 },
        .{ .file_id = 1, .line = 7 },
        .{ .file_id = 1, .line = 7 },
    } },
    .{ .term = "\xff", .postings = &.{} },
    .{ .term = "", .postings = &.{.{ .file_id = 0, .line = 0 }} },
};

fn expectPostings(expected: []const Posting, actual: []Posting) !void {
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualSlices(Posting, expected, actual);
}

test "CRC32 IEEE and byte-compatible delta encoding, including line reset" {
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(@as(u32, 0xcbf43926), crc32Ieee("123456789"));
    try std.testing.expectEqual(@as(u32, 0), crc32Ieee(""));
    const postings = [_]Posting{
        .{ .file_id = 0, .line = 7 },
        .{ .file_id = 0, .line = 135 },
        .{ .file_id = 0, .line = 135 },
        .{ .file_id = 128, .line = 3 },
        .{ .file_id = 128, .line = 16387 },
    };
    const encoded = try encodeDeltaPostings(gpa, &postings);
    defer gpa.free(encoded);
    try std.testing.expectEqualSlices(u8, &.{ 0, 7, 0, 0x80, 1, 0, 0, 0x80, 1, 3, 0, 0x80, 0x80, 1 }, encoded);
    try expectPostings(&postings, try decodeDeltaPostings(gpa, encoded));
    const empty = try encodeDeltaPostings(gpa, &.{});
    defer gpa.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    try expectPostings(&.{}, try decodeDeltaPostings(gpa, empty));
    try std.testing.expectError(error.UnsortedPostings, encodeDeltaPostings(gpa, &.{ postings[1], postings[0] }));
    try std.testing.expectError(error.UnsortedPostings, encodeDeltaPostings(gpa, &.{ postings[3], postings[2] }));
}

test "posting decoder rejects truncation, varint and delta overflow, and count overflow" {
    const gpa = std.testing.allocator;
    const high = "\xff\xff\xff\xff\x0f";
    for ([_][]const u8{
        "\x80",
        "\x00",
        "\x00\x80",
        "\x00\x00\x00", // no partial success after a valid posting
        "\x80\x80\x80\x80\x10\x00", // uint32 file delta overflow
        "\x00\x80\x80\x80\x80\x10", // uint32 line delta overflow
        "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02\x00", // uint64 overflow in byte ten
        "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00\x00",
        high ++ "\x00\x01\x00", // file ID addition overflow
        "\x00" ++ high ++ "\x00\x01", // line addition overflow
    }) |bytes| try std.testing.expectError(error.InvalidPostingStream, decodeDeltaPostings(gpa, bytes));
    // Non-minimal varints accepted by the C++ validator still decode to the same value.
    try expectPostings(&.{.{ .file_id = 0, .line = 0 }}, try decodeDeltaPostings(gpa, "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00\x00"));
    try std.testing.expectEqual(@as(usize, 1), try countPostings("\x00\x00", 1));
    try std.testing.expectError(error.TooManyPostings, countPostings("\x00\x00\x00\x00", 1));
}

test "posting sort preserves duplicates; merge deduplicates arbitrary input order" {
    const gpa = std.testing.allocator;
    const a: Posting = .{ .file_id = 1, .line = 3 };
    const b: Posting = .{ .file_id = 1, .line = 4 };
    const c: Posting = .{ .file_id = 2, .line = 0 };
    var list = [_]Posting{ c, a, b, a };
    sortPostings(&list);
    try std.testing.expectEqualSlices(Posting, &.{ a, a, b, c }, &list);
    try expectPostings(&.{ a, b, c }, try mergeDedupPostings(gpa, &.{ &.{ c, a }, &.{ b, b, a }, &.{} }));
    try expectPostings(&.{}, try mergeDedupPostings(gpa, &.{}));
}

test "C++ segment fixture is emitted byte-for-byte and read via offset table" {
    const gpa = std.testing.allocator;
    var raw: [reference_segment_hex.len / 2]u8 = undefined;
    const expected = try std.fmt.hexToBytes(&raw, reference_segment_hex);
    const output = try SegmentWriter.build(gpa, &reference_entries);
    defer gpa.free(output);
    try std.testing.expectEqualSlices(u8, expected, output);
    const reader = try SegmentReader.init(expected);
    try std.testing.expectEqual(SegmentHeader{ .magic = magic, .version = 2, .flags = 0, .term_count = 4 }, reader.header);
    try std.testing.expectEqual(SegmentFooter{ .term_dict_offset = 33, .offset_table_offset = 92, .checksum = 0x6d456088 }, reader.footer);
    const terms = try reader.allTerms(gpa);
    defer gpa.free(terms);
    for (terms, [_][]const u8{ "", "a", "z", "\xff" }) |actual, term| try std.testing.expectEqualStrings(term, actual);
    try expectPostings(reference_entries[0].postings, try reader.lookup(gpa, "z"));
    try expectPostings(&.{
        .{ .file_id = 1, .line = 7 },
        .{ .file_id = 1, .line = 7 },
        .{ .file_id = 1, .line = 135 },
        .{ .file_id = 4, .line = 3 },
    }, try reader.lookup(gpa, "a"));
    try expectPostings(reference_entries[3].postings, try reader.lookup(gpa, ""));
    try expectPostings(&.{}, try reader.lookup(gpa, "\xff"));
    try expectPostings(&.{}, try reader.lookup(gpa, "b"));
    try expectPostings(&.{}, try reader.lookup(gpa, "\xff\xff"));
}

test "empty segment and maximum length raw term roundtrip; invalid writer input rejected" {
    const gpa = std.testing.allocator;
    const empty = try SegmentWriter.build(gpa, &.{});
    defer gpa.free(empty);
    try std.testing.expectEqual(header_size + footer_size, empty.len);
    const blank_reader = try SegmentReader.init(empty);
    try std.testing.expectEqual(@as(usize, 0), blank_reader.termCount());
    try expectPostings(&.{}, try blank_reader.lookup(gpa, ""));

    const long = try gpa.alloc(u8, max_term_length + 1);
    defer gpa.free(long);
    @memset(long, 0xfe);
    long[9] = 0;
    const term = long[0..max_term_length];
    const posting: Posting = .{ .file_id = 7, .line = 0 };
    const bytes = try SegmentWriter.build(gpa, &.{.{ .term = term, .postings = &.{posting} }});
    defer gpa.free(bytes);
    const reader = try SegmentReader.init(bytes);
    try expectPostings(&.{posting}, try reader.lookup(gpa, term));
    try expectPostings(&.{}, try reader.lookup(gpa, term[0 .. term.len - 1]));
    try expectPostings(&.{}, try reader.lookup(gpa, long));
    try std.testing.expectError(error.TermTooLong, SegmentWriter.build(gpa, &.{.{ .term = long, .postings = &.{} }}));
    try std.testing.expectError(error.DuplicateTerm, SegmentWriter.build(gpa, &.{ reference_entries[1], reference_entries[1] }));
}

fn reseal(bytes: []u8) void {
    writeInt(u32, bytes, bytes.len - 4, crc32Ieee(bytes[0 .. bytes.len - 4]));
}

test "segment corruption: bad header, CRC, footer, offsets, order, and posting stream" {
    var good: [reference_segment_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&good, reference_segment_hex);
    const reader = try SegmentReader.init(&good);
    const footer = good.len - footer_size;
    const table: usize = @intCast(reader.footer.offset_table_offset);
    const dict: usize = @intCast(reader.footer.term_dict_offset);
    const second = try reader.readEntry(1);
    const third = try reader.readEntry(2);
    try std.testing.expectError(error.TruncatedSegment, SegmentReader.init(good[0 .. header_size + footer_size - 1]));
    try std.testing.expectError(error.ChecksumMismatch, SegmentReader.init(good[0 .. good.len - 1]));
    var bad = good;
    bad[header_size] ^= 1;
    try std.testing.expectError(error.ChecksumMismatch, SegmentReader.init(&bad));

    const Case = struct { field: usize, width: enum { u8, u16, u32, u64 }, value: u64, expected: anyerror };
    const cases = [_]Case{
        .{ .field = 0, .width = .u8, .value = 'X', .expected = error.InvalidMagic },
        .{ .field = 4, .width = .u16, .value = 1, .expected = error.UnsupportedVersion },
        .{ .field = 6, .width = .u32, .value = max_segment_terms + 1, .expected = error.TooManyTerms },
        .{ .field = 6, .width = .u32, .value = 3, .expected = error.InvalidLayout },
        .{ .field = footer, .width = .u64, .value = header_size - 1, .expected = error.InvalidLayout },
        .{ .field = footer, .width = .u64, .value = table + 1, .expected = error.InvalidLayout },
        .{ .field = footer + 8, .width = .u64, .value = std.math.maxInt(u64), .expected = error.InvalidLayout },
        .{ .field = footer + 8, .width = .u64, .value = table - 1, .expected = error.InvalidLayout },
        .{ .field = table, .width = .u32, .value = 1, .expected = error.InvalidLayout },
        .{ .field = table + 4, .width = .u32, .value = 0, .expected = error.InvalidLayout },
        .{ .field = table + 8, .width = .u32, .value = std.math.maxInt(u32), .expected = error.InvalidLayout },
        .{ .field = dict, .width = .u16, .value = 65535, .expected = error.InvalidLayout },
        .{ .field = third.start + 2, .width = .u8, .value = 'a', .expected = error.InvalidLayout },
        .{ .field = third.start + 2, .width = .u8, .value = '`', .expected = error.InvalidLayout },
        .{ .field = second.end - 12, .width = .u64, .value = std.math.maxInt(u64), .expected = error.InvalidLayout },
        .{ .field = second.end - 12, .width = .u64, .value = header_size, .expected = error.InvalidLayout },
        .{ .field = second.end - 4, .width = .u32, .value = std.math.maxInt(u32), .expected = error.InvalidLayout },
        .{ .field = good.len - 24, .width = .u32, .value = 43, .expected = error.InvalidLayout },
        .{ .field = header_size + 1, .width = .u8, .value = 0x80, .expected = error.InvalidPostingStream },
    };
    for (cases) |item| {
        bad = good;
        switch (item.width) {
            .u8 => bad[item.field] = @intCast(item.value),
            .u16 => writeInt(u16, &bad, item.field, @intCast(item.value)),
            .u32 => writeInt(u32, &bad, item.field, @intCast(item.value)),
            .u64 => writeInt(u64, &bad, item.field, item.value),
        }
        reseal(&bad);
        try std.testing.expectError(item.expected, SegmentReader.init(&bad));
    }
}

test "Bloom filter matches C++ wire bytes and loads them from disk" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var raw: [reference_bloom_hex.len / 2]u8 = undefined;
    const expected = try std.fmt.hexToBytes(&raw, reference_bloom_hex);
    var filter = try BloomFilter.init(gpa, 7, 0.02);
    defer filter.deinit();
    for ([_][]const u8{ "alpha", "\xff\x80", "" }) |term| {
        try std.testing.expect(!filter.mayContain(term));
        filter.add(term);
    }
    try std.testing.expectEqualSlices(u8, expected, filter.bytes());
    try filter.save(io, tmp.dir, "test.blm");
    var loaded = try BloomFilter.load(gpa, io, tmp.dir, "test.blm");
    defer loaded.deinit();
    try std.testing.expectEqual(@as(u64, 57), loaded.bit_count);
    try std.testing.expectEqual(@as(u32, 6), loaded.hash_count);
    try std.testing.expectEqualSlices(u8, expected, loaded.bytes());
    var parsed = try BloomFilter.fromBytes(gpa, expected);
    defer parsed.deinit();
    for ([_][]const u8{ "alpha", "\xff\x80", "" }) |term| {
        try std.testing.expect(loaded.mayContain(term));
        try std.testing.expect(parsed.mayContain(term));
    }
    try std.testing.expect(!loaded.mayContain("missing"));
}

test "Bloom parameter defaults, cap and invalid files" {
    const gpa = std.testing.allocator;
    var fallback = try BloomFilter.init(gpa, 0, 1);
    defer fallback.deinit();
    try std.testing.expectEqual(@as(u64, 10), fallback.bit_count);
    try std.testing.expectEqual(@as(u32, 7), fallback.hash_count);
    var capped = try BloomFilter.init(gpa, 1, 1e-100);
    defer capped.deinit();
    try std.testing.expectEqual(@as(u32, 64), capped.hash_count);
    try std.testing.expect(!capped.mayContain("foo"));
    capped.add("foo");
    try std.testing.expect(capped.mayContain("foo"));

    var raw: [reference_bloom_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, reference_bloom_hex);
    try std.testing.expectError(error.TruncatedBloomFilter, BloomFilter.fromBytes(gpa, raw[0..17]));
    try std.testing.expectError(error.InvalidBloomFilter, BloomFilter.fromBytes(gpa, raw[0 .. raw.len - 1]));
    var bad = raw;
    bad[1] = 'I';
    try std.testing.expectError(error.InvalidMagic, BloomFilter.fromBytes(gpa, &bad));
    bad = raw;
    writeInt(u16, &bad, 4, 2);
    try std.testing.expectError(error.UnsupportedVersion, BloomFilter.fromBytes(gpa, &bad));
    for ([_]u32{ 0, 65 }) |hashes| {
        bad = raw;
        writeInt(u32, &bad, 6, hashes);
        try std.testing.expectError(error.InvalidBloomFilter, BloomFilter.fromBytes(gpa, &bad));
    }
    for ([_]u64{ 0, std.math.maxInt(u64), 100 }) |bits| {
        bad = raw;
        writeInt(u64, &bad, 10, bits);
        try std.testing.expectError(error.InvalidBloomFilter, BloomFilter.fromBytes(gpa, &bad));
    }
}

const sample_a: Posting = .{ .file_id = 2, .line = 5 };
const sample_b: Posting = .{ .file_id = 2, .line = 10 };
const sample_c: Posting = .{ .file_id = 3, .line = 1 };
const sample_one = [_]TermEntry{
    .{ .term = "gone", .postings = &.{sample_c} },
    .{ .term = "key", .postings = &.{ sample_a, sample_a } },
};
const sample_two = [_]TermEntry{
    .{ .term = "key", .postings = &.{ sample_c, sample_b, sample_a } },
    .{ .term = "unrelated", .postings = &.{sample_b} },
    .{ .term = "empty", .postings = &.{} },
};

test "segment set handles namespaces, mutable postings, flush and removed sources" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var set = SegmentSet.init(gpa);
    defer set.deinit();
    try set.addEntries("repo", "virtual", &sample_one);
    try expectPostings(&.{ sample_a, sample_a }, try set.lookup(gpa, "repo", "key"));
    try expectPostings(&.{}, try set.lookup(gpa, "another", "key"));
    try set.addPosting("repo", "key", sample_b);
    try set.addPosting("repo", "key", sample_a);
    try set.addPosting("repo", "gone1", sample_c);
    try set.addPosting("repo", "gone2", sample_c);
    try set.addPosting("another", "key", sample_c);
    set.removeBufferedFile("repo", sample_c.file_id);
    try expectPostings(&.{}, try set.lookup(gpa, "repo", "gone1"));
    try expectPostings(&.{}, try set.lookup(gpa, "repo", "gone2"));
    try expectPostings(&.{sample_c}, try set.lookup(gpa, "repo", "gone"));
    try expectPostings(&.{sample_c}, try set.lookup(gpa, "another", "key"));
    try expectPostings(&.{ sample_a, sample_b }, try set.lookup(gpa, "repo", "key"));

    const pending = [_]TermEntry{.{ .term = "key", .postings = &.{ sample_a, sample_b } }};
    const pending_bytes = try SegmentWriter.build(gpa, &pending);
    defer gpa.free(pending_bytes);
    const expected_name = hashedName(pending_bytes);
    // A corrupt preexisting hashed file must not drain buffered data.
    try tmp.dir.writeFile(io, .{ .sub_path = &expected_name, .data = "not a segment" });
    try std.testing.expectError(error.TruncatedSegment, set.flushBuffer(io, tmp.dir, "repo"));
    try expectPostings(&.{ sample_a, sample_b }, try set.lookup(gpa, "repo", "key"));
    try tmp.dir.deleteFile(io, &expected_name);
    const name = try set.flushBuffer(io, tmp.dir, "repo");
    defer gpa.free(name);
    try std.testing.expectEqualStrings(&expected_name, name);
    try std.testing.expectError(error.NotFound, set.flushBuffer(io, tmp.dir, "repo"));
    try set.removeSource("repo", "virtual");
    try std.testing.expectError(error.NotFound, set.removeSource("repo", "virtual"));
    try expectPostings(&.{ sample_a, sample_b }, try set.lookup(gpa, "repo", "key"));
    try set.removeSource("repo", name);
    try expectPostings(&.{}, try set.lookup(gpa, "repo", "key"));
    try set.addFile(io, tmp.dir, "loaded", name);
    try expectPostings(&.{ sample_a, sample_b }, try set.lookup(gpa, "loaded", "key"));
}

test "file merge filters tombstones, dedups, preserves output alias and retires repeated inputs" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = tmp.dir;
    try SegmentWriter.write(gpa, io, dir, "one.seg", &sample_one);
    try SegmentWriter.write(gpa, io, dir, "two.seg", &sample_two);
    try std.testing.expectError(error.NoInputs, mergeSegments(gpa, io, dir, &.{}, "one.seg", &.{}));
    try std.testing.expectError(error.FileNotFound, mergeSegments(gpa, io, dir, &.{ "one.seg", "missing.seg" }, "unused.seg", &.{}));
    try dir.access(io, "one.seg", .{});
    try std.testing.expectError(error.FileNotFound, dir.access(io, "unused.seg", .{}));
    try std.testing.expectError(error.FileNotFound, mergeSegments(gpa, io, dir, &.{ "one.seg", "two.seg" }, "no-parent/out.seg", &.{}));
    try dir.access(io, "one.seg", .{});
    try dir.access(io, "two.seg", .{});
    try mergeSegments(gpa, io, dir, &.{ "./one.seg", "two.seg", "./two.seg" }, "one.seg", &.{sample_c.file_id});
    try std.testing.expectError(error.FileNotFound, dir.access(io, "two.seg", .{}));
    var reader = try SegmentReader.open(gpa, io, dir, "one.seg");
    defer reader.deinit();
    try std.testing.expectEqual(@as(usize, 2), reader.termCount());
    try expectPostings(&.{ sample_a, sample_b }, try reader.lookup(gpa, "key"));
    try expectPostings(&.{sample_b}, try reader.lookup(gpa, "unrelated"));
    try std.testing.expect(reader.find("gone") == null);
    try std.testing.expect(reader.find("empty") == null);
}

test "hashed write is deterministic and hashed merge can publish an empty segment" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = tmp.dir;
    const first = try SegmentWriter.writeHashed(gpa, io, dir, &sample_one);
    defer gpa.free(first);
    const second = try SegmentWriter.writeHashed(gpa, io, dir, &sample_one);
    defer gpa.free(second);
    try std.testing.expectEqualStrings(first, second);
    const empty = try mergeSegmentsHashed(gpa, io, dir, &.{first}, &.{ sample_a.file_id, sample_c.file_id });
    defer gpa.free(empty);
    try std.testing.expect(!std.mem.eql(u8, first, empty));
    try std.testing.expectError(error.FileNotFound, dir.access(io, first, .{}));
    var reader = try SegmentReader.open(gpa, io, dir, empty);
    defer reader.deinit();
    try std.testing.expectEqual(@as(usize, 0), reader.termCount());
}

fn allocationFailureExercise(gpa: Allocator) !void {
    const a = try SegmentWriter.build(gpa, &sample_one);
    defer gpa.free(a);
    const b = try SegmentWriter.build(gpa, &sample_two);
    defer gpa.free(b);
    const r1 = try SegmentReader.init(a);
    const r2 = try SegmentReader.init(b);
    const merged = try merge(gpa, &.{ r1, r2 }, &.{});
    defer gpa.free(merged);
    var set = SegmentSet.init(gpa);
    defer set.deinit();
    try set.addSource("ns", "merged", try SegmentReader.init(merged));
    try set.addPosting("ns", "key", sample_a);
    const result = try set.lookup(gpa, "ns", "key");
    defer gpa.free(result);
    try std.testing.expectEqualSlices(Posting, &.{ sample_a, sample_b, sample_c }, result);
}

test "merge, writer and segment set free intermediates at each allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationFailureExercise, .{});
}

test "deterministic multi-term roundtrip exercises offset-table search and posting deltas" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xdac421a4);
    const random = prng.random();
    var terms: [129][5]u8 = undefined;
    var postings: [terms.len][19]Posting = undefined;
    var entries: [terms.len]TermEntry = undefined;
    for (&terms, &postings, 0..) |*term, *list, i| {
        term.* = .{ 'a', 0, 'z', @intCast(i), 0x80 };
        for (list) |*p| p.* = .{ .file_id = random.int(u3), .line = random.int(u32) };
        entries[terms.len - 1 - i] = .{ .term = term, .postings = list[0 .. i % list.len] };
    }
    const bytes = try SegmentWriter.build(gpa, &entries);
    defer gpa.free(bytes);
    const reader = try SegmentReader.init(bytes);
    try std.testing.expectEqual(terms.len, reader.termCount());
    for (&terms, &postings, 0..) |*term, *list, i| {
        var expected = list.*;
        const prefix = expected[0 .. i % list.len];
        sortPostings(prefix);
        try std.testing.expectEqualStrings(term, reader.termAt(i));
        try expectPostings(prefix, try reader.lookup(gpa, term));
        try expectPostings(&.{}, try reader.lookup(gpa, term[0..4]));
    }
}
