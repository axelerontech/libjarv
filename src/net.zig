//! Bounded HTTP(S) requests with manual, origin-strict redirects.
const std = @import("std");
const http = std.http;
const Uri = std.Uri;
const Allocator = std.mem.Allocator;
const IpAddress = std.Io.net.IpAddress;
const HostName = std.Io.net.HostName;

pub const max_redirects: u8 = 5;
pub const default_max_body_bytes = 8 * 1024 * 1024;
const redirect_buffer_bytes = 16 * 1024;

const Scheme = enum {
    http,
    https,

    fn parse(name: []const u8) ?Scheme {
        if (std.ascii.eqlIgnoreCase(name, "http")) return .http;
        if (std.ascii.eqlIgnoreCase(name, "https")) return .https;
        return null;
    }

    fn defaultPort(scheme: Scheme) u16 {
        return switch (scheme) {
            .http => 80,
            .https => 443,
        };
    }
};

const OriginHost = union(enum) {
    name: []const u8,
    ip6: IpAddress,

    fn parse(uri: Uri) ?OriginHost {
        const bytes = switch (uri.host orelse return null) {
            inline else => |value| value,
        };
        if (bytes.len != 0 and bytes[0] == '[' and bytes[bytes.len - 1] == ']') {
            return .{ .ip6 = IpAddress.parseIp6(bytes[1 .. bytes.len - 1], 0) catch return null };
        }
        // Be conservative about alternate spellings (including percent escaping
        // and a trailing dot) rather than forwarding credentials to an alias.
        HostName.validate(bytes) catch return null;
        return .{ .name = bytes };
    }
};

/// HTTP origin equality: scheme, host, and effective port. Paths, queries,
/// fragments, and userinfo are not part of an origin.
pub fn sameOrigin(a: Uri, b: Uri) bool {
    const scheme = Scheme.parse(a.scheme) orelse return false;
    if (Scheme.parse(b.scheme) != scheme) return false;
    if ((a.port orelse scheme.defaultPort()) != (b.port orelse scheme.defaultPort())) return false;
    const a_host = OriginHost.parse(a) orelse return false;
    const b_host = OriginHost.parse(b) orelse return false;
    return switch (a_host) {
        .name => |name| b_host == .name and std.ascii.eqlIgnoreCase(name, b_host.name),
        .ip6 => |ip| b_host == .ip6 and ip.eql(&b_host.ip6),
    };
}

pub const RedirectError = error{ InvalidRedirect, InsecureRedirect, RedirectLocationTooLong };

/// Resolve an HTTP Location against `base`. The result borrows from `base`
/// and `scratch`; `scratch` must not overlap either `base` or `location`.
/// Userinfo, ambiguous references, and HTTPS-to-HTTP redirects are rejected.
pub fn resolveRedirect(base: Uri, location: []const u8, scratch: []u8) RedirectError!Uri {
    const old_scheme = Scheme.parse(base.scheme) orelse return error.InvalidRedirect;
    if (!validUrlText(location)) return error.InvalidRedirect;
    // Uri.resolveInPlace tries parsing malformed absolute URIs as relative
    // paths. Establish which grammar applies before calling it.
    const delimiter = std.mem.findAny(u8, location, ":/?#");
    const has_scheme = if (delimiter) |i| location[i] == ':' else false;
    const reference = if (has_scheme)
        Uri.parse(location) catch return error.InvalidRedirect
    else
        Uri.parseAfterScheme("", location) catch return error.InvalidRedirect;
    if ((has_scheme or std.mem.startsWith(u8, location, "//")) and reference.host == null)
        return error.InvalidRedirect;
    if (location.len > scratch.len) return error.RedirectLocationTooLong;
    @memcpy(scratch[0..location.len], location);
    var free = scratch;
    var result = base.resolveInPlace(location.len, &free) catch |err| switch (err) {
        error.NoSpaceLeft => return error.RedirectLocationTooLong,
        else => return error.InvalidRedirect,
    };
    const new_scheme = Scheme.parse(result.scheme) orelse return error.InvalidRedirect;
    if (old_scheme == .https and new_scheme == .http) return error.InsecureRedirect;
    if (result.user != null or result.password != null or OriginHost.parse(result) == null)
        return error.InvalidRedirect;
    result.scheme = @tagName(new_scheme);
    return result;
}

fn validUrlText(text: []const u8) bool {
    if (text.len == 0) return false;
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        const byte = text[i];
        if (!std.ascii.isGraphical(byte) or byte == '\\') return false;
        if (byte == '%') {
            if (text.len - i < 3 or !std.ascii.isHex(text[i + 1]) or !std.ascii.isHex(text[i + 2]))
                return false;
            i += 2;
        }
    }
    return true;
}

const default_request_id_headers = [_][]const u8{ "x-request-id", "request-id" };
const max_request_id_bytes = 64;

/// Borrow the value of an unambiguous correlation header. Defaults to
/// `x-request-id` and `request-id`; `extra_header_names` extends that set.
/// Multiple matching fields (even under different aliases), empty names, and
/// malformed values are rejected. Header names are ASCII case-insensitive.
pub fn extractRequestId(headers: []const http.Header, extra_header_names: []const []const u8) ?[]const u8 {
    if (!validHeaderNames(extra_header_names)) return null;
    var candidate: ?[]const u8 = null;
    for (headers) |header| {
        if (!observeRequestId(header, extra_header_names, &candidate)) return null;
    }
    return candidate;
}

fn observeRequestId(header: http.Header, extra_names: []const []const u8, candidate: *?[]const u8) bool {
    if (header.name.len == 0) return false;
    if (!matchesHeader(header.name, &default_request_id_headers) and !matchesHeader(header.name, extra_names))
        return true;
    if (candidate.* != null or !validRequestId(header.value)) return false;
    candidate.* = header.value;
    return true;
}

fn matchesHeader(name: []const u8, names: []const []const u8) bool {
    for (names) |known| {
        if (std.ascii.eqlIgnoreCase(name, known)) return true;
    }
    return false;
}

fn validRequestId(value: []const u8) bool {
    if (value.len == 0 or value.len > max_request_id_bytes) return false;
    if (value.len == 36 and value[8] == '-' and value[13] == '-' and value[18] == '-' and value[23] == '-') {
        var nonzero = false;
        for (value, 0..) |byte, i| {
            switch (i) {
                8, 13, 18, 23 => continue,
                else => if (!std.ascii.isHex(byte)) break,
            }
            nonzero = nonzero or byte != '0';
        } else return nonzero;
    }
    if (std.mem.findScalar(u8, value, ':') != null) {
        var groups = std.mem.splitScalar(u8, value, ':');
        var nonzero = false;
        while (groups.next()) |group| {
            if (group.len == 0) return false;
            for (group) |byte| {
                if (!std.ascii.isHex(byte)) return false;
                nonzero = nonzero or byte != '0';
            }
        }
        return nonzero;
    }
    if (value.len < 8) return false;
    var has_digit = false;
    var nonzero = false;
    for (value) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
        has_digit = has_digit or std.ascii.isDigit(byte);
        nonzero = nonzero or (std.ascii.isAlphanumeric(byte) and byte != '0');
    }
    return has_digit and nonzero;
}

/// An inline copy, independent of the client and its response buffers. A valid
/// token is not proof of provenance: treat it as untrusted response data.
pub const RequestId = struct {
    bytes: [max_request_id_bytes]u8 = @splat(0),
    len: u8 = 0,

    fn init(value: []const u8) RequestId {
        var id: RequestId = .{ .len = @intCast(value.len) };
        @memcpy(id.bytes[0..value.len], value);
        return id;
    }

    pub fn slice(id: *const RequestId) []const u8 {
        return id.bytes[0..id.len];
    }
};

/// Finite labels keep URLs, paths, and caller-supplied strings out of logs.
pub const Operation = enum { request, read, list, create, update, delete, upload, download };
pub const Category = enum {
    invalid_request,
    transport,
    redirect,
    http_status,
    response_body,
    body_too_large,
    unsupported_encoding,
    resource_exhausted,
    canceled,
};
pub const Effect = enum {
    /// No origin request was sent by this call.
    not_sent,
    /// A request may have been sent. A failure is not proof it had no effect.
    unknown,
};

pub const RequestDiagnostic = struct {
    http_status: ?http.Status = null,
    method: http.Method = .GET,
    operation: Operation = .request,
    category: ?Category = null,
    request_id: ?RequestId = null,
    effect: Effect = .not_sent,

    pub fn format(diagnostic: RequestDiagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return formatError(diagnostic, writer);
    }
};

/// Only emits finite labels and a numeric status. Even a syntactically valid
/// request ID may be a reflected secret, so it is available separately on
/// the diagnostic but never interpolated here.
pub fn formatError(diagnostic: RequestDiagnostic, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.print("HTTP {s} {s}: {s} (effect={s}", .{
        @tagName(diagnostic.method),                                                @tagName(diagnostic.operation),
        if (diagnostic.category) |category| @tagName(category) else "unclassified", @tagName(diagnostic.effect),
    });
    if (diagnostic.http_status) |status| try writer.print(", status={d}", .{@backingInt(status)});
    try writer.writeByte(')');
}

pub const FetchOptions = struct {
    url: []const u8,
    /// Defaults to GET without a payload and POST with a payload.
    method: ?http.Method = null,
    operation: Operation = .request,
    headers: []const http.Header = &.{},
    payload: ?[]const u8 = null,
    max_body_bytes: usize = default_max_body_bytes,
    max_redirect_hops: u8 = max_redirects,
    extra_request_id_headers: []const []const u8 = &.{},
    /// Mark application-specific credential headers for removal alongside
    /// Authorization, Cookie, Proxy-Authorization, and X-Api-Key.
    extra_sensitive_headers: []const []const u8 = &.{},
};

pub const FetchResult = struct {
    status: http.Status,
    body: []u8,
    request_id: ?RequestId,

    pub fn deinit(result: *FetchResult, allocator: Allocator) void {
        allocator.free(result.body);
        result.* = undefined;
    }
};

pub const FetchError = RedirectError || error{
    InvalidRequest,
    ConnectFailed,
    SendFailed,
    ReceiveFailed,
    HttpStatus,
    TooManyRedirects,
    CrossOriginPayload,
    BodyTooLarge,
    ReadFailed,
    UnsupportedEncoding,
    OutOfMemory,
    Canceled,
};

/// Fetch a 2xx response with an allocator-owned body. Non-2xx bodies and
/// redirect bodies are never read or logged. Requests opt out of connection
/// reuse to keep std.http from draining rejected or oversized bodies during
/// cleanup. Response compression is not negotiated or accepted. The byte and
/// hop limits do not impose an I/O deadline.
///
/// 303 changes non-HEAD requests to GET, as do 301/302 for POST. 307/308
/// preserve the method. A payload is never replayed to a different origin.
/// Credentials stripped at one hop are never restored at later hops. This
/// governs origin credentials, not the Client's own proxy configuration.
/// The diagnostic is reset on entry and records the last attempted hop.
pub fn fetch(client: *http.Client, allocator: Allocator, options: FetchOptions, diagnostic: *RequestDiagnostic) FetchError!FetchResult {
    var payload = options.payload;
    var method = options.method orelse if (payload == null) http.Method.GET else http.Method.POST;
    diagnostic.* = .{ .method = method, .operation = options.operation };
    if (method == .CONNECT or method == .TRACE or (payload != null and !method.requestHasBody()) or
        !validUrlText(options.url) or !validRequestHeaders(options.headers) or
        !validHeaderNames(options.extra_sensitive_headers) or !validHeaderNames(options.extra_request_id_headers))
        return failed(diagnostic, .invalid_request, error.InvalidRequest);

    var uri = Uri.parse(options.url) catch return failed(diagnostic, .invalid_request, error.InvalidRequest);
    const scheme = Scheme.parse(uri.scheme) orelse return failed(diagnostic, .invalid_request, error.InvalidRequest);
    if (uri.user != null or uri.password != null or !clientCanRequest(uri, scheme))
        return failed(diagnostic, .invalid_request, error.InvalidRequest);
    uri.scheme = @tagName(scheme);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var headers = scratch.dupe(http.Header, options.headers) catch return failed(diagnostic, .resource_exhausted, error.OutOfMemory);
    var hops: u8 = 0;
    while (true) {
        diagnostic.method = method;
        diagnostic.http_status = null;
        diagnostic.request_id = null;
        var req = client.request(method, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .handle_continue = false,
            .headers = .{ .accept_encoding = .{ .override = "identity" } },
            .extra_headers = headers,
        }) catch |err| return failedTransport(diagnostic, err, error.ConnectFailed);
        defer {
            req.connection.?.closing = true;
            req.deinit();
        }
        // Let std accept all recognized encoding names at head parsing so we
        // can record the diagnostic before rejecting an encoded success body.
        req.accept_encoding = @splat(true);
        diagnostic.effect = .unknown;
        if (payload) |bytes| {
            // Avoid passing caller-owned const bytes as a mutable writer buffer.
            req.transfer_encoding = .{ .content_length = bytes.len };
            var body_writer = req.sendBodyUnflushed(&.{}) catch return failed(diagnostic, .transport, error.SendFailed);
            body_writer.writer.writeAll(bytes) catch return failed(diagnostic, .transport, error.SendFailed);
            body_writer.end() catch return failed(diagnostic, .transport, error.SendFailed);
            req.connection.?.flush() catch return failed(diagnostic, .transport, error.SendFailed);
        } else {
            req.sendBodiless() catch return failed(diagnostic, .transport, error.SendFailed);
        }

        var response = receiveResponse(&req) catch |err| {
            const underlying = if (err == error.ReadFailed) req.connection.?.getReadError() else null;
            return failedTransport(diagnostic, if (underlying) |cause| cause else err, error.ReceiveFailed);
        };
        const status = response.head.status;
        diagnostic.http_status = status;
        var iterator = response.head.iterateHeaders();
        var request_id: ?[]const u8 = null;
        var unambiguous_id = true;
        var location: ?[]const u8 = null;
        var duplicate_location = false;
        while (iterator.next()) |header| {
            if (unambiguous_id) unambiguous_id = observeRequestId(header, options.extra_request_id_headers, &request_id);
            if (std.ascii.eqlIgnoreCase(header.name, "location")) {
                duplicate_location = location != null;
                location = header.value;
            }
        }
        if (unambiguous_id) {
            if (request_id) |id| diagnostic.request_id = .init(id);
        }

        if (isRedirect(status)) {
            if (hops == options.max_redirect_hops)
                return failed(diagnostic, .redirect, error.TooManyRedirects);
            if (location == null or duplicate_location)
                return failed(diagnostic, .redirect, error.InvalidRedirect);
            const buffer = scratch.alloc(u8, redirect_buffer_bytes) catch return failed(diagnostic, .resource_exhausted, error.OutOfMemory);
            const target = resolveRedirect(uri, location.?, buffer) catch |err| return failed(diagnostic, .redirect, err);
            if (!clientCanRequest(target, Scheme.parse(target.scheme).?)) return failed(diagnostic, .redirect, error.InvalidRedirect);
            const cross_origin = !sameOrigin(uri, target);
            const drop_body = switch (status) {
                .see_other => method != .HEAD,
                .moved_permanently, .found => method == .POST,
                else => false,
            };
            if (cross_origin and !drop_body and payload != null)
                return failed(diagnostic, .redirect, error.CrossOriginPayload);
            headers = filterRedirectHeaders(headers, options.extra_sensitive_headers, cross_origin, drop_body);
            if (drop_body) {
                method = .GET;
                payload = null;
            }
            uri = target;
            hops += 1;
            continue;
        }

        if (status.class() != .success) return failed(diagnostic, .http_status, error.HttpStatus);
        if (method == .HEAD or status == .no_content) return .{ .status = status, .body = &.{}, .request_id = diagnostic.request_id };
        if (response.head.content_encoding != .identity)
            return failed(diagnostic, .unsupported_encoding, error.UnsupportedEncoding);
        const expected_length = response.head.content_length;
        if (expected_length) |length| {
            if (response.head.transfer_encoding != .none) return failed(diagnostic, .response_body, error.ReadFailed);
            if (length > options.max_body_bytes) return failed(diagnostic, .body_too_large, error.BodyTooLarge);
        }
        var transfer_buffer: [64]u8 = undefined;
        const reader = response.reader(&transfer_buffer);
        const body = readBounded(reader, allocator, options.max_body_bytes) catch |err| switch (err) {
            error.BodyTooLarge => return failed(diagnostic, .body_too_large, error.BodyTooLarge),
            error.OutOfMemory => return failed(diagnostic, .resource_exhausted, error.OutOfMemory),
            error.ReadFailed => {
                if (req.connection.?.getReadError()) |cause| {
                    if (cause == error.Canceled) return failed(diagnostic, .canceled, error.Canceled);
                }
                return failed(diagnostic, .response_body, error.ReadFailed);
            },
        };
        // Zig 0.17's fixed-length reader also returns EOF on early socket
        // closure. Do not return an incomplete body as a successful response.
        if (expected_length) |length| {
            if (body.len != length) {
                allocator.free(body);
                return failed(diagnostic, .response_body, error.ReadFailed);
            }
        }
        return .{ .status = status, .body = body, .request_id = diagnostic.request_id };
    }
}

fn receiveResponse(req: *http.Client.Request) http.Client.Request.ReceiveHeadError!http.Client.Response {
    // Bound interim responses as well as redirects. 101 does not precede a
    // final HTTP response; return it for the ordinary non-2xx error path.
    for (0..9) |_| {
        const response = try req.receiveHead(&.{});
        const head = response.head.bytes;
        // Client's fast parser in Zig 0.17 does not check the status digits.
        if (head[9] < '1' or head[9] > '5' or !std.ascii.isDigit(head[10]) or !std.ascii.isDigit(head[11]) or
            (head[12] != ' ' and head[12] != '\r')) return error.HttpHeadersInvalid;
        if (response.head.status.class() != .informational or response.head.status == .switching_protocols)
            return response;
    }
    return error.HttpHeadersInvalid;
}

fn clientCanRequest(uri: Uri, scheme: Scheme) bool {
    if (http.Client.disable_tls and scheme == .https) return false;
    // Zig 0.17's Client accepts DNS names and IPv4 literals via HostName.
    return (OriginHost.parse(uri) orelse return false) == .name;
}

fn isRedirect(status: http.Status) bool {
    return switch (status) {
        .moved_permanently, .found, .see_other, .temporary_redirect, .permanent_redirect => true,
        else => false,
    };
}

fn validHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |byte| switch (byte) {
        'A'...'Z', 'a'...'z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => {},
        else => return false,
    };
    return true;
}

fn validHeaderNames(names: []const []const u8) bool {
    for (names) |name| if (!validHeaderName(name)) return false;
    return true;
}

fn validRequestHeaders(headers: []const http.Header) bool {
    for (headers) |header| {
        if (!validHeaderName(header.name) or matchesHeader(header.name, &.{
            "host",    "content-length", "transfer-encoding", "connection", "accept-encoding",
            "upgrade", "expect",         "trailer",           "te",         "proxy-connection",
        })) return false;
        for (header.value) |byte| {
            if (std.ascii.isControl(byte) and byte != '\t') return false;
        }
    }
    return true;
}

fn filterRedirectHeaders(headers: []http.Header, extra_sensitive: []const []const u8, cross_origin: bool, drop_body: bool) []http.Header {
    var keep: usize = 0;
    for (headers) |header| {
        if (cross_origin and (matchesHeader(header.name, &.{ "authorization", "cookie", "proxy-authorization", "x-api-key" }) or
            matchesHeader(header.name, extra_sensitive))) continue;
        if (drop_body and (std.ascii.startsWithIgnoreCase(header.name, "content-") or matchesHeader(header.name, &.{ "digest", "repr-digest" }))) continue;
        headers[keep] = header;
        keep += 1;
    }
    return headers[0..keep];
}

fn failed(diagnostic: *RequestDiagnostic, category: Category, err: FetchError) FetchError {
    diagnostic.category = category;
    return err;
}

fn failedTransport(diagnostic: *RequestDiagnostic, cause: anyerror, fallback: FetchError) FetchError {
    return switch (cause) {
        error.OutOfMemory => failed(diagnostic, .resource_exhausted, error.OutOfMemory),
        error.Canceled => failed(diagnostic, .canceled, error.Canceled),
        else => failed(diagnostic, .transport, fallback),
    };
}

fn readBounded(reader: *std.Io.Reader, allocator: Allocator, limit: usize) error{ ReadFailed, OutOfMemory, BodyTooLarge }![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    var buffer: [4096]u8 = undefined;
    while (body.items.len < limit) {
        const chunk = buffer[0..@min(buffer.len, limit - body.items.len)];
        const len = try reader.readSliceShort(chunk);
        try body.appendSlice(allocator, chunk[0..len]);
        if (len < chunk.len) return body.toOwnedSlice(allocator);
    }
    if (try reader.readSliceShort(buffer[0..1]) != 0) return error.BodyTooLarge;
    return body.toOwnedSlice(allocator);
}

const testing = std.testing;

test "sameOrigin compares scheme, exact host, and effective port" {
    const base = try Uri.parse("https://Example.COM/a?q#frag");
    try testing.expect(sameOrigin(base, try Uri.parse("HTTPS://example.com:443/b")));
    try testing.expect(sameOrigin(try Uri.parse("http://example.com:80"), try Uri.parse("http://example.com")));
    try testing.expect(!sameOrigin(base, try Uri.parse("http://example.com:443/")));
    try testing.expect(!sameOrigin(base, try Uri.parse("https://child.example.com/")));
    try testing.expect(!sameOrigin(base, try Uri.parse("https://example.com.evil.example/")));
    try testing.expect(!sameOrigin(base, try Uri.parse("https://example.com:8443/")));
    try testing.expect(!sameOrigin(base, try Uri.parse("https://example.com./")));
    try testing.expect(!sameOrigin(base, try Uri.parse("https://%65xample.com/")));
    try testing.expect(!sameOrigin(base, try Uri.parse("https:/no-authority")));
    try testing.expect(sameOrigin(try Uri.parse("http://[::1]:80"), try Uri.parse("http://[0:0:0:0:0:0:0:1]/")));
}

test "resolveRedirect handles relative references and rejects unsafe authorities" {
    const base = try Uri.parse("https://example.com/a/b?old=1");
    var scratch: [256]u8 = undefined;
    const relative = try resolveRedirect(base, "../c?new=2#end", &scratch);
    try testing.expect(sameOrigin(base, relative));
    try testing.expectEqualStrings("/c", relative.path.percent_encoded);
    try testing.expectEqualStrings("new=2", relative.query.?.percent_encoded);
    try testing.expectEqualStrings("end", relative.fragment.?.percent_encoded);
    const query_only = try resolveRedirect(base, "?new=3", &scratch);
    try testing.expectEqualStrings("/a/b", query_only.path.percent_encoded);
    try testing.expectEqualStrings("new=3", query_only.query.?.percent_encoded);
    const fragment_only = try resolveRedirect(base, "#new", &scratch);
    try testing.expectEqualStrings("/a/b", fragment_only.path.percent_encoded);
    try testing.expectEqualStrings("old=1", fragment_only.query.?.percent_encoded);
    const network_path = try resolveRedirect(base, "//other.example:8443/d", &scratch);
    try testing.expectEqualStrings("https", network_path.scheme);
    try testing.expectEqualStrings("other.example", network_path.host.?.percent_encoded);
    try testing.expectEqual(@as(?u16, 8443), network_path.port);
    try testing.expect(!sameOrigin(base, network_path));
    const upgrade = try resolveRedirect(try Uri.parse("http://example.com"), "HTTPS://example.com/", &scratch);
    try testing.expectEqualStrings("https", upgrade.scheme);
    try testing.expectError(error.InsecureRedirect, resolveRedirect(base, "hTtP://example.com:443/", &scratch));
    try testing.expectError(error.RedirectLocationTooLong, resolveRedirect(base, "next", scratch[0..4]));
    for ([_][]const u8{
        "",             "ftp://example.com/", "https:/missing-host", "//user:password@example.com/",
        "///ambiguous", "//",                 "//example.com:bad/",  "1bad:scheme",
        "/bad%a",       "/x\\y",              "/x\r\nInjected:1",
    }) |location| try testing.expectError(error.InvalidRedirect, resolveRedirect(base, location, &scratch));
}

test "redirect filters credentials by origin and entity headers by method rewrite" {
    const original = [_]http.Header{
        .{ .name = "aUtHoRiZaTiOn", .value = "Bearer private" },
        .{ .name = "Cookie", .value = "private" },
        .{ .name = "pRoXy-AuThOrIzAtIoN", .value = "private" },
        .{ .name = "x-API-keY", .value = "private" },
        .{ .name = "X-Custom-Credential", .value = "private" },
        .{ .name = "Content-Type", .value = "application/json" },
        .{ .name = "Accept", .value = "application/json" },
    };
    var headers = original;
    try testing.expectEqualSlices(http.Header, &original, filterRedirectHeaders(&headers, &.{"x-custom-credential"}, false, false));
    try testing.expectEqualSlices(http.Header, original[5..], filterRedirectHeaders(&headers, &.{"x-custom-credential"}, true, false));
    headers = original;
    const rewritten = filterRedirectHeaders(&headers, &.{"x-custom-credential"}, false, true);
    try testing.expectEqual(@as(usize, original.len - 1), rewritten.len);
    try testing.expectEqualStrings("aUtHoRiZaTiOn", rewritten[0].name);
    try testing.expectEqualStrings("Accept", rewritten[5].name);
}

test "extractRequestId validates formats, bounds, defaults, and ambiguity" {
    const max_token: [64]u8 = .{'9'} ++ @as([63]u8, @splat('a'));
    for ([_][]const u8{
        "550e8400-e29b-41d4-a716-446655440000", "abcdefab-cdef-abcd-efab-cdefabcdefab", "A11:0b2:ACDE",
        "abc_1234",                             "evt-ABC0",                             "12345678",
        &max_token,
    }) |id| try testing.expectEqualStrings(id, extractRequestId(&.{.{ .name = "X-Request-ID", .value = id }}, &.{}).?);
    for ([_][]const u8{
        "",           "00000000-0000-0000-0000-000000000000", "000:0000",  ":abc12345",        "ab::1234",             "abc12345:",
        "abc:g01234", "REQ-ABCDE",                            "__0000--",  "1234567",          &(max_token ++ .{'a'}), " req1234",
        "req1234\t",  "req 1234",                             "req1234\n", "req1234,other567", "Bearer=12345",
        "réq123456",
    }) |id| try testing.expectEqual(null, extractRequestId(&.{.{ .name = "request-id", .value = id }}, &.{}));

    const custom: http.Header = .{ .name = "x-custom-id", .value = "evt-1234" };
    const standard: http.Header = .{ .name = "x-request-id", .value = "test_9876" };
    try testing.expectEqual(null, extractRequestId(&.{custom}, &.{}));
    try testing.expectEqualStrings(custom.value, extractRequestId(&.{custom}, &.{"X-Custom-ID"}).?);
    try testing.expectEqual(null, extractRequestId(&.{ custom, standard }, &.{"X-Custom-ID"}));
    try testing.expectEqual(null, extractRequestId(&.{ standard, .{ .name = "X-REQUEST-ID", .value = standard.value } }, &.{}));
    try testing.expectEqual(null, extractRequestId(&.{ standard, .{ .name = "Request-ID", .value = standard.value } }, &.{}));
    try testing.expectEqual(null, extractRequestId(&.{ standard, .{ .name = "", .value = "evt-1234" } }, &.{}));
    try testing.expectEqual(null, extractRequestId(&.{standard}, &.{""}));
}

test "formatError excludes even reflected secrets shaped like request IDs" {
    const diagnostic: RequestDiagnostic = .{
        .http_status = .unauthorized,
        .method = .POST,
        .operation = .create,
        .category = .http_status,
        .request_id = .init("reflected-secret1234"),
        .effect = .unknown,
    };
    var buffer: [256]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try formatError(diagnostic, &writer);
    try testing.expectEqualStrings("HTTP POST create: http_status (effect=unknown, status=401)", writer.buffered());
}

test "bounded body accepts exact and zero limits" {
    var exact: std.Io.Reader = .fixed("1234");
    const body = try readBounded(&exact, testing.allocator, 4);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("1234", body);
    var long: std.Io.Reader = .fixed("12345");
    try testing.expectError(error.BodyTooLarge, readBounded(&long, testing.allocator, 4));
    var empty: std.Io.Reader = .fixed("");
    const no_body = try readBounded(&empty, testing.allocator, 0);
    defer testing.allocator.free(no_body);
    try testing.expectEqual(@as(usize, 0), no_body.len);
    var one: std.Io.Reader = .fixed("1");
    try testing.expectError(error.BodyTooLarge, readBounded(&one, testing.allocator, 0));
}

const TestStep = struct {
    listener: *std.Io.net.Server,
    request_line: []const u8,
    response: []const u8,
    payload: []const u8 = "",
    present: []const []const u8 = &.{},
    absent: []const []const u8 = &.{},
};

fn serveTestSteps(steps: []const TestStep) !void {
    const io = testing.io;
    for (steps) |step| {
        const stream = try step.listener.accept(io);
        defer stream.close(io);
        var read_buffer: [8192]u8 = undefined;
        var r = stream.reader(io, &read_buffer);
        try testing.expectEqualStrings(step.request_line, try r.interface.takeDelimiterInclusive('\n'));
        var head_bytes: [8192]u8 = undefined;
        var head: std.Io.Writer = .fixed(&head_bytes);
        while (true) {
            const line = try r.interface.takeDelimiterInclusive('\n');
            if (std.mem.eql(u8, line, "\r\n")) break;
            try head.writeAll(line);
        }
        for (step.present) |header| try testing.expect(std.mem.find(u8, head.buffered(), header) != null);
        for (step.absent) |header| try testing.expect(std.mem.find(u8, head.buffered(), header) == null);
        var request_body: [64]u8 = undefined;
        try r.interface.readSliceAll(request_body[0..step.payload.len]);
        try testing.expectEqualStrings(step.payload, request_body[0..step.payload.len]);
        var write_buffer: [1024]u8 = undefined;
        var w = stream.writer(io, &write_buffer);
        try w.interface.writeAll(step.response);
        try w.interface.flush();
    }
}

fn listenLoopback() !std.Io.net.Server {
    const loopback = try IpAddress.parseIp4("127.0.0.1", 0);
    return loopback.listen(testing.io, .{}) catch |err| switch (err) {
        error.AccessDenied => error.SkipZigTest,
        else => |e| return e,
    };
}

test "fetch follows loopback redirects, rewrites POST, and never restores credentials" {
    const io = testing.io;
    var first = try listenLoopback();
    defer first.deinit(io);
    var second = try listenLoopback();
    defer second.deinit(io);
    var url_buf: [128]u8 = undefined;
    const first_port = first.socket.address.getPort();
    const second_port = second.socket.address.getPort();
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/start", .{first_port});
    var cross_buf: [256]u8 = undefined;
    var back_buf: [256]u8 = undefined;
    const cross = try std.fmt.bufPrint(&cross_buf, "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{d}/next\r\n\r\n", .{second_port});
    const back = try std.fmt.bufPrint(&back_buf, "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{d}/done\r\n\r\n", .{first_port});
    const credentials = [_][]const u8{
        "aUtHoRiZaTiOn: demo\r\n", "Cookie: demo\r\n",   "Proxy-Authorization: demo\r\n",
        "X-Api-Key: demo\r\n",     "X-Secret: demo\r\n",
    };
    const steps = [_]TestStep{
        .{
            .listener = &first,
            .request_line = "POST /start HTTP/1.1\r\n",
            .response = "HTTP/1.1 307 Temporary Redirect\r\nLocation: /same\r\n\r\n",
            .payload = "hello",
            .present = &credentials,
        },
        .{ .listener = &first, .request_line = "POST /same HTTP/1.1\r\n", .response = cross, .payload = "hello", .present = &credentials },
        .{
            .listener = &second,
            .request_line = "GET /next HTTP/1.1\r\n",
            .response = back,
            .present = &.{"Accept: text/plain\r\n"},
            .absent = &(credentials ++ [_][]const u8{ "Content-Type:", "content-length:" }),
        },
        .{
            .listener = &first,
            .request_line = "GET /done HTTP/1.1\r\n",
            .response = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Custom-ID: result_1\r\n\r\ndone",
            .absent = &credentials,
        },
    };
    var peer = try io.concurrent(serveTestSteps, .{&steps});
    defer peer.cancel(io) catch {};
    var client: http.Client = .{ .allocator = testing.allocator, .io = io };
    defer client.deinit();
    var diagnostic: RequestDiagnostic = undefined;
    var result = try fetch(&client, testing.allocator, .{
        .url = url,
        .operation = .create,
        .payload = "hello",
        .max_body_bytes = 4,
        .extra_request_id_headers = &.{"x-custom-id"},
        .extra_sensitive_headers = &.{"x-secret"},
        .headers = &.{
            .{ .name = "aUtHoRiZaTiOn", .value = "demo" },
            .{ .name = "Cookie", .value = "demo" },
            .{ .name = "Proxy-Authorization", .value = "demo" },
            .{ .name = "X-Api-Key", .value = "demo" },
            .{ .name = "X-Secret", .value = "demo" },
            .{ .name = "Content-Type", .value = "text/plain" },
            .{ .name = "Accept", .value = "text/plain" },
        },
    }, &diagnostic);
    defer result.deinit(testing.allocator);
    try peer.await(io);
    try testing.expectEqual(.ok, result.status);
    try testing.expectEqualStrings("done", result.body);
    try testing.expectEqualStrings("result_1", result.request_id.?.slice());
    try testing.expectEqual(.GET, diagnostic.method);
    try testing.expectEqual(null, diagnostic.category);
}

test "fetch reports safe diagnostics, refuses oversized bodies and caps redirects at five" {
    const io = testing.io;
    var listener = try listenLoopback();
    defer listener.deinit(io);
    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
    const repeat: TestStep = .{
        .listener = &listener,
        .request_line = "GET / HTTP/1.1\r\n",
        .response = "HTTP/1.1 302 Found\r\nLocation: /\r\nRequest-ID: redirect_1\r\n\r\n",
    };
    const repeated_steps: [7]TestStep = @splat(repeat);
    const steps = [_]TestStep{
        .{
            .listener = &listener,
            .request_line = "GET / HTTP/1.1\r\n",
            .response = "HTTP/1.1 403 reflected-secret1234\r\nX-Request-ID: reflected-secret1234\r\nContent-Length: 999999\r\n\r\nraw error secret",
        },
        .{
            .listener = &listener,
            .request_line = "GET / HTTP/1.1\r\n",
            .response = "HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n",
        },
        .{
            .listener = &listener,
            .request_line = "GET / HTTP/1.1\r\n",
            .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nRequest-ID: bounded_1\r\n\r\n5\r\nlarge\r\n0\r\n\r\n",
        },
        .{
            .listener = &listener,
            .request_line = "GET / HTTP/1.1\r\n",
            .response = "HTTP/1.1 302 Found\r\nLocation: /\r\nlOcAtIoN: /other\r\n\r\n",
        },
        .{
            .listener = &listener,
            .request_line = "GET / HTTP/1.1\r\n",
            .response = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab",
        },
        .{
            .listener = &listener,
            .request_line = "GET / HTTP/1.1\r\n",
            .response = "HTTP/1.1 20x Invalid Status\r\nContent-Length: 0\r\n\r\n",
        },
        .{
            .listener = &listener,
            .request_line = "POST / HTTP/1.1\r\n",
            .payload = "hello",
            .response = "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:0/other\r\n\r\n",
        },
        .{
            .listener = &listener,
            .request_line = "HEAD / HTTP/1.1\r\n",
            .response = "HTTP/1.1 103 Early Hints\r\nX-Request-ID: ignored_1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n",
        },
    } ++ repeated_steps;
    var peer = try io.concurrent(serveTestSteps, .{&steps});
    defer peer.cancel(io) catch {};
    var client: http.Client = .{ .allocator = testing.allocator, .io = io };
    defer client.deinit();
    var diagnostic: RequestDiagnostic = undefined;
    const options: FetchOptions = .{ .url = url, .operation = .read, .max_body_bytes = 4 };

    try testing.expectError(error.HttpStatus, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(.forbidden, diagnostic.http_status.?);
    try testing.expectEqual(.http_status, diagnostic.category.?);
    try testing.expectEqual(.unknown, diagnostic.effect);
    try testing.expectEqualStrings("reflected-secret1234", diagnostic.request_id.?.slice());
    var log_buffer: [256]u8 = undefined;
    var log: std.Io.Writer = .fixed(&log_buffer);
    try formatError(diagnostic, &log);
    try testing.expectEqualStrings("HTTP GET read: http_status (effect=unknown, status=403)", log.buffered());

    try testing.expectError(error.BodyTooLarge, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(.body_too_large, diagnostic.category.?);
    try testing.expectEqual(null, diagnostic.request_id);
    try testing.expectError(error.BodyTooLarge, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(.ok, diagnostic.http_status.?);
    try testing.expectEqualStrings("bounded_1", diagnostic.request_id.?.slice());
    try testing.expectError(error.InvalidRedirect, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(.redirect, diagnostic.category.?);
    try testing.expectError(error.ReadFailed, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(.response_body, diagnostic.category.?);
    try testing.expectEqual(.ok, diagnostic.http_status.?);
    try testing.expectError(error.ReceiveFailed, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(null, diagnostic.http_status);
    try testing.expectError(error.CrossOriginPayload, fetch(&client, testing.allocator, .{ .url = url, .payload = "hello" }, &diagnostic));
    try testing.expectEqual(.temporary_redirect, diagnostic.http_status.?);
    var head_result = try fetch(&client, testing.allocator, .{ .url = url, .method = .HEAD, .max_body_bytes = 0 }, &diagnostic);
    defer head_result.deinit(testing.allocator);
    try testing.expectEqual(.ok, head_result.status);
    try testing.expectEqualStrings("", head_result.body);
    try testing.expectEqual(null, head_result.request_id);
    try testing.expectError(error.TooManyRedirects, fetch(&client, testing.allocator, .{ .url = url, .max_redirect_hops = 0 }, &diagnostic));
    try testing.expectError(error.TooManyRedirects, fetch(&client, testing.allocator, options, &diagnostic));
    try testing.expectEqual(.redirect, diagnostic.category.?);
    try testing.expectEqual(.found, diagnostic.http_status.?);
    try testing.expectEqualStrings("redirect_1", diagnostic.request_id.?.slice());
    try peer.await(io);
}
