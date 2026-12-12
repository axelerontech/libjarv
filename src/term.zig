//! Terminal state is process-global. Serialize access to mode changes and guards.
const std = @import("std");
const builtin = @import("builtin");
const Writer = std.Io.Writer;
const posix = std.posix;
const is_windows = builtin.os.tag == .windows;

pub const Color = enum(u8) { reset, red, green, yellow, blue, cyan, gray, bold };

pub const TerminalInfo = extern struct {
    width: u16 = 0,
    height: u16 = 0,
    is_tty: bool = false,
    supports_color: bool = false,
};

/// Query stdout using the current process environment. On POSIX this requires
/// libc; use queryWithEnvironment for a libc-free Linux executable.
pub fn query() TerminalInfo {
    if (is_windows) return queryWithEnvironment(.{ .block = .global });
    if (!builtin.link_libc) @compileError("query requires libc; use queryWithEnvironment instead");
    const size = stdoutSize() orelse return .{};
    const term = if (std.c.getenv("TERM")) |value| std.mem.span(value) else null;
    return ttyInfo(size, colorSupported(term, std.c.getenv("NO_COLOR") != null));
}

/// Query stdout using the supplied environment (e.g. std.process.Init.Minimal.environ).
pub fn queryWithEnvironment(environ: std.process.Environ) TerminalInfo {
    const size = stdoutSize() orelse return .{};
    const no_color = environ.containsConstant("NO_COLOR");
    if (is_windows) return ttyInfo(size, !no_color and windows.ensureVtEnabled());
    return ttyInfo(size, colorSupported(environ.getPosix("TERM"), no_color));
}

const Size = struct { width: u16 = 80, height: u16 = 24 };

fn ttyInfo(size: Size, color: bool) TerminalInfo {
    return .{ .width = size.width, .height = size.height, .is_tty = true, .supports_color = color };
}

fn colorSupported(term: ?[]const u8, no_color: bool) bool {
    return !no_color and if (term) |value| !std.mem.eql(u8, value, "dumb") else false;
}

fn stdoutSize() ?Size {
    if (is_windows) return windows.stdoutSize();
    const fd = posix.STDOUT_FILENO;
    if (!isPosixTty(fd)) return null;
    var size: posix.winsize = undefined;
    const ok = if (builtin.os.tag == .linux)
        std.os.linux.ioctl(fd, std.os.linux.T.IOCGWINSZ, @intFromPtr(&size)) == 0
    else
        std.c.ioctl(fd, @bitCast(@as(u32, posix.T.IOCGWINSZ)), &size) == 0;
    return if (ok) .{ .width = size.col, .height = size.row } else .{};
}

fn isPosixTty(fd: posix.fd_t) bool {
    if (builtin.link_libc) return std.c.isatty(fd) != 0;
    // isatty(3) tests whether the descriptor accepts tcgetattr(3).
    var attrs: posix.termios = undefined;
    return posix.system.tcgetattr(fd, &attrs) == 0;
}

fn stdoutIsTty() bool {
    if (is_windows) return windows.isTty(windows.outputHandle());
    return isPosixTty(posix.STDOUT_FILENO);
}

fn stdinIsTty() bool {
    if (is_windows) return windows.isTty(windows.inputHandle());
    return isPosixTty(posix.STDIN_FILENO);
}

pub fn ansiCode(color: Color) [:0]const u8 {
    return switch (color) {
        .reset => "\x1b[0m",
        .red => "\x1b[31m",
        .green => "\x1b[32m",
        .yellow => "\x1b[33m",
        .blue => "\x1b[34m",
        .cyan => "\x1b[36m",
        .gray => "\x1b[90m",
        .bold => "\x1b[1m",
    };
}

// Writer helpers emit bytes without flushing or checking whether the writer is a
// terminal. Use query to decide whether to style text sent to stdout.
pub fn print(writer: *Writer, text: []const u8) Writer.Error!void {
    try writer.writeAll(text);
}

pub fn println(writer: *Writer, text: []const u8) Writer.Error!void {
    try writer.writeAll(text);
    try writer.writeByte('\n');
}

pub fn printColored(writer: *Writer, color: Color, text: []const u8) Writer.Error!void {
    try writer.writeAll(ansiCode(color));
    try writer.writeAll(text);
    try writer.writeAll(ansiCode(.reset));
}

/// Returns an owned slice; the caller frees it with allocator.free.
pub fn colorString(allocator: std.mem.Allocator, color: Color, text: []const u8) std.mem.Allocator.Error![]u8 {
    return std.mem.concat(allocator, u8, &.{ ansiCode(color), text, ansiCode(.reset) });
}

pub fn moveCursor(writer: *Writer, row: c_int, col: c_int) Writer.Error!void {
    try writer.print("\x1b[{d};{d}H", .{ row, col });
}

fn moveRelative(writer: *Writer, n: c_int, suffix: u8) Writer.Error!void {
    if (n <= 0) return;
    try writer.print("\x1b[{d}{c}", .{ n, suffix });
}

pub fn cursorUp(writer: *Writer, n: c_int) Writer.Error!void {
    try moveRelative(writer, n, 'A');
}

pub fn cursorDown(writer: *Writer, n: c_int) Writer.Error!void {
    try moveRelative(writer, n, 'B');
}

pub fn cursorForward(writer: *Writer, n: c_int) Writer.Error!void {
    try moveRelative(writer, n, 'C');
}

pub fn cursorBack(writer: *Writer, n: c_int) Writer.Error!void {
    try moveRelative(writer, n, 'D');
}

pub fn cursorToStartOfLine(writer: *Writer) Writer.Error!void {
    try writer.writeByte('\r');
}

pub fn hideCursor(writer: *Writer) Writer.Error!void {
    try writer.writeAll("\x1b[?25l");
}

pub fn showCursor(writer: *Writer) Writer.Error!void {
    try writer.writeAll("\x1b[?25h");
}

pub fn clearLine(writer: *Writer) Writer.Error!void {
    try writer.writeAll("\x1b[2K\r");
}

pub fn clearToEndOfLine(writer: *Writer) Writer.Error!void {
    try writer.writeAll("\x1b[K");
}

pub fn clearToEndOfScreen(writer: *Writer) Writer.Error!void {
    try writer.writeAll("\x1b[J");
}

fn OutputGuard(comptime enter: []const u8, comptime leave: []const u8) type {
    return struct {
        writer: ?*Writer,
        const Self = @This();

        /// The writer must remain valid until deinit. Do not copy an active guard.
        pub fn init(writer: *Writer) Writer.Error!Self {
            const tty = stdoutIsTty();
            if (is_windows and tty) _ = windows.ensureVtEnabled();
            return initForTty(writer, tty);
        }

        fn initForTty(writer: *Writer, is_tty: bool) Writer.Error!Self {
            if (!is_tty) return .{ .writer = null };
            try writer.writeAll(enter);
            return .{ .writer = writer };
        }

        pub fn deinit(self: *Self) Writer.Error!void {
            const writer = self.writer orelse return;
            self.writer = null;
            try writer.writeAll(leave);
        }
    };
}

pub const CursorHidden = OutputGuard("\x1b[?25l", "\x1b[?25h");
pub const AlternateScreen = OutputGuard("\x1b[?1049h", "\x1b[?1049l");

const Mode = if (is_windows) u32 else posix.termios;
var original_mode: ?Mode = null;

/// True if raw mode is active on return, false for non-TTY stdin or failure.
pub fn enableRawMode() bool {
    if (original_mode != null) return true;
    if (!stdinIsTty()) return false;
    const original = getInputMode() orelse return false;
    if (!setInputMode(rawInputMode(original))) return false;
    original_mode = original;
    return true;
}

/// True if restored or already disabled. A failed restore returns false.
pub fn disableRawMode() bool {
    const original = original_mode orelse return true;
    original_mode = null;
    return setInputMode(original);
}

fn getInputMode() ?Mode {
    if (is_windows) return windows.getMode(windows.inputHandle());
    var attrs: Mode = std.mem.zeroes(Mode);
    if (posix.system.tcgetattr(posix.STDIN_FILENO, &attrs) != 0) return null;
    return attrs;
}

fn setInputMode(mode: Mode) bool {
    if (is_windows) return windows.setMode(windows.inputHandle(), mode);
    return posix.system.tcsetattr(posix.STDIN_FILENO, .FLUSH, &mode) == 0;
}

fn rawInputMode(original: Mode) Mode {
    // ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT
    if (is_windows) return original & ~@as(u32, 0x7);
    var raw = original;
    raw.lflag.ECHO = false;
    raw.lflag.ICANON = false;
    raw.lflag.ISIG = false;
    raw.lflag.IEXTEN = false;
    raw.iflag.IXON = false;
    raw.iflag.ICRNL = false;
    raw.iflag.BRKINT = false;
    raw.iflag.INPCK = false;
    raw.iflag.ISTRIP = false;
    raw.oflag.OPOST = false;
    raw.cc[@backingInt(posix.V.MIN)] = 1;
    raw.cc[@backingInt(posix.V.TIME)] = 0;
    return raw;
}

/// Like the reference guard, this controls a single process-global mode, not a
/// nested stack. Do not copy or overlap active guards.
pub const RawModeGuard = struct {
    active: bool,

    pub fn init() RawModeGuard {
        const tty = stdinIsTty();
        if (tty) _ = enableRawMode();
        return .{ .active = tty };
    }

    pub fn deinit(self: *RawModeGuard) void {
        if (!self.active) return;
        self.active = false;
        _ = disableRawMode();
    }
};

const windows = struct {
    const win = std.os.windows;
    const Handle = ?win.HANDLE;
    const ScreenBufferInfo = extern struct {
        size: win.COORD,
        cursor_position: win.COORD,
        attributes: u16,
        window: extern struct { left: i16, top: i16, right: i16, bottom: i16 },
        max_window_size: win.COORD,
    };

    extern "kernel32" fn GetStdHandle(kind: u32) callconv(.winapi) Handle;
    extern "kernel32" fn GetFileType(handle: win.HANDLE) callconv(.winapi) u32;
    extern "kernel32" fn GetConsoleMode(handle: win.HANDLE, mode: *u32) callconv(.winapi) c_int;
    extern "kernel32" fn SetConsoleMode(handle: win.HANDLE, mode: u32) callconv(.winapi) c_int;
    extern "kernel32" fn GetConsoleScreenBufferInfo(handle: win.HANDLE, info: *ScreenBufferInfo) callconv(.winapi) c_int;

    var vt_enabled: ?bool = null;

    fn stdHandle(kind: u32) Handle {
        const handle = GetStdHandle(kind) orelse return null;
        return if (@intFromPtr(handle) == std.math.maxInt(usize)) null else handle;
    }

    fn inputHandle() Handle {
        return stdHandle(@bitCast(@as(i32, -10))); // STD_INPUT_HANDLE
    }

    fn outputHandle() Handle {
        return stdHandle(@bitCast(@as(i32, -11))); // STD_OUTPUT_HANDLE
    }

    fn isTty(handle: Handle) bool {
        return GetFileType(handle orelse return false) == 2; // FILE_TYPE_CHAR
    }

    fn stdoutSize() ?Size {
        const handle = outputHandle() orelse return null;
        if (!isTty(handle)) return null;
        var info: ScreenBufferInfo = undefined;
        if (GetConsoleScreenBufferInfo(handle, &info) == 0) return .{};
        return .{
            .width = @intCast(@as(i32, info.window.right) - info.window.left + 1),
            .height = @intCast(@as(i32, info.window.bottom) - info.window.top + 1),
        };
    }

    fn getMode(handle: Handle) ?u32 {
        var mode: u32 = undefined;
        if (GetConsoleMode(handle orelse return null, &mode) == 0) return null;
        return mode;
    }

    fn setMode(handle: Handle, mode: u32) bool {
        return SetConsoleMode(handle orelse return false, mode) != 0;
    }

    fn ensureVtEnabled() bool {
        if (vt_enabled) |enabled| return enabled;
        const handle = outputHandle();
        const enabled = if (getMode(handle)) |mode|
            setMode(handle, mode | win.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        else
            false;
        vt_enabled = enabled;
        return enabled;
    }
};

const testing = std.testing;

test "ANSI lookup has the exact bytes and NUL terminator for every style" {
    const expected = [_][]const u8{
        "\x1b[0m",  "\x1b[31m", "\x1b[32m", "\x1b[33m",
        "\x1b[34m", "\x1b[36m", "\x1b[90m", "\x1b[1m",
    };
    for (expected, 0..) |bytes, i| {
        const code = ansiCode(@fromBackingInt(@intCast(i)));
        try testing.expectEqualStrings(bytes, code);
        try testing.expectEqual(@as(u8, 0), code[code.len]);
    }
}

test "writers preserve binary text and always reset an explicit style" {
    var buffer: [128]u8 = undefined;
    var writer = Writer.fixed(&buffer);
    try print(&writer, "plain");
    try println(&writer, " line");
    try printColored(&writer, .cyan, "x\x00y");
    try printColored(&writer, .reset, "");
    try testing.expectEqualStrings("plain line\n\x1b[36mx\x00y\x1b[0m\x1b[0m\x1b[0m", writer.buffered());

    const owned = try colorString(testing.allocator, .cyan, "x\x00y");
    defer testing.allocator.free(owned);
    try testing.expectEqualStrings("\x1b[36mx\x00y\x1b[0m", owned);

    var short = Writer.fixed(buffer[0..1]);
    try testing.expectError(error.WriteFailed, printColored(&short, .red, "x"));
}

test "cursor and clear operations emit reference control bytes" {
    var buffer: [128]u8 = undefined;
    var writer = Writer.fixed(&buffer);
    try moveCursor(&writer, -1, 23);
    try cursorUp(&writer, 1);
    try cursorDown(&writer, 2);
    try cursorForward(&writer, std.math.maxInt(c_int));
    try cursorBack(&writer, 4);
    try cursorUp(&writer, -1);
    try cursorDown(&writer, 0);
    try cursorForward(&writer, 0);
    try cursorBack(&writer, -1);
    try cursorToStartOfLine(&writer);
    try hideCursor(&writer);
    try showCursor(&writer);
    try clearLine(&writer);
    try clearToEndOfLine(&writer);
    try clearToEndOfScreen(&writer);
    try testing.expectEqualStrings("\x1b[-1;23H\x1b[1A\x1b[2B\x1b[2147483647C\x1b[4D\r\x1b[?25l\x1b[?25h\x1b[2K\r\x1b[K\x1b[J", writer.buffered());
}

test "output guards emit one enter/leave pair only for a terminal" {
    var buffer: [64]u8 = undefined;
    var writer = Writer.fixed(&buffer);
    var inactive = try AlternateScreen.initForTty(&writer, false);
    try inactive.deinit();
    try testing.expectEqualStrings("", writer.buffered());
    var screen = try AlternateScreen.initForTty(&writer, true);
    var cursor = try CursorHidden.initForTty(&writer, true);
    try print(&writer, "frame");
    try cursor.deinit();
    try screen.deinit();
    try screen.deinit();
    try testing.expectEqualStrings("\x1b[?1049h\x1b[?25lframe\x1b[?25h\x1b[?1049l", writer.buffered());

    var short = Writer.fixed(buffer[0..7]);
    try testing.expectError(error.WriteFailed, AlternateScreen.initForTty(&short, true));
    var full = Writer.fixed(buffer[0..8]);
    var hidden = try CursorHidden.initForTty(&full, true);
    try testing.expectError(error.WriteFailed, hidden.deinit());
    try hidden.deinit();
}

test "POSIX color policy treats even empty NO_COLOR as present" {
    for ([_]?[]const u8{ null, "dumb", "", "xterm-256color", "DUMB" }, 0..) |term, i| {
        try testing.expectEqual(i >= 2, colorSupported(term, false));
        try testing.expect(!colorSupported(term, true));
    }
}

test "stdout query distinguishes a redirected stream from a terminal" {
    const info = queryWithEnvironment(.empty);
    if (!stdoutIsTty()) try testing.expectEqual(TerminalInfo{}, info);
    try testing.expectEqual(stdoutIsTty(), info.is_tty);
    try testing.expect(!info.supports_color);
    if (builtin.link_libc or is_windows) {
        const process_info = query();
        try testing.expectEqual(info.width, process_info.width);
        try testing.expectEqual(info.height, process_info.height);
        try testing.expectEqual(info.is_tty, process_info.is_tty);
    }
}

test "raw mode clears only the reference flags and updates VMIN/VTIME" {
    if (is_windows) {
        try testing.expectEqual(@as(Mode, 0xf8), rawInputMode(0xff));
    } else {
        var base = std.mem.zeroes(Mode);
        base.lflag = .{ .ECHO = true, .ICANON = true, .ISIG = true, .IEXTEN = true, .ECHONL = true };
        base.iflag = .{ .IXON = true, .ICRNL = true, .BRKINT = true, .INPCK = true, .ISTRIP = true, .IGNBRK = true };
        base.oflag = .{ .OPOST = true };
        @memset(&base.cc, 42);
        const raw = rawInputMode(base);
        try testing.expectEqual(@as(posix.tc_lflag_t, .{ .ECHONL = true }), raw.lflag);
        try testing.expectEqual(@as(posix.tc_iflag_t, .{ .IGNBRK = true }), raw.iflag);
        try testing.expectEqual(@as(posix.tc_oflag_t, .{}), raw.oflag);
        try testing.expectEqual(base.cflag, raw.cflag);
        for (raw.cc, 0..) |cc, i| {
            const expected: u8 = if (i == @backingInt(posix.V.MIN)) 1 else if (i == @backingInt(posix.V.TIME)) 0 else 42;
            try testing.expectEqual(expected, cc);
        }
    }
}

test "public alternate-screen guard follows the stdout TTY state" {
    var buffer: [32]u8 = undefined;
    var writer = Writer.fixed(&buffer);
    const tty = stdoutIsTty();
    var guard = try AlternateScreen.init(&writer);
    try guard.deinit();
    try testing.expectEqualStrings(if (tty) "\x1b[?1049h\x1b[?1049l" else "", writer.buffered());
}

test "raw-mode guard is inert on non-terminal stdin" {
    if (stdinIsTty()) return error.SkipZigTest;
    try testing.expect(!enableRawMode());
    try testing.expect(disableRawMode());
    var guard = RawModeGuard.init();
    try testing.expect(!guard.active);
    guard.deinit();
    try testing.expect(original_mode == null);
}
