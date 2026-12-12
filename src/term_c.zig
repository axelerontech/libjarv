const std = @import("std");
const term = @import("term");

// Keep the extern layout and numeric tags in sync with include/jarvterm.h.
comptime {
    const Info = term.TerminalInfo;
    if (@sizeOf(Info) != 6 or @alignOf(Info) != 2 or
        @offsetOf(Info, "width") != 0 or @offsetOf(Info, "height") != 2 or
        @offsetOf(Info, "is_tty") != 4 or @offsetOf(Info, "supports_color") != 5)
        @compileError("jarvterm_info_t ABI changed");
    const colors = [_]term.Color{ .reset, .red, .green, .yellow, .blue, .cyan, .gray, .bold };
    for (colors, 0..) |color, value| {
        if (@backingInt(color) != value) @compileError("jarvterm_color_t value changed");
    }
}

export fn jarvterm_query() term.TerminalInfo {
    return term.query();
}

// A C enum is passed at C int width, not at the width of Zig's Color tag.
export fn jarvterm_ansi_code(color: c_int) [*:0]const u8 {
    const tag = std.math.cast(u8, color) orelse return term.ansiCode(.reset).ptr;
    const style = std.enums.fromInt(term.Color, tag) orelse .reset;
    return term.ansiCode(style).ptr;
}

export fn jarvterm_enable_raw_mode() bool {
    return term.enableRawMode();
}

export fn jarvterm_disable_raw_mode() bool {
    return term.disableRawMode();
}
