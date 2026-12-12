# libjarv

Shared pure-Zig 0.17.1 modules powering [`jarvinn`](https://github.com/axelerontech/jarvinn) and companion tools, with an optional C ABI static library for terminal handling.

## Modules

| Module | File | Purpose |
|---|---|---|
| `term` | `src/term.zig` | Terminal dimensions, TTY/color detection (`NO_COLOR`/`COLORTERM`/`TERM`), ANSI cursor & color helpers, scoped raw mode and alternate-screen guards |
| `seg` | `src/seg.zig` | JIDX v2 immutable inverted-index segments (delta-varint postings, IEEE CRC32 verification, Bloom filters, multi-segment lookup and merge) |
| `sim` | `src/sim.zig` | Deterministic Simulation Testing primitives: seeded `Rng`, `VirtualClock`, `FaultInjector`, `OpHistory`, ddmin `Shrinker`, `CoverageTracker`, `SweepRunner` |
| `net` | `src/net.zig` | Origin-strict HTTP client over `std.http.Client` with redirect validation, cross-origin credential stripping, bounded reads, and secret-free `RequestDiagnostic` |
| `git` | `src/git.zig` | Injectable `Runner` (`ProcessRunner` / `FakeRunner`) and NUL-delimited parsers for `git status`, `ls-files`, `diff`, and `log` |
| `libjarv` | `src/root.zig` | Umbrella module re-exporting all five modules |

## Build & Test

Requires **Zig 0.17.1**. Zero external dependencies.

```bash
# Run all unit tests (Debug, leak-checked)
zig build test

# Safety-checked test run
zig build test -Doptimize=ReleaseSafe

# Build C ABI terminal library -> zig-out/lib/libjarvterm.a + zig-out/include/jarvterm.h
zig build -Doptimize=ReleaseFast
```

## Using from Zig

Add `libjarv` to `build.zig.zon` (by path or `zig fetch --save`), then import individual modules or the umbrella module in `build.zig`:

```zig
const libjarv = b.dependency("libjarv", .{
    .target = target,
    .optimize = optimize,
});

my_mod.addImport("term", libjarv.module("term"));
my_mod.addImport("seg", libjarv.module("seg"));
my_mod.addImport("sim", libjarv.module("sim"));
my_mod.addImport("net", libjarv.module("net"));
my_mod.addImport("git", libjarv.module("git"));
```

## Using `libjarvterm` from C / C++

`zig build -Doptimize=ReleaseFast` installs `zig-out/lib/libjarvterm.a` and `zig-out/include/jarvterm.h`, exposing `jarvterm_query`, `jarvterm_ansi_code`, `jarvterm_enable_raw_mode`, and `jarvterm_disable_raw_mode`.

## License

Copyright © 2026 Axeleron Tech.

`libjarv` is dual-licensed:

- **Open Source:** [GNU Affero General Public License v3.0 (AGPL-3.0-only)](LICENSE). You may use, modify, and redistribute it freely under the terms of the AGPL-3.0.
- **Commercial License & Paid Support:** If you want to embed or redistribute `libjarv` in proprietary/closed-source software or commercial hosted services without AGPL-3.0 obligations, or need commercial support, contact `lorenzo.ambrosi@axelerontech.com`.
