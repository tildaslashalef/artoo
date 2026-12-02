//! Run a helper process with optional stdin bytes, capturing bounded
//! stdout/stderr. Secrets travel only through these pipes, never argv or
//! the environment.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Result = struct {
    /// Exit status; null when killed by a signal.
    code: ?u8,
    stdout: []const u8,
    stderr: []const u8,
};

pub const Error = error{ NotFound, Failed } || Allocator.Error || Io.Cancelable;

/// `runFor`'s: also `Timeout`, the child killed at the deadline.
pub const TimedError = Error || Io.Timeout.Error;

/// A seam so stores can be tested without spawning anything.
pub const Runner = struct {
    ctx: ?*anyopaque = null,
    runFn: *const fn (ctx: ?*anyopaque, io: Io, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8, timeout: Io.Timeout) TimedError!Result = runReal,

    pub fn run(r: Runner, io: Io, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8) Error!Result {
        return r.runFn(r.ctx, io, arena, argv, stdin, .none) catch |err| switch (err) {
            // No deadline: never.
            error.Timeout => error.Failed,
            else => |e| e,
        };
    }

    /// As `run`, but a child that has not closed its output within `ms`
    /// milliseconds is killed (SIGKILL): `error.Timeout`. The deadline
    /// covers the output; a child that closes both pipes and lives on is
    /// still waited for.
    pub fn runFor(r: Runner, io: Io, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8, ms: i64) TimedError!Result {
        const t: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
        return r.runFn(r.ctx, io, arena, argv, stdin, t.toDeadline(io));
    }
};

const max_output = 1 << 20;

fn runReal(_: ?*anyopaque, io: Io, arena: Allocator, argv: []const []const u8, stdin: ?[]const u8, timeout: Io.Timeout) TimedError!Result {
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = if (stdin != null) .pipe else .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.NotFound,
        error.Canceled => return error.Canceled,
        else => return error.Failed,
    };
    // Every early return (the deadline, too much output, a cancel) ends
    // the child: std's kill sends only SIGTERM and then waits without a
    // limit, so a child that ignores it would hang artoo. SIGKILL, then
    // reap it; a child already waited for has no id. Runs after the
    // reader's deinit has cancelled its reads.
    defer if (child.id) |pid| {
        if (builtin.os.tag == .windows) child.kill(io) else {
            std.posix.kill(pid, .KILL) catch {};
            _ = child.wait(io) catch {};
        }
    };

    if (stdin) |bytes| {
        // Inputs are small (one secret or command line); write all, then
        // close so the child sees EOF before we read its output.
        const in = child.stdin.?;
        in.writeStreamingAll(io, bytes) catch {};
        in.close(io);
        child.stdin = null;
    }

    var buf: Io.File.MultiReader.Buffer(2) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(arena, io, buf.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer mr.deinit();
    while (mr.fill(64, timeout)) |_| {
        if (mr.reader(0).buffered().len > max_output or mr.reader(1).buffered().len > max_output) return error.Failed;
    } else |err| switch (err) {
        error.EndOfStream => {},
        error.Canceled => return error.Canceled,
        error.Timeout => return error.Timeout,
        else => return error.Failed,
    }
    mr.checkAnyError() catch return error.Failed;
    const term = child.wait(io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.Failed,
    };
    const out = mr.toOwnedSlice(0) catch return error.OutOfMemory;
    const errout = mr.toOwnedSlice(1) catch return error.OutOfMemory;
    return .{
        .code = switch (term) {
            .exited => |c| c,
            else => null,
        },
        .stdout = out,
        .stderr = errout,
    };
}

/// Run `argv` on the terminal (stdin, stdout and stderr inherited) and
/// wait: for helpers the operator watches, such as scp's progress meter.
/// Exit status; null when killed by a signal.
pub fn runInherited(io: Io, argv: []const []const u8) Error!?u8 {
    var child = std.process.spawn(io, .{ .argv = argv }) catch |err| switch (err) {
        error.FileNotFound => return error.NotFound,
        error.Canceled => return error.Canceled,
        else => return error.Failed,
    };
    const term = child.wait(io) catch |err| switch (err) {
        error.Canceled => {
            child.kill(io);
            return error.Canceled;
        },
        else => return error.Failed,
    };
    return switch (term) {
        .exited => |c| c,
        else => null,
    };
}

/// Feed `stdin` to `argv` and wait, its output discarded: for helpers
/// that fork a daemon holding their stdout open (xclip, wl-copy).
/// Exit status; null when killed by a signal.
pub fn feed(io: Io, argv: []const []const u8, stdin: []const u8) Error!?u8 {
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.NotFound,
        error.Canceled => return error.Canceled,
        else => return error.Failed,
    };
    const in = child.stdin.?;
    in.writeStreamingAll(io, stdin) catch {};
    in.close(io);
    child.stdin = null;
    const term = child.wait(io) catch |err| switch (err) {
        error.Canceled => {
            child.kill(io);
            return error.Canceled;
        },
        else => return error.Failed,
    };
    return switch (term) {
        .exited => |c| c,
        else => null,
    };
}

const testing = std.testing;

test "runReal: stdin in, stdout/stderr out, exit codes" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const r: Runner = .{};
    const cat = try r.run(testing.io, a.allocator(), &.{"cat"}, "secret\n");
    try testing.expectEqual(@as(?u8, 0), cat.code);
    try testing.expectEqualStrings("secret\n", cat.stdout);
    const sh = try r.run(testing.io, a.allocator(), &.{ "sh", "-c", "echo oops >&2; exit 44" }, null);
    try testing.expectEqual(@as(?u8, 44), sh.code);
    try testing.expectEqualStrings("oops\n", sh.stderr);
    try testing.expectError(error.NotFound, r.run(testing.io, a.allocator(), &.{"/nonexistent/artoo-helper"}, null));
}

test "runFor: a child that does not finish by the deadline is killed: Timeout" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const r: Runner = .{};
    const start = Io.Timestamp.now(testing.io, .awake);
    try testing.expectError(error.Timeout, r.runFor(testing.io, a.allocator(), &.{ "sleep", "30" }, null, 200));
    const took = start.durationTo(Io.Timestamp.now(testing.io, .awake));
    try testing.expect(took.toMilliseconds() < 10_000);
    // One that ignores SIGTERM ends at the deadline too.
    const start2 = Io.Timestamp.now(testing.io, .awake);
    try testing.expectError(error.Timeout, r.runFor(testing.io, a.allocator(), &.{ "sh", "-c", "trap '' TERM; exec sleep 30" }, null, 200));
    try testing.expect(start2.durationTo(Io.Timestamp.now(testing.io, .awake)).toMilliseconds() < 10_000);
    // So does one that writes too much and ignores SIGTERM.
    try testing.expectError(error.Failed, r.run(testing.io, a.allocator(), &.{ "sh", "-c", "trap '' TERM; exec yes" }, null));
    const ok = try r.runFor(testing.io, a.allocator(), &.{ "sh", "-c", "echo fine" }, null, 10_000);
    try testing.expectEqualStrings("fine\n", ok.stdout);
}

test "feed: stdin in, exit codes" {
    try testing.expectEqual(@as(?u8, 0), try feed(testing.io, &.{ "sh", "-c", "test \"$(cat)\" = secret" }, "secret"));
    try testing.expectEqual(@as(?u8, 1), try feed(testing.io, &.{ "sh", "-c", "test \"$(cat)\" = other" }, "secret"));
    try testing.expectError(error.NotFound, feed(testing.io, &.{"/nonexistent/artoo-helper"}, "x"));
}
