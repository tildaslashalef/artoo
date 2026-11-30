//! Proxmox's own round-robin history (`rrddata`) of the node and of each
//! guest: what `host top --since` falls back to when the watchdog cannot
//! answer. Coarser than the metric export: one point per minute for an
//! hour or a day, one per 30 minutes for a week, each the average (or the
//! maximum) over its step, stamped with the step's end.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const pve = @import("client.zig");

pub const Timeframe = enum {
    hour,
    day,
    week,

    /// The spacing Proxmox keeps for it, used when the points do not
    /// show it (fewer than two).
    pub fn nominal(tf: Timeframe) u64 {
        return switch (tf) {
            .hour, .day => 60,
            .week => 1800,
        };
    }

    /// The shortest timeframe that holds a window of `seconds`.
    pub fn of(seconds: u64) Timeframe {
        if (seconds <= 3600) return .hour;
        if (seconds <= 86400) return .day;
        return .week;
    }
};

pub const Cf = enum { AVERAGE, MAX };

pub const Point = struct {
    time: i64,
    /// Share of `maxcpu` (guest: its vCPUs; node: its threads).
    cpu: f64,
    maxcpu: ?u32 = null,
    iowait: ?f64 = null,
    loadavg: ?f64 = null,
};

/// The node's points, or a guest's when `vmid` is set.
pub fn read(c: *pve.Client, vmid: ?u32, tf: Timeframe, cf: Cf) ![]const Point {
    const path = if (vmid) |id|
        try c.nodePath("/qemu/{d}/rrddata?timeframe={t}&cf={t}", .{ id, tf, cf })
    else
        try c.nodePath("/rrddata?timeframe={t}&cf={t}", .{ tf, cf });
    return parse(c.ctx.arena, try c.get(path));
}

/// Points with a usable time and CPU share; anything else is dropped
/// (a step with no data has no `cpu`).
pub fn parse(a: Allocator, data: Value) ![]const Point {
    var out: std.ArrayList(Point) = .empty;
    for (pve.items(data)) |p| {
        const time = whole(i64, pve.num(p, "time") orelse continue) orelse continue;
        const cpu = finite(pve.num(p, "cpu")) orelse continue;
        if (cpu < 0) continue;
        try out.append(a, .{
            .time = time,
            .cpu = cpu,
            .maxcpu = whole(u32, finite(pve.num(p, "maxcpu")) orelse -1),
            .iowait = finite(pve.num(p, "iowait")),
            .loadavg = finite(pve.num(p, "loadavg")),
        });
    }
    return out.items;
}

/// One subject over the window, from its MAX and AVERAGE points.
pub const Summary = struct {
    /// The largest MAX share, and the end of its step.
    peak: ?f64 = null,
    peak_at: ?i64 = null,
    /// The mean of the AVERAGE shares.
    average: ?f64 = null,
    iowait: ?f64 = null,
    load_peak: ?f64 = null,
    maxcpu: ?u32 = null,
    /// Steps whose average was above `busy` share, times the step.
    busy_seconds: u64 = 0,
    step: ?u64 = null,
};

/// Points whose step ends in `from`..`to` count (`to` plus one step, so
/// the step that holds the window's end is in). `nominal` is the step
/// when the points do not show one.
pub fn summarize(max: []const Point, avg: []const Point, from: i64, to: i64, busy: f64, nominal: u64) Summary {
    var s: Summary = .{};
    s.step = step(avg) orelse step(max) orelse nominal;
    const end = to +| @as(i64, @intCast(@min(s.step orelse 0, 86400)));
    for (max) |p| {
        if (p.time <= from or p.time > end) continue;
        if (s.peak == null or p.cpu > s.peak.?) {
            s.peak = p.cpu;
            s.peak_at = p.time;
        }
        if (p.loadavg) |l| s.load_peak = @max(s.load_peak orelse l, l);
        if (p.maxcpu) |m| s.maxcpu = m;
    }
    var sum: f64 = 0;
    var io: f64 = 0;
    var n: usize = 0;
    var n_io: usize = 0;
    var over: u64 = 0;
    for (avg) |p| {
        if (p.time <= from or p.time > end) continue;
        sum += p.cpu;
        n += 1;
        if (p.iowait) |w| {
            io += w;
            n_io += 1;
        }
        if (p.cpu > busy) over += 1;
        if (s.maxcpu == null) s.maxcpu = p.maxcpu;
    }
    if (n > 0) s.average = finite(sum / @as(f64, @floatFromInt(n)));
    if (n_io > 0) s.iowait = finite(io / @as(f64, @floatFromInt(n_io)));
    if (s.step) |st| s.busy_seconds = over *| st;
    return s;
}

/// The spacing of the points (the smallest positive gap).
fn step(ps: []const Point) ?u64 {
    var best: ?u64 = null;
    for (ps[0..ps.len -| 1], 1..) |p, i| {
        const d = std.math.sub(i64, ps[i].time, p.time) catch continue;
        if (d <= 0) continue;
        const u: u64 = @intCast(d);
        if (best == null or u < best.?) best = u;
    }
    return best;
}

fn finite(v: ?f64) ?f64 {
    const x = v orelse return null;
    return if (std.math.isFinite(x)) x else null;
}

fn whole(comptime T: type, v: f64) ?T {
    const r = @round(v);
    if (!(r >= 0) or r >= @as(f64, @floatFromInt(std.math.maxInt(T)))) return null;
    return @intFromFloat(r);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// A guest's minute points around a 40 s burst on 2 vCPUs (as live: the
/// minute that holds most of it averages about a third).
pub const sample_guest =
    \\{"data":[
    \\{"time":1796054280,"cpu":0.022,"maxcpu":2},
    \\{"time":1796054340,"cpu":0.022,"maxcpu":2},
    \\{"time":1796054400,"cpu":0.022,"maxcpu":2},
    \\{"time":1796054460,"cpu":0.341,"maxcpu":2},
    \\{"time":1796054520,"cpu":0.245,"maxcpu":2},
    \\{"time":1796054580,"cpu":0.023,"maxcpu":2},
    \\{"time":1796054640},
    \\{"time":"x","cpu":0.9}
    \\]}
;

pub const sample_node =
    \\{"data":[
    \\{"time":1796054400,"cpu":0.008,"iowait":0.0003,"loadavg":0.31,"maxcpu":32},
    \\{"time":1796054460,"cpu":0.0287,"iowait":0.0003,"loadavg":0.53,"maxcpu":32},
    \\{"time":1796054520,"cpu":0.0228,"iowait":0.0004,"loadavg":0.88,"maxcpu":32}
    \\]}
;

fn points(a: Allocator, text: []const u8) ![]const Point {
    const v = try std.json.parseFromSliceLeaky(Value, a, text, .{});
    return parse(a, v.object.get("data").?);
}

test "Timeframe.of: the shortest that holds the window" {
    try testing.expectEqual(Timeframe.hour, Timeframe.of(600));
    try testing.expectEqual(Timeframe.hour, Timeframe.of(3600));
    try testing.expectEqual(Timeframe.day, Timeframe.of(3601));
    try testing.expectEqual(Timeframe.day, Timeframe.of(86400));
    try testing.expectEqual(Timeframe.week, Timeframe.of(7 * 86400));
}

test "parse: points without data or a time are dropped" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const p = try points(arena.allocator(), sample_guest);
    try testing.expectEqual(@as(usize, 6), p.len);
    try testing.expectEqual(@as(?u32, 2), p[0].maxcpu);
    const odd = try points(arena.allocator(), "{\"data\":[{\"time\":1e30,\"cpu\":0.5},{\"time\":5,\"cpu\":-1},{\"time\":6,\"cpu\":0.5,\"maxcpu\":1e30},{\"time\":7,\"cpu\":\"nan\"}]}");
    try testing.expectEqual(@as(usize, 1), odd.len);
    try testing.expectEqual(@as(?u32, null), odd[0].maxcpu);
}

test "summarize: peak and its step, average, busy steps, the window's edges" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const p = try points(arena.allocator(), sample_guest);
    const s = summarize(p, p, 1796054280, 1796054580, 0.3, 60);
    try testing.expectEqual(@as(?f64, 0.341), s.peak);
    try testing.expectEqual(@as(?i64, 1796054460), s.peak_at);
    try testing.expectEqual(@as(?u64, 60), s.step);
    try testing.expectEqual(@as(u64, 60), s.busy_seconds);
    try testing.expectEqual(@as(?u32, 2), s.maxcpu);
    // The step ending at `from` lies before the window; the one after `to` holds its end.
    try testing.expectApproxEqAbs(@as(f64, (0.022 + 0.022 + 0.341 + 0.245 + 0.023) / 5.0), s.average.?, 1e-12);
    const none = summarize(&.{}, &.{}, 0, 60, 0.5, 60);
    try testing.expectEqual(@as(?f64, null), none.peak);
    try testing.expectEqual(@as(u64, 0), none.busy_seconds);
    try testing.expectEqual(@as(?u64, 60), none.step);

    const n = try points(arena.allocator(), sample_node);
    const h = summarize(n, n, 1796054340, 1796054520, 0.5, 60);
    try testing.expectEqual(@as(?f64, 0.0287), h.peak);
    try testing.expectEqual(@as(?f64, 0.88), h.load_peak);
    try testing.expectEqual(@as(?u32, 32), h.maxcpu);
    try testing.expect(h.iowait != null);
}

test "summarize: MAX and AVERAGE apart, a 30-minute step, one point, sums that overflow" {
    const max = [_]Point{
        .{ .time = 1800, .cpu = 0.2, .maxcpu = 4 },
        .{ .time = 3600, .cpu = 0.9, .maxcpu = 4 },
        .{ .time = 5400, .cpu = 0.3, .maxcpu = 4 },
    };
    const avg = [_]Point{
        .{ .time = 1800, .cpu = 0.1, .iowait = 1e308 },
        .{ .time = 3600, .cpu = 0.6, .iowait = 1e308 },
        .{ .time = 5400, .cpu = 0.2 },
    };
    const s = summarize(&max, &avg, 0, 5400, 0.5, Timeframe.week.nominal());
    try testing.expectEqual(@as(?u64, 1800), s.step);
    try testing.expectEqual(@as(?f64, 0.9), s.peak);
    try testing.expectEqual(@as(?i64, 3600), s.peak_at);
    try testing.expectApproxEqAbs(@as(f64, 0.3), s.average.?, 1e-12);
    try testing.expectEqual(@as(u64, 1800), s.busy_seconds);
    try testing.expectEqual(@as(?u32, 4), s.maxcpu);
    try testing.expectEqual(@as(?f64, null), s.iowait);

    const one = [_]Point{.{ .time = 120, .cpu = 0.8, .maxcpu = 2 }};
    const o = summarize(&one, &one, 0, 120, 0.5, Timeframe.hour.nominal());
    try testing.expectEqual(@as(?u64, 60), o.step);
    try testing.expectEqual(@as(u64, 60), o.busy_seconds);
}
