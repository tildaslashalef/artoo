//! The history behind `artoo host top --since`: what kept the Proxmox
//! node busy over a past window, read from the watchdog. VictoriaMetrics
//! holds Proxmox's own metric export (node and guests, one point per
//! pvestatd cycle); Loki holds the guests' journals. This module builds
//! the queries and reads the answers; it never prints.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// Shortest and longest `--since` window, in seconds.
pub const min_since = 60;
pub const max_since = 7 * 86400;

/// On the watchdog itself: both listen beyond `localhost` only to the
/// guest pool and Proxmox.
pub const metrics_url = "http://localhost:8428/api/v1/query";

/// A guest counts as busy while above this share of its vCPUs.
pub const busy_share = 0.5;

/// A guest's journal is counted over `log_window` seconds ending
/// `log_after` seconds after its peak sample (a sample closes the cycle
/// before it).
pub const log_window = 60;
pub const log_after = 20;

/// Units shown per guest; the JSON keeps them all.
pub const shown_units = 3;

/// The logs script's limit per guest (its curl's `--max-time`).
pub const log_seconds_each = 5;

/// `10m`, `1h`, `2d` → seconds. Null for anything else (digits only:
/// no sign, no underscore); the caller checks the range.
pub fn parseSince(text: []const u8) ?u64 {
    if (text.len < 2) return null;
    const unit: u64 = switch (text[text.len - 1]) {
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        else => return null,
    };
    const digits = text[0 .. text.len - 1];
    if (digits.len > 6) return null;
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    const n = std.fmt.parseInt(u64, digits, 10) catch return null;
    return n * unit;
}

/// One MetricsQL query for the whole window, evaluated at its end: every
/// figure is a series tagged `stat`. Node series carry `host=<node>`,
/// guest series `nodename=<node>` plus `host=<VM name>` and `vmid`.
pub fn query(a: Allocator, node: []const u8, seconds: u64) ![]const u8 {
    const esc = try labelValue(a, node);
    const n = try std.fmt.allocPrint(a, "{{object=\"nodes\",host=\"{s}\"}}[{d}s]", .{ esc, seconds });
    const q = try std.fmt.allocPrint(a, "{{object=\"qemu\",nodename=\"{s}\"}}[{d}s]", .{ esc, seconds });
    return std.fmt.allocPrint(a,
        \\union(label_set(last_over_time(cpustat_cpus{[n]s}),"stat","cpus"),
        \\label_set(max_over_time(cpustat_cpu{[n]s}),"stat","peak"),
        \\label_set(tmax_over_time(cpustat_cpu{[n]s}),"stat","peak_at"),
        \\label_set(avg_over_time(cpustat_cpu{[n]s}),"stat","avg"),
        \\label_set(avg_over_time(cpustat_wait{[n]s}),"stat","iowait"),
        \\label_set(max_over_time(cpustat_avg1{[n]s}),"stat","load"),
        \\label_set(max_over_time(system_cpu{[q]s}),"stat","peak"),
        \\label_set(tmax_over_time(system_cpu{[q]s}),"stat","peak_at"),
        \\label_set(avg_over_time(system_cpu{[q]s}),"stat","avg"),
        \\label_set(share_gt_over_time(system_cpu{[q]s},{[busy]d}),"stat","busy"),
        \\label_set(tlast_over_time(system_cpu{[q]s}) - tfirst_over_time(system_cpu{[q]s}),"stat","span"),
        \\label_set(last_over_time(system_cpus{[q]s}),"stat","vcpus"))
    , .{ .n = n, .q = q, .busy = busy_share });
}

/// A PromQL string literal's content.
fn labelValue(a: Allocator, v: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (v) |ch| {
        if (ch == '"' or ch == '\\') try out.append(a, '\\');
        try out.append(a, ch);
    }
    return out.items;
}

pub const ParseError = error{ Malformed, OutOfMemory };

/// The node over the window: shares of all its threads.
pub const Host = struct {
    cpus: ?u32 = null,
    peak: ?f64 = null,
    peak_at: ?i64 = null,
    average: ?f64 = null,
    iowait: ?f64 = null,
    load_peak: ?f64 = null,
};

/// A guest over the window, in busy threads (1 = one thread), as top
/// counts: Proxmox's share of the guest's vCPUs times their number.
pub const Guest = struct {
    vmid: u32,
    name: []const u8,
    vcpus: ?u32 = null,
    peak: f64 = 0,
    peak_at: ?i64 = null,
    average: f64 = 0,
    /// Time above `busy_share` of its vCPUs: the share of its samples
    /// above it times the span they cover (not the window: a guest made,
    /// or a watchdog started, during the window covers less of it).
    busy_seconds: u64 = 0,
    /// Raw shares, scaled once `vcpus` is known.
    peak_share: ?f64 = null,
    average_share: ?f64 = null,
    busy_fraction: ?f64 = null,
    span: ?f64 = null,
};

pub const Metrics = struct {
    host: Host,
    /// Busiest peak first; guests idle the whole window are left out.
    guests: []const Guest,
    /// Every VMID with a series in the window, idle ones included.
    seen: []const u32,
};

/// How far outside the window a reported time may lie (clock skew, the
/// sample that closes the window) before it is dropped as nonsense.
const time_slack = 600;

/// The answer for the window `from`..`to` (Unix seconds). Numbers that
/// cannot be right (a time outside the window, a non-finite figure) are
/// dropped, never trusted.
pub fn parseMetrics(a: Allocator, text: []const u8, from: i64, to: i64) ParseError!Metrics {
    const root = std.json.parseFromSliceLeaky(Value, a, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => |e| return e,
        else => return error.Malformed,
    };
    if (root != .object) return error.Malformed;
    const status = root.object.get("status") orelse return error.Malformed;
    if (status != .string or !std.mem.eql(u8, status.string, "success")) return error.Malformed;
    const data = root.object.get("data") orelse return error.Malformed;
    if (data != .object) return error.Malformed;
    const result = data.object.get("result") orelse return error.Malformed;
    if (result != .array) return error.Malformed;

    var host: Host = .{};
    var guests: std.ArrayList(Guest) = .empty;
    for (result.array.items) |s| {
        if (s != .object) return error.Malformed;
        const metric = s.object.get("metric") orelse return error.Malformed;
        if (metric != .object) return error.Malformed;
        const stat = label(metric, "stat") orelse continue;
        const object = label(metric, "object") orelse continue;
        const v = sample(s) orelse continue;
        if (std.mem.eql(u8, object, "nodes")) {
            if (std.mem.eql(u8, stat, "cpus")) host.cpus = whole(u32, v);
            if (std.mem.eql(u8, stat, "peak")) host.peak = v;
            if (std.mem.eql(u8, stat, "peak_at")) host.peak_at = within(v, from, to);
            if (std.mem.eql(u8, stat, "avg")) host.average = v;
            if (std.mem.eql(u8, stat, "iowait")) host.iowait = v;
            if (std.mem.eql(u8, stat, "load")) host.load_peak = v;
            continue;
        }
        if (!std.mem.eql(u8, object, "qemu")) continue;
        const vmid = std.fmt.parseInt(u32, label(metric, "vmid") orelse continue, 10) catch continue;
        const name = label(metric, "host") orelse "";
        const g = for (guests.items) |*g| {
            if (g.vmid == vmid and std.mem.eql(u8, g.name, name)) break g;
        } else blk: {
            try guests.append(a, .{ .vmid = vmid, .name = name });
            break :blk &guests.items[guests.items.len - 1];
        };
        if (std.mem.eql(u8, stat, "vcpus")) g.vcpus = whole(u32, v);
        if (std.mem.eql(u8, stat, "peak")) g.peak_share = v;
        if (std.mem.eql(u8, stat, "peak_at")) g.peak_at = within(v, from, to);
        if (std.mem.eql(u8, stat, "avg")) g.average_share = v;
        if (std.mem.eql(u8, stat, "busy")) g.busy_fraction = v;
        if (std.mem.eql(u8, stat, "span")) g.span = v;
    }

    var seen: std.ArrayList(u32) = .empty;
    for (guests.items) |g| {
        if (std.mem.findScalar(u32, seen.items, g.vmid) == null) try seen.append(a, g.vmid);
    }
    const window: f64 = @floatFromInt(@max(to - from, 0));

    var kept: std.ArrayList(Guest) = .empty;
    for (guests.items) |g| {
        const share = g.peak_share orelse continue;
        if (share <= 0) continue;
        var out = g;
        const n: f64 = @floatFromInt(g.vcpus orelse 1);
        out.peak = share * n;
        out.average = (g.average_share orelse 0) * n;
        if (!std.math.isFinite(out.peak) or !std.math.isFinite(out.average)) continue;
        const busy = std.math.clamp(g.busy_fraction orelse 0, 0, 1);
        const span = std.math.clamp(g.span orelse 0, 0, window);
        out.busy_seconds = whole(u64, busy * span) orelse 0;
        try kept.append(a, out);
    }
    std.sort.insertion(Guest, kept.items, {}, busier);
    if (host.peak) |p| if (!std.math.isFinite(p)) {
        host.peak = null;
    };
    return .{ .host = host, .guests = kept.items, .seen = seen.items };
}

/// Busiest peak first, then average, then VMID.
pub fn busier(_: void, x: Guest, y: Guest) bool {
    if (x.peak != y.peak) return x.peak > y.peak;
    if (x.average != y.average) return x.average > y.average;
    return x.vmid < y.vmid;
}

fn label(metric: Value, name: []const u8) ?[]const u8 {
    const v = metric.object.get(name) orelse return null;
    return if (v == .string) v.string else null;
}

/// An instant vector's `[time, "value"]`; null when missing or not finite.
fn sample(s: Value) ?f64 {
    const pair = s.object.get("value") orelse return null;
    if (pair != .array or pair.array.items.len != 2) return null;
    const text = pair.array.items[1];
    if (text != .string) return null;
    const v = std.fmt.parseFloat(f64, text.string) catch return null;
    return if (std.math.isFinite(v)) v else null;
}

/// `v` rounded, when it fits `T`. The bound is exclusive: `maxInt` as a
/// float rounds up to a power of two that does not fit.
fn whole(comptime T: type, v: f64) ?T {
    const r = @round(v);
    if (!(r >= 0) or r >= @as(f64, @floatFromInt(std.math.maxInt(T)))) return null;
    return @intFromFloat(r);
}

/// A reported time, when it lies in the window (give or take `time_slack`).
fn within(v: f64, from: i64, to: i64) ?i64 {
    const t = whole(i64, v) orelse return null;
    if (t < from - time_slack or t > to + time_slack) return null;
    return t;
}

// ---------------------------------------------------------------- logs

/// Counts each listed guest's journal lines by systemd unit over the
/// `log_window` ending `log_after` past its peak. Reads `<host> <unix time>` lines on stdin;
/// anything else is skipped, so no value reaches the query unchecked. A
/// failed query prints `{}`.
pub const logs_script =
    \\while read -r host t; do
    \\  case "$host" in ''|*[!a-z0-9-]*) continue ;; esac
    \\  case "$t" in ''|*[!0-9]*) continue ;; esac
    \\  printf 'logs %s\n' "$host"
    \\  curl -fsS -G --max-time 5 http://localhost:3100/loki/api/v1/query --data-urlencode "query=sum by (unit) (count_over_time({host=\"$host\"}[60s]))" --data-urlencode "time=$t" || printf '{}'
    \\  printf '\n'
    \\done
    \\
;

/// Whether the script takes this name (it skips any other).
pub fn loggable(name: []const u8) bool {
    if (name.len == 0 or name.len > 63) return false;
    for (name) |ch| switch (ch) {
        'a'...'z', '0'...'9', '-' => {},
        else => return false,
    };
    return true;
}

/// The script's stdin: one line per guest it can look up.
pub fn logsInput(a: Allocator, guests: []const Guest) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (guests) |g| {
        const at = g.peak_at orelse continue;
        if (!loggable(g.name)) continue;
        try out.print(a, "{s} {d}\n", .{ g.name, at + log_after });
    }
    return out.items;
}

pub const Unit = struct {
    /// Empty for lines without a systemd unit (the kernel's, for one).
    unit: []const u8,
    lines: u64,
};

pub const Logs = struct {
    host: []const u8,
    /// Most lines first; null when Loki gave no answer.
    units: ?[]const Unit,
};

/// The script's answer. Never fails on a bad entry: that guest's units
/// are null.
pub fn parseLogs(a: Allocator, text: []const u8) ![]const Logs {
    var out: std.ArrayList(Logs) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "logs ")) continue;
        const host = line["logs ".len..];
        const body = lines.next() orelse "";
        try out.append(a, .{ .host = host, .units = try lokiUnits(a, body) });
    }
    return out.items;
}

fn lokiUnits(a: Allocator, body: []const u8) !?[]const Unit {
    const root = std.json.parseFromSliceLeaky(Value, a, body, .{}) catch |err| switch (err) {
        error.OutOfMemory => |e| return e,
        else => return null,
    };
    if (root != .object) return null;
    const status = root.object.get("status") orelse return null;
    if (status != .string or !std.mem.eql(u8, status.string, "success")) return null;
    const data = root.object.get("data") orelse return null;
    if (data != .object) return null;
    const result = data.object.get("result") orelse return null;
    if (result != .array) return null;
    var units: std.ArrayList(Unit) = .empty;
    for (result.array.items) |s| {
        if (s != .object) continue;
        const metric = s.object.get("metric") orelse continue;
        if (metric != .object) continue;
        const lines = whole(u64, sample(s) orelse continue) orelse continue;
        if (lines == 0) continue;
        try units.append(a, .{ .unit = label(metric, "unit") orelse "", .lines = lines });
    }
    std.sort.insertion(Unit, units.items, {}, struct {
        fn f(_: void, x: Unit, y: Unit) bool {
            if (x.lines != y.lines) return x.lines > y.lines;
            return std.mem.order(u8, x.unit, y.unit) == .lt;
        }
    }.f);
    return units.items;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// An answer as VictoriaMetrics gives it (names as stored: some rollups
/// keep `__name__`), for 1h on node `pve`.
pub const sample_metrics =
    \\{"status":"success","data":{"resultType":"vector","result":[
    \\{"metric":{"__name__":"cpustat_cpus","host":"pve","object":"nodes","stat":"cpus"},"value":[1796055000,"32"]},
    \\{"metric":{"host":"pve","object":"nodes","stat":"peak"},"value":[1796055000,"0.069"]},
    \\{"metric":{"host":"pve","object":"nodes","stat":"peak_at"},"value":[1796055000,"1796054450"]},
    \\{"metric":{"host":"pve","object":"nodes","stat":"avg"},"value":[1796055000,"0.01"]},
    \\{"metric":{"host":"pve","object":"nodes","stat":"iowait"},"value":[1796055000,"0.001"]},
    \\{"metric":{"__name__":"cpustat_avg1","host":"pve","object":"nodes","stat":"load"},"value":[1796055000,"1.16"]},
    \\{"metric":{"host":"naboo","nodename":"pve","object":"qemu","stat":"peak","vmid":"105"},"value":[1796055000,"0.05"]},
    \\{"metric":{"host":"naboo","nodename":"pve","object":"qemu","stat":"peak_at","vmid":"105"},"value":[1796055000,"1796053000"]},
    \\{"metric":{"host":"naboo","nodename":"pve","object":"qemu","stat":"avg","vmid":"105"},"value":[1796055000,"0.02"]},
    \\{"metric":{"host":"naboo","nodename":"pve","object":"qemu","stat":"busy","vmid":"105"},"value":[1796055000,"0"]},
    \\{"metric":{"host":"naboo","nodename":"pve","object":"qemu","stat":"span","vmid":"105"},"value":[1796055000,"3590"]},
    \\{"metric":{"__name__":"system_cpus","host":"naboo","nodename":"pve","object":"qemu","stat":"vcpus","vmid":"105"},"value":[1796055000,"2"]},
    \\{"metric":{"host":"dagobah","nodename":"pve","object":"qemu","stat":"peak","vmid":"104"},"value":[1796055000,"0.97"]},
    \\{"metric":{"host":"dagobah","nodename":"pve","object":"qemu","stat":"peak_at","vmid":"104"},"value":[1796055000,"1796054450"]},
    \\{"metric":{"host":"dagobah","nodename":"pve","object":"qemu","stat":"avg","vmid":"104"},"value":[1796055000,"0.02"]},
    \\{"metric":{"host":"dagobah","nodename":"pve","object":"qemu","stat":"busy","vmid":"104"},"value":[1796055000,"0.0083333"]},
    \\{"metric":{"host":"dagobah","nodename":"pve","object":"qemu","stat":"span","vmid":"104"},"value":[1796055000,"3600"]},
    \\{"metric":{"__name__":"system_cpus","host":"dagobah","nodename":"pve","object":"qemu","stat":"vcpus","vmid":"104"},"value":[1796055000,"2"]},
    \\{"metric":{"host":"ubuntu-2604","nodename":"pve","object":"qemu","stat":"peak","vmid":"9000"},"value":[1796055000,"0"]},
    \\{"metric":{"host":"ubuntu-2604","nodename":"pve","object":"qemu","stat":"vcpus","vmid":"9000"},"value":[1796055000,"1"]},
    \\{"metric":{"host":"odd","nodename":"pve","object":"qemu","stat":"peak","vmid":"x"},"value":[1796055000,"0.5"]},
    \\{"metric":{"host":"Bad Name","nodename":"pve","object":"qemu","stat":"peak","vmid":"110"},"value":[1796055000,"NaN"]}
    \\]},"stats":{"seriesFetched":"60","executionTimeMsec":3}}
;

/// The end of `sample_metrics`' window.
pub const sample_to: i64 = 1796055000;

/// The logs script's answer for dagobah and naboo; naboo's query failed.
pub const sample_logs =
    \\logs dagobah
    \\{"status":"success","data":{"resultType":"vector","result":[{"metric":{"unit":"init.scope"},"value":[1796054470,"3"]},{"metric":{"unit":"embedder.service"},"value":[1796054470,"12"]},{"metric":{"unit":"worker.service"},"value":[1796054470,"23"]},{"metric":{},"value":[1796054470,"1"]}]}}
    \\logs naboo
    \\{}
    \\
;

test "parseSince: minutes, hours, days; nothing else" {
    try testing.expectEqual(@as(?u64, 600), parseSince("10m"));
    try testing.expectEqual(@as(?u64, 3600), parseSince("1h"));
    try testing.expectEqual(@as(?u64, 172800), parseSince("2d"));
    try testing.expectEqual(@as(?u64, 0), parseSince("0m"));
    for ([_][]const u8{ "", "m", "10", "10s", "1H", "+1h", "1_0m", "-1h", "1.5h", " 1h", "9999999d" }) |bad|
        try testing.expectEqual(@as(?u64, null), parseSince(bad));
}

test "query: one union over the window, node escaped" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const q = try query(arena.allocator(), "pve", 3600);
    try testing.expect(std.mem.startsWith(u8, q, "union(label_set(last_over_time(cpustat_cpus{object=\"nodes\",host=\"pve\"}[3600s]),\"stat\",\"cpus\"),\n"));
    try testing.expect(std.mem.find(u8, q, "label_set(share_gt_over_time(system_cpu{object=\"qemu\",nodename=\"pve\"}[3600s],0.5),\"stat\",\"busy\")") != null);
    try testing.expect(std.mem.endsWith(u8, q, "label_set(last_over_time(system_cpus{object=\"qemu\",nodename=\"pve\"}[3600s]),\"stat\",\"vcpus\"))"));
    for (q) |ch| try testing.expect(ch < 0x80);
    const odd = try query(arena.allocator(), "p\"v\\e", 60);
    try testing.expect(std.mem.find(u8, odd, "host=\"p\\\"v\\\\e\"}[60s]") != null);
}

test "parseMetrics: host figures, guests in threads, busiest first, idle and broken series dropped" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const m = try parseMetrics(arena.allocator(), sample_metrics, sample_to - 3600, sample_to);
    try testing.expectEqual(@as(?u32, 32), m.host.cpus);
    try testing.expectEqual(@as(?f64, 0.069), m.host.peak);
    try testing.expectEqual(@as(?i64, 1796054450), m.host.peak_at);
    try testing.expectEqual(@as(?f64, 0.01), m.host.average);
    try testing.expectEqual(@as(?f64, 0.001), m.host.iowait);
    try testing.expectEqual(@as(?f64, 1.16), m.host.load_peak);
    try testing.expectEqual(@as(usize, 2), m.guests.len);
    const d = m.guests[0];
    try testing.expectEqualStrings("dagobah", d.name);
    try testing.expectEqual(@as(u32, 104), d.vmid);
    try testing.expectEqual(@as(?u32, 2), d.vcpus);
    try testing.expectApproxEqAbs(@as(f64, 1.94), d.peak, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 0.04), d.average, 1e-9);
    try testing.expectEqual(@as(u64, 30), d.busy_seconds);
    try testing.expectEqual(@as(?i64, 1796054450), d.peak_at);
    try testing.expectEqualStrings("naboo", m.guests[1].name);
    try testing.expectEqual(@as(u64, 0), m.guests[1].busy_seconds);
}

test "parseMetrics: a refused or unreadable answer is malformed; an empty one is not" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{
        "",
        "not json",
        "[]",
        "{\"status\":\"error\",\"errorType\":\"bad_data\",\"error\":\"unknown func\"}",
        "{\"status\":\"success\",\"data\":{}}",
        "{\"status\":\"success\",\"data\":{\"result\":[1]}}",
    }) |bad| try testing.expectError(error.Malformed, parseMetrics(a, bad, sample_to - 60, sample_to));
    const empty = try parseMetrics(a, "{\"status\":\"success\",\"data\":{\"resultType\":\"vector\",\"result\":[]}}", sample_to - 60, sample_to);
    try testing.expectEqual(@as(?f64, null), empty.host.peak);
    try testing.expectEqual(@as(usize, 0), empty.guests.len);
}

test "parseMetrics and parseLogs: hostile numbers are dropped, never trusted" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try parseMetrics(a,
        \\{"status":"success","data":{"result":[
        \\{"metric":{"host":"pve","object":"nodes","stat":"peak"},"value":[0,"Inf"]},
        \\{"metric":{"host":"pve","object":"nodes","stat":"peak_at"},"value":[0,"9223372036854775807"]},
        \\{"metric":{"host":"pve","object":"nodes","stat":"cpus"},"value":[0,"1e30"]},
        \\{"metric":{"host":"hoth","object":"qemu","stat":"peak","vmid":"106"},"value":[0,"1e308"]},
        \\{"metric":{"host":"hoth","object":"qemu","stat":"vcpus","vmid":"106"},"value":[0,"4"]},
        \\{"metric":{"host":"naboo","object":"qemu","stat":"peak","vmid":"105"},"value":[0,"0.5"]},
        \\{"metric":{"host":"naboo","object":"qemu","stat":"peak_at","vmid":"105"},"value":[0,"1796000000000"]},
        \\{"metric":{"host":"naboo","object":"qemu","stat":"busy","vmid":"105"},"value":[0,"7"]},
        \\{"metric":{"host":"naboo","object":"qemu","stat":"span","vmid":"105"},"value":[0,"1e300"]}
        \\]}}
    , sample_to - 3600, sample_to);
    try testing.expectEqual(@as(?f64, null), m.host.peak);
    try testing.expectEqual(@as(?i64, null), m.host.peak_at);
    try testing.expectEqual(@as(?u32, null), m.host.cpus);
    try testing.expectEqual(@as(usize, 1), m.guests.len);
    try testing.expectEqualStrings("naboo", m.guests[0].name);
    try testing.expectEqual(@as(?i64, null), m.guests[0].peak_at);
    try testing.expectEqual(@as(u64, 3600), m.guests[0].busy_seconds);
    try testing.expectEqual(@as(usize, 2), m.seen.len);

    const logs = try parseLogs(a, "logs hoth\n{\"status\":\"success\",\"data\":{\"result\":[{\"metric\":{\"unit\":\"a\"},\"value\":[0,\"1e20\"]},{\"metric\":{\"unit\":\"b\"},\"value\":[0,\"-3\"]},{\"metric\":{\"unit\":\"c\"},\"value\":[0,\"2\"]}]}}\n");
    try testing.expectEqual(@as(usize, 1), logs[0].units.?.len);
    try testing.expectEqualStrings("c", logs[0].units.?[0].unit);
}

test "logsInput: one line per guest the script accepts" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const in = try logsInput(arena.allocator(), &.{
        .{ .vmid = 104, .name = "dagobah", .peak_at = 100 },
        .{ .vmid = 105, .name = "Bad Name", .peak_at = 100 },
        .{ .vmid = 106, .name = "hoth" },
        .{ .vmid = 107, .name = "naboo", .peak_at = 200 },
    });
    try testing.expectEqualStrings("dagobah 120\nnaboo 220\n", in);
    for (logs_script) |ch| try testing.expect(ch < 0x80);
}

test "parseLogs: units by lines, a failed query is unknown" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const logs = try parseLogs(arena.allocator(), sample_logs);
    try testing.expectEqual(@as(usize, 2), logs.len);
    try testing.expectEqualStrings("dagobah", logs[0].host);
    const u = logs[0].units.?;
    try testing.expectEqual(@as(usize, 4), u.len);
    try testing.expectEqualStrings("worker.service", u[0].unit);
    try testing.expectEqual(@as(u64, 23), u[0].lines);
    try testing.expectEqualStrings("embedder.service", u[1].unit);
    try testing.expectEqualStrings("init.scope", u[2].unit);
    try testing.expectEqualStrings("", u[3].unit);
    try testing.expectEqualStrings("naboo", logs[1].host);
    try testing.expect(logs[1].units == null);
    try testing.expectEqual(@as(usize, 0), (try parseLogs(arena.allocator(), "")).len);
}
