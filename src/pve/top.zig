//! What keeps the Proxmox host busy, for `artoo host top`: one fixed
//! script read over root SSH samples hwmon temperatures and fans, each
//! VM's kvm PID, and two snapshots of the CPU counters of the host and of
//! every process. This module builds the script, parses its answer and
//! turns the two snapshots into shares of CPU. It never prints.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const min_interval = 1;
pub const max_interval = 10;

/// The remote script, fed to `sh -s` on stdin. ASCII; nothing is
/// interpolated but the interval (validated). Every process's utime and
/// stime come from `/proc/<pid>/stat`, its command taken from between the
/// first ` (` and the last `) `, so a command holding spaces or
/// parentheses parses. The numbers are printed as read (no arithmetic in
/// awk: old mawk prints large integers in exponent form).
pub fn script(arena: Allocator, interval: u8) ![]const u8 {
    std.debug.assert(interval >= min_interval and interval <= max_interval);
    return std.fmt.allocPrint(arena,
        \\set -u
        \\export LC_ALL=C
        \\echo 'artoo-top 1'
        \\echo "ncpu $(grep -c '^cpu[0-9]' /proc/stat)"
        \\read -r l1 l5 l15 rest < /proc/loadavg && echo "load $l1 $l5 $l15"
        \\for d in /sys/class/hwmon/hwmon*; do
        \\  [ -d "$d" ] || continue
        \\  h=${{d##*/}}
        \\  n=$(cat "$d/name" 2>/dev/null) || n=
        \\  [ -n "$n" ] || n=unknown
        \\  for t in "$d"/temp*_input; do
        \\    [ -r "$t" ] || continue
        \\    v=$(cat "$t" 2>/dev/null) || continue
        \\    [ -n "$v" ] || continue
        \\    b=${{t%_input}}
        \\    x=$(cat "${{b}}_max" 2>/dev/null) || x=
        \\    [ -n "$x" ] || x=-
        \\    c=$(cat "${{b}}_crit" 2>/dev/null) || c=
        \\    [ -n "$c" ] || c=-
        \\    l=$(cat "${{b}}_label" 2>/dev/null) || l=
        \\    [ -n "$l" ] || l=${{b##*/}}
        \\    echo "temp $h $n $v $x $c $l"
        \\  done
        \\  for f in "$d"/fan*_input; do
        \\    [ -r "$f" ] || continue
        \\    v=$(cat "$f" 2>/dev/null) || continue
        \\    [ -n "$v" ] || continue
        \\    b=${{f%_input}}
        \\    l=$(cat "${{b}}_label" 2>/dev/null) || l=
        \\    [ -n "$l" ] || l=${{b##*/}}
        \\    echo "fan $h $n $v $l"
        \\  done
        \\done
        \\for f in /var/run/qemu-server/*.pid; do
        \\  [ -r "$f" ] || continue
        \\  i=${{f##*/}}
        \\  p=$(cat "$f" 2>/dev/null) || continue
        \\  echo "vm ${{i%.pid}} $p"
        \\done
        \\sample() {{
        \\  echo "sample $1"
        \\  head -n 1 /proc/stat
        \\  for s in /proc/[0-9]*/stat; do read -r line 2>/dev/null <"$s" && printf '%s\n' "$line"; done | awk '{{ if (!match($0, /.*\) /)) next; r = substr($0, RLENGTH + 1); split(r, f, " "); if (f[12] + f[13] == 0) next; h = substr($0, 1, RLENGTH - 2); i = index(h, " ("); if (i == 0) next; print "p", substr(h, 1, i - 1), f[12], f[13], substr(h, i + 2) }}'
        \\}}
        \\sample 0
        \\sleep {d}
        \\sample 1
        \\echo end
        \\
    , .{interval});
}

pub const Temp = struct {
    /// The hwmon directory (`hwmon3`), which tells chips of one name apart.
    hwmon: []const u8,
    chip: []const u8,
    label: []const u8,
    celsius: f64,
    max: ?f64,
    crit: ?f64,

    pub const Level = enum { ok, warning, critical };

    /// Judged by the chip's own limits only; none means no judgement.
    pub fn level(t: Temp) Level {
        if (t.crit) |c| if (t.celsius >= c) return .critical;
        if (t.max) |m| if (t.celsius >= m) return .warning;
        return .ok;
    }
};

pub const Fan = struct {
    hwmon: []const u8,
    chip: []const u8,
    label: []const u8,
    rpm: u64,
};

/// `/proc/stat`'s `cpu` line: ticks summed over every CPU.
pub const Ticks = struct {
    total: u64 = 0,
    idle: u64 = 0,
    iowait: u64 = 0,
};

pub const Proc = struct {
    pid: u32,
    /// utime + stime, in ticks.
    ticks: u64,
    comm: []const u8,
};

pub const Sample = struct {
    cpu: Ticks = .{},
    procs: []const Proc = &.{},
};

pub const VmPid = struct { vmid: u32, pid: u32 };

pub const Raw = struct {
    ncpu: u32,
    load: [3]?f64 = .{ null, null, null },
    temps: []const Temp,
    fans: []const Fan,
    vms: []const VmPid,
    before: Sample,
    after: Sample,
};

pub const ParseError = error{Malformed} || Allocator.Error;

/// The script's answer. Lines it does not know are skipped; a missing
/// version line, CPU count, sample or `end` (a cut answer) is malformed.
pub fn parse(arena: Allocator, text: []const u8) ParseError!Raw {
    var temps: std.ArrayList(Temp) = .empty;
    var fans: std.ArrayList(Fan) = .empty;
    var vms: std.ArrayList(VmPid) = .empty;
    var procs: [2]std.ArrayList(Proc) = .{ .empty, .empty };
    var cpu: [2]?Ticks = .{ null, null };
    var ncpu: ?u32 = null;
    var load: [3]?f64 = .{ null, null, null };
    var versioned = false;
    var ended = false;
    var cur: ?usize = null;

    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        const word = it.next() orelse continue;
        if (std.mem.eql(u8, word, "artoo-top")) {
            versioned = std.mem.eql(u8, it.next() orelse "", "1");
        } else if (std.mem.eql(u8, word, "ncpu")) {
            ncpu = std.fmt.parseInt(u32, it.next() orelse "", 10) catch null;
        } else if (std.mem.eql(u8, word, "load")) {
            for (&load) |*l| {
                const v = std.fmt.parseFloat(f64, it.next() orelse "") catch null;
                l.* = if (v) |x| (if (std.math.isFinite(x) and x >= 0) x else null) else null;
            }
        } else if (std.mem.eql(u8, word, "temp")) {
            const hwmon = it.next() orelse continue;
            const chip = it.next() orelse continue;
            const v = std.fmt.parseInt(i64, it.next() orelse "", 10) catch continue;
            const max = milli(it.next() orelse "-");
            const crit = milli(it.next() orelse "-");
            try temps.append(arena, .{
                .hwmon = hwmon,
                .chip = chip,
                .label = std.mem.trim(u8, it.rest(), " "),
                .celsius = @as(f64, @floatFromInt(v)) / 1000,
                .max = max,
                .crit = crit,
            });
        } else if (std.mem.eql(u8, word, "fan")) {
            const hwmon = it.next() orelse continue;
            const chip = it.next() orelse continue;
            const rpm = std.fmt.parseInt(u64, it.next() orelse "", 10) catch continue;
            try fans.append(arena, .{ .hwmon = hwmon, .chip = chip, .label = std.mem.trim(u8, it.rest(), " "), .rpm = rpm });
        } else if (std.mem.eql(u8, word, "vm")) {
            const vmid = std.fmt.parseInt(u32, it.next() orelse "", 10) catch continue;
            const pid = std.fmt.parseInt(u32, it.next() orelse "", 10) catch continue;
            try vms.append(arena, .{ .vmid = vmid, .pid = pid });
        } else if (std.mem.eql(u8, word, "sample")) {
            const n = std.fmt.parseInt(usize, it.next() orelse "", 10) catch return error.Malformed;
            if (n > 1) return error.Malformed;
            cur = n;
        } else if (std.mem.eql(u8, word, "cpu")) {
            const i = cur orelse continue;
            cpu[i] = ticks(&it) orelse return error.Malformed;
        } else if (std.mem.eql(u8, word, "p")) {
            const i = cur orelse continue;
            const pid = std.fmt.parseInt(u32, it.next() orelse "", 10) catch continue;
            const ut = std.fmt.parseInt(u64, it.next() orelse "", 10) catch continue;
            const st = std.fmt.parseInt(u64, it.next() orelse "", 10) catch continue;
            const comm = std.mem.trim(u8, it.rest(), " ");
            try procs[i].append(arena, .{ .pid = pid, .ticks = ut +| st, .comm = comm });
        } else if (std.mem.eql(u8, word, "end")) {
            ended = true;
        }
    }
    if (!versioned or !ended) return error.Malformed;
    // The shell's glob lists hwmon10 before hwmon2: put chips in hwmon order.
    std.sort.insertion(Temp, temps.items, {}, struct {
        fn lt(_: void, x: Temp, y: Temp) bool {
            return hwmonIndex(x.hwmon) < hwmonIndex(y.hwmon);
        }
    }.lt);
    std.sort.insertion(Fan, fans.items, {}, struct {
        fn lt(_: void, x: Fan, y: Fan) bool {
            return hwmonIndex(x.hwmon) < hwmonIndex(y.hwmon);
        }
    }.lt);
    const n = ncpu orelse return error.Malformed;
    if (n == 0) return error.Malformed;
    return .{
        .ncpu = n,
        .load = load,
        .temps = temps.items,
        .fans = fans.items,
        .vms = vms.items,
        .before = .{ .cpu = cpu[0] orelse return error.Malformed, .procs = procs[0].items },
        .after = .{ .cpu = cpu[1] orelse return error.Malformed, .procs = procs[1].items },
    };
}

/// `hwmon12` → 12; anything else sorts last.
pub fn hwmonIndex(name: []const u8) u32 {
    if (!std.mem.startsWith(u8, name, "hwmon")) return std.math.maxInt(u32);
    return std.fmt.parseInt(u32, name["hwmon".len..], 10) catch std.math.maxInt(u32);
}

/// A limit at or above 200 °C is a placeholder, not a limit.
const max_limit_milli = 200_000;

fn milli(word: []const u8) ?f64 {
    const v = std.fmt.parseInt(i64, word, 10) catch return null;
    // Chips report a limit they do not have as 0 or as a placeholder
    // (an NVMe's second sensor: 65261850, from 0xFFFF kelvin).
    if (v <= 0 or v >= max_limit_milli) return null;
    return @as(f64, @floatFromInt(v)) / 1000;
}

/// `user nice system idle iowait irq softirq steal [guest guest_nice]`.
/// Guest time is already counted in user and nice, so it is not added.
fn ticks(it: *std.mem.TokenIterator(u8, .scalar)) ?Ticks {
    var f: [8]u64 = undefined;
    for (&f) |*x| x.* = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
    var total: u64 = 0;
    for (f) |x| total +|= x;
    return .{ .total = total, .idle = f[3], .iowait = f[4] };
}

/// One row of the result: a VM's kvm process, or every other process
/// sharing a command name (kernel workers grouped by their stem).
pub const Group = struct {
    /// The command (`kvm` for a VM).
    command: []const u8,
    vmid: ?u32,
    /// Busy threads: 1.0 is one thread fully busy (top's 100%).
    threads: f64,
    /// Processes in the group at the second sample.
    procs: u32,
};

pub const Usage = struct {
    /// Shares of all host threads over the interval.
    busy: f64,
    iowait: f64,
    groups: []const Group,
};

/// The two samples as shares: host busy and iowait, and every group with
/// CPU time in the interval, busiest first. A process seen only in the
/// second sample started during it, so all its time counts; a process
/// whose counter went backwards is a reused PID and counts from zero.
pub fn usage(arena: Allocator, raw: Raw) Allocator.Error!Usage {
    const dt = raw.after.cpu.total -| raw.before.cpu.total;
    if (dt == 0) return .{ .busy = 0, .iowait = 0, .groups = &.{} };
    const total: f64 = @floatFromInt(dt);
    const idle = (raw.after.cpu.idle -| raw.before.cpu.idle) +| (raw.after.cpu.iowait -| raw.before.cpu.iowait);
    const busy = 1 - @min(@as(f64, @floatFromInt(idle)) / total, 1);
    const iowait = @min(@as(f64, @floatFromInt(raw.after.cpu.iowait -| raw.before.cpu.iowait)) / total, 1);
    // One thread's ticks over the interval.
    const per_thread = total / @as(f64, @floatFromInt(raw.ncpu));

    var before: std.AutoHashMapUnmanaged(u32, u64) = .empty;
    for (raw.before.procs) |p| try before.put(arena, p.pid, p.ticks);
    var vm_of: std.AutoHashMapUnmanaged(u32, u32) = .empty;
    for (raw.vms) |v| try vm_of.put(arena, v.pid, v.vmid);

    var index: std.StringHashMapUnmanaged(usize) = .empty;
    var groups: std.ArrayList(Group) = .empty;
    var spent: std.ArrayList(u64) = .empty;
    for (raw.after.procs) |p| {
        const prev = before.get(p.pid) orelse 0;
        const d = if (p.ticks >= prev) p.ticks - prev else p.ticks;
        const vmid = vm_of.get(p.pid);
        const key = if (vmid) |id| try std.fmt.allocPrint(arena, "\x00vm{d}", .{id}) else stem(p.comm);
        const gop = try index.getOrPut(arena, key);
        if (!gop.found_existing) {
            gop.value_ptr.* = groups.items.len;
            try groups.append(arena, .{ .command = if (vmid != null) p.comm else stem(p.comm), .vmid = vmid, .threads = 0, .procs = 0 });
            try spent.append(arena, 0);
        }
        groups.items[gop.value_ptr.*].procs += 1;
        spent.items[gop.value_ptr.*] +|= d;
    }
    var out: std.ArrayList(Group) = .empty;
    for (groups.items, spent.items) |g, s| {
        if (s == 0) continue;
        var one = g;
        one.threads = @as(f64, @floatFromInt(s)) / per_thread;
        try out.append(arena, one);
    }
    std.mem.sort(Group, out.items, {}, struct {
        fn gt(_: void, a: Group, b: Group) bool {
            if (a.threads != b.threads) return a.threads > b.threads;
            return std.mem.lessThan(u8, a.command, b.command);
        }
    }.gt);
    return .{ .busy = busy, .iowait = iowait, .groups = out.items };
}

/// A kernel worker's stem: `kworker/3:1-events` → `kworker`,
/// `ksoftirqd/3` → `ksoftirqd`. Other names stay whole.
pub fn stem(comm: []const u8) []const u8 {
    const slash = std.mem.findScalar(u8, comm, '/') orelse return comm;
    return if (slash == 0) comm else comm[0..slash];
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

pub const sample_answer =
    \\artoo-top 1
    \\ncpu 4
    \\load 3.10 2.50 1.20
    \\temp hwmon1 k10temp 81250 - - Tctl
    \\temp hwmon2 nvme 52850 84850 89850 Composite
    \\temp hwmon2 nvme 46900 65261850 - Sensor 2
    \\temp hwmon3 nvme 91000 84850 89850 Composite
    \\fan hwmon4 nct6798 2400 fan2
    \\temp hwmon10 acpitz 40000 - - temp1
    \\vm 104 2001
    \\vm 105 2002
    \\sample 0
    \\cpu  1000 0 200 8000 100 0 0 0 500 0
    \\p 1 50 50 systemd
    \\p 2001 10000 2000 kvm
    \\p 2002 500 0 kvm
    \\p 30 0 0 kworker/3:1-events
    \\p 31 5 0 kworker/u32:2
    \\p 40 100 0 Web (Content) x
    \\p 77 900 0 gone
    \\sample 1
    \\cpu  1300 0 300 8360 140 0 0 0 600 0
    \\p 1 50 50 systemd
    \\p 2001 10300 2100 kvm
    \\p 2002 520 0 kvm
    \\p 30 0 20 kworker/3:1-events
    \\p 31 15 0 kworker/u32:2
    \\p 40 130 0 Web (Content) x
    \\p 88 40 0 apt-get
    \\end
    \\
;

test "parse: every line kind, labels with spaces, commands with parentheses" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const r = try parse(a.allocator(), sample_answer);
    try testing.expectEqual(@as(u32, 4), r.ncpu);
    try testing.expectEqual(@as(?f64, 3.10), r.load[0]);
    try testing.expectEqual(@as(usize, 5), r.temps.len);
    try testing.expectEqualStrings("hwmon10", r.temps[4].hwmon);
    try testing.expectEqualStrings("Tctl", r.temps[0].label);
    try testing.expectEqual(@as(?f64, null), r.temps[0].max);
    try testing.expectEqual(@as(f64, 52.85), r.temps[1].celsius);
    try testing.expectEqual(@as(?f64, 84.85), r.temps[1].max);
    try testing.expectEqualStrings("Sensor 2", r.temps[2].label);
    try testing.expectEqual(@as(?f64, null), r.temps[2].max);
    try testing.expectEqual(Temp.Level.ok, r.temps[1].level());
    try testing.expectEqual(Temp.Level.critical, r.temps[3].level());
    try testing.expectEqual(@as(u64, 2400), r.fans[0].rpm);
    try testing.expectEqual(@as(usize, 2), r.vms.len);
    try testing.expectEqualStrings("Web (Content) x", r.after.procs[5].comm);
    try testing.expectEqual(@as(u64, 12400), r.after.procs[1].ticks);
}

test "parse: a cut or unversioned answer is malformed" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const cut = sample_answer[0..std.mem.find(u8, sample_answer, "sample 1").?];
    try testing.expectError(error.Malformed, parse(a.allocator(), cut));
    try testing.expectError(error.Malformed, parse(a.allocator(), "ncpu 4\nend\n"));
    try testing.expectError(error.Malformed, parse(a.allocator(), "artoo-top 1\nncpu 0\nsample 0\ncpu 1 1 1 1 1 1 1 1\nsample 1\ncpu 1 1 1 1 1 1 1 1\nend\n"));
    try testing.expectError(error.Malformed, parse(a.allocator(), "artoo-top 1\nncpu 2\nsample 0\ncpu 1 2\nend\n"));
}

test "usage: host shares, VMs by kvm PID, workers grouped, busiest first" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const u = try usage(a.allocator(), try parse(a.allocator(), sample_answer));
    // total delta 300+100+360+40+100(guest not counted: 8 fields) = 800
    // user 300, system 100, idle 360, iowait 40 → busy (800-400)/800.
    try testing.expectEqual(@as(f64, 0.5), u.busy);
    try testing.expectEqual(@as(f64, 0.05), u.iowait);
    // One thread = 800 / 4 = 200 ticks.
    try testing.expectEqual(@as(usize, 5), u.groups.len);
    try testing.expectEqualStrings("kvm", u.groups[0].command);
    try testing.expectEqual(@as(?u32, 104), u.groups[0].vmid);
    try testing.expectEqual(@as(f64, 2.0), u.groups[0].threads);
    // apt-get started during the interval: all of its 40 ticks.
    try testing.expectEqualStrings("apt-get", u.groups[1].command);
    try testing.expectEqual(@as(f64, 0.2), u.groups[1].threads);
    // A tie is ordered by name.
    try testing.expectEqualStrings("Web (Content) x", u.groups[2].command);
    try testing.expectEqual(@as(f64, 0.15), u.groups[2].threads);
    try testing.expectEqualStrings("kworker", u.groups[3].command);
    try testing.expectEqual(@as(?u32, 105), u.groups[4].vmid);
    // kworker: two processes, 20 + 10 ticks.
    try testing.expectEqual(@as(u32, 2), u.groups[3].procs);
    try testing.expectEqual(@as(f64, 0.15), u.groups[3].threads);
    // systemd spent nothing; the vanished process is not counted.
    for (u.groups) |g| try testing.expect(!std.mem.eql(u8, g.command, "systemd") and !std.mem.eql(u8, g.command, "gone"));
}

test "usage: a reused PID counts from zero; no elapsed ticks is all idle" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const raw: Raw = .{
        .ncpu = 1,
        .temps = &.{},
        .fans = &.{},
        .vms = &.{},
        .before = .{ .cpu = .{ .total = 100 }, .procs = &.{.{ .pid = 9, .ticks = 500, .comm = "old" }} },
        .after = .{ .cpu = .{ .total = 200 }, .procs = &.{.{ .pid = 9, .ticks = 30, .comm = "new" }} },
    };
    const u = try usage(a.allocator(), raw);
    try testing.expectEqual(@as(f64, 0.3), u.groups[0].threads);
    var same = raw;
    same.after.cpu = raw.before.cpu;
    try testing.expectEqual(@as(usize, 0), (try usage(a.allocator(), same)).groups.len);
}

test "stem and script" {
    try testing.expectEqualStrings("kworker", stem("kworker/3:1-events"));
    try testing.expectEqualStrings("ksoftirqd", stem("ksoftirqd/3"));
    try testing.expectEqualStrings("/init", stem("/init"));
    try testing.expectEqualStrings("z_wr_iss", stem("z_wr_iss"));
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const s = try script(a.allocator(), 2);
    for (s) |c| try testing.expect(c < 0x80);
    try testing.expect(std.mem.find(u8, s, "\nsleep 2\nsample 1\necho end\n") != null);
    try testing.expect(std.mem.find(u8, s, "h=${d##*/}") != null);
    try testing.expect(std.mem.find(u8, s, "print \"p\", substr(h, 1, i - 1), f[12], f[13], substr(h, i + 2) }'") != null);
    // One line per stat file, its first only: a newline in a command name
    // cannot pass a second line off as another process.
    try testing.expect(std.mem.find(u8, s, "read -r line 2>/dev/null <\"$s\" && printf '%s\\n' \"$line\"; done | awk") != null);
    try testing.expect(std.mem.find(u8, s, "\\\\") == null);
    try testing.expect(std.mem.find(u8, s, "if (f[12] + f[13] == 0) next;") != null);
}
