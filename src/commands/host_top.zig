//! `artoo host top`: what keeps the Proxmox node busy — host CPU and
//! iowait, hwmon temperatures and fans, running tasks, and the busiest
//! processes, a VM's kvm process named by its guest. Read-only: one fixed
//! script over root SSH samples the host; the API names the guests and
//! lists running tasks.

const std = @import("std");
const app = @import("../app.zig");
const cli = @import("../cli.zig");
const ui = @import("../ui.zig");
const pve = @import("../pve/client.zig");
const ssh = @import("../pve/ssh.zig");
const top_data = @import("../pve/top.zig");
const vms = @import("../pve/vm.zig");
const task = @import("task.zig");
const k = @import("node.zig");

const Context = app.Context;

const default_limit = 15;
const default_interval = 2;

pub const top = struct {
    pub const name = "top";
    pub const summary = "Show what keeps the Proxmox node busy: CPU, temperatures, processes by guest";
    pub const details =
        \\Samples the node for a moment and shows what keeps it busy: when the
        \\fans are loud or the load is high. Read-only.
        \\
        \\Over root SSH (pve.ssh_host, pve.ssh_identity), one fixed script reads
        \\the temperatures and fan speeds the kernel exposes (/sys/class/hwmon),
        \\then every process's CPU time twice, --interval seconds apart. The
        \\VMs' pid files mark each guest's kvm process, which the API names; the
        \\API also lists running tasks (a backup or a disk import shows there).
        \\
        \\CPU per row is counted as top does: 100% is one thread fully busy, so
        \\a guest using two vCPUs shows 200%. The host line is the share of all
        \\threads, iowait counted as idle. Processes sharing a command name
        \\are one row with their process count; a name is cut at its first /,
        \\so kernel workers of one kind group (kworker/3:1 under kworker). A temperature is marked only against the
        \\chip's own max and crit; without them it is shown as read. Many boards
        \\expose no fan speed without an extra kernel module.
    ;
    pub const flags = [_]cli.Flag{
        .{ .long = "limit", .short = 'l', .kind = .int, .metavar = "N", .default = "15", .help = "Rows of processes, 1-100" },
        .{ .long = "interval", .short = 'i', .kind = .int, .metavar = "SECONDS", .default = "2", .help = "Sample length, 1-10 seconds" },
    };
    pub const examples = [_][]const u8{ "artoo host top", "artoo host top -i 5 -l 30", "artoo host top -o json" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const limit = args.int("limit") orelse default_limit;
        if (limit < 1 or limit > 100) return ctx.fail(error.Usage, "--limit must be 1-100, got {d}", .{limit});
        const interval = args.int("interval") orelse default_interval;
        if (interval < top_data.min_interval or interval > top_data.max_interval)
            return ctx.fail(error.Usage, "--interval must be {d}-{d} seconds, got {d}", .{ top_data.min_interval, top_data.max_interval, interval });

        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const guests = try vms.list(&c);
        const running = try task.list(&c, 50, .running);

        ctx.busy("sampling for {d}s", .{interval});
        const answer = try ssh.read(ctx, try top_data.script(ctx.arena, @intCast(interval)), "the sampling script");
        const raw = top_data.parse(ctx.arena, answer) catch |err| switch (err) {
            error.OutOfMemory => |e| return e,
            error.Malformed => return ctx.fail(error.Protocol, "the sampling script's answer from Proxmox is incomplete or unreadable", .{}),
        };
        const use = try top_data.usage(ctx.arena, raw);
        const groups = use.groups[0..@min(use.groups.len, @as(usize, @intCast(limit)))];

        const view = try build(ctx, c.node, raw, use, groups, guests, running);
        if (ctx.json()) return ui.json.envelope(ctx.out, .pve, view, .{
            .collected_at = ctx.ui.now,
            .interval_seconds = interval,
            .cpu_unit = "cpu and iowait: fraction of host threads; processes[].threads: busy threads (1 = one thread)",
        });
        try k.header(ctx, &c);
        try render(ctx, view);
    }
};

// ---------------------------------------------------------------- view

const Temperature = struct {
    sensor: []const u8,
    chip: []const u8,
    hwmon: []const u8,
    label: []const u8,
    celsius: f64,
    max: ?f64,
    crit: ?f64,
    level: top_data.Temp.Level,
};

const FanView = struct {
    sensor: []const u8,
    chip: []const u8,
    hwmon: []const u8,
    label: []const u8,
    rpm: u64,
};

const TaskView = struct {
    handle: []const u8,
    upid: []const u8,
    user: []const u8,
    start: ?i64,
};

const Row = struct {
    command: []const u8,
    vmid: ?u32,
    guest: ?[]const u8,
    threads: f64,
    procs: u32,
};

const View = struct {
    node: []const u8,
    /// The host's CPU threads.
    cpus: u32,
    cpu: f64,
    iowait: f64,
    load: [3]?f64,
    temperatures: []const Temperature,
    fans: []const FanView,
    tasks: []const TaskView,
    processes: []const Row,
};

fn build(ctx: *Context, node: []const u8, raw: top_data.Raw, use: top_data.Usage, groups: []const top_data.Group, guests: []const vms.Vm, running: []const task.Task) !View {
    const a = ctx.arena;
    const temps = try a.alloc(Temperature, raw.temps.len);
    for (raw.temps, temps) |t, *v| v.* = .{
        .sensor = try sensorName(ctx, raw, t.hwmon, t.chip, t.label),
        .chip = try k.clean(ctx, t.chip),
        .hwmon = try k.clean(ctx, t.hwmon),
        .label = try k.clean(ctx, t.label),
        .celsius = t.celsius,
        .max = t.max,
        .crit = t.crit,
        .level = t.level(),
    };
    const fans = try a.alloc(FanView, raw.fans.len);
    for (raw.fans, fans) |f, *v| v.* = .{
        .sensor = try sensorName(ctx, raw, f.hwmon, f.chip, f.label),
        .chip = try k.clean(ctx, f.chip),
        .hwmon = try k.clean(ctx, f.hwmon),
        .label = try k.clean(ctx, f.label),
        .rpm = f.rpm,
    };
    const tasks = try a.alloc(TaskView, running.len);
    for (running, tasks) |t, *v| v.* = .{
        .handle = try k.clean(ctx, t.handle),
        .upid = try k.clean(ctx, t.upid),
        .user = try k.clean(ctx, t.user),
        .start = t.start,
    };
    const rows = try a.alloc(Row, groups.len);
    for (groups, rows) |g, *r| {
        const guest: ?[]const u8 = if (g.vmid) |id| for (guests) |vm| {
            if (vm.vmid == id) break try k.clean(ctx, vm.name);
        } else null else null;
        r.* = .{ .command = try k.clean(ctx, g.command), .vmid = g.vmid, .guest = guest, .threads = g.threads, .procs = g.procs };
    }
    return .{
        .node = try k.clean(ctx, node),
        .cpus = raw.ncpu,
        .cpu = use.busy,
        .iowait = use.iowait,
        .load = raw.load,
        .temperatures = temps,
        .fans = fans,
        .tasks = tasks,
        .processes = rows,
    };
}

/// `k10temp Tctl`; when several hwmon devices share a chip name (two
/// NVMe drives), the chip is numbered in hwmon order: `nvme 2 Composite`.
fn sensorName(ctx: *Context, raw: top_data.Raw, hwmon: []const u8, chip: []const u8, label: []const u8) ![]const u8 {
    var seen: std.ArrayList([]const u8) = .empty;
    var nth: ?usize = null;
    const Each = struct { hwmon: []const u8, chip: []const u8 };
    var all: std.ArrayList(Each) = .empty;
    for (raw.temps) |t| try all.append(ctx.arena, .{ .hwmon = t.hwmon, .chip = t.chip });
    for (raw.fans) |f| try all.append(ctx.arena, .{ .hwmon = f.hwmon, .chip = f.chip });
    for (all.items) |e| {
        if (!std.mem.eql(u8, e.chip, chip)) continue;
        const known = for (seen.items) |s| {
            if (std.mem.eql(u8, s, e.hwmon)) break true;
        } else false;
        if (known) continue;
        try seen.append(ctx.arena, e.hwmon);
        if (std.mem.eql(u8, e.hwmon, hwmon)) nth = seen.items.len;
    }
    const c = try k.clean(ctx, chip);
    const l = try k.clean(ctx, label);
    if (seen.items.len > 1) return std.fmt.allocPrint(ctx.arena, "{s} {d} {s}", .{ c, nth orelse 0, l });
    return std.fmt.allocPrint(ctx.arena, "{s} {s}", .{ c, l });
}

// ---------------------------------------------------------------- render

fn render(ctx: *Context, v: View) !void {
    const a = ctx.arena;
    const deg = ctx.ui.glyphs.celsius;

    var host: std.ArrayList(ui.blocks.Field) = .empty;
    try host.append(a, .{ .key = "CPU", .value = try std.fmt.allocPrint(a, "{f} of {d} threads, iowait {f}", .{ ui.values.percent(v.cpu), v.cpus, ui.values.percent(v.iowait) }) });
    try host.append(a, .{ .key = "Load", .value = if (v.load[0] != null)
        try std.fmt.allocPrint(a, "{d:.2}  {d:.2}  {d:.2}  (1, 5, 15 min)", .{ v.load[0].?, v.load[1] orelse 0, v.load[2] orelse 0 })
    else
        "--" });

    var sensors: std.ArrayList(ui.blocks.Field) = .empty;
    for (v.temperatures) |t| {
        var text: std.ArrayList(u8) = .empty;
        try text.print(a, "{d:.1}{s}", .{ t.celsius, deg });
        if (t.max != null or t.crit != null) {
            try text.appendSlice(a, "  (");
            if (t.max) |m| try text.print(a, "max {d:.1}{s}", .{ m, deg });
            if (t.max != null and t.crit != null) try text.appendSlice(a, ", ");
            if (t.crit) |cr| try text.print(a, "crit {d:.1}{s}", .{ cr, deg });
            try text.appendSlice(a, ")");
        }
        try sensors.append(a, .{ .key = t.sensor, .value = text.items, .role = switch (t.level) {
            .ok => .text,
            .warning => .warn,
            .critical => .fail,
        } });
    }
    for (v.fans) |f| try sensors.append(a, .{ .key = f.sensor, .value = try std.fmt.allocPrint(a, "{d} rpm", .{f.rpm}) });
    if (v.temperatures.len == 0) try sensors.append(a, .{ .key = "Temperatures", .value = "none exposed", .role = .muted });
    if (v.fans.len == 0) try sensors.append(a, .{ .key = "Fans", .value = "none exposed", .role = .muted });

    var tasks: std.ArrayList(ui.blocks.Field) = .empty;
    for (v.tasks) |t| try tasks.append(a, .{
        .key = t.handle,
        .value = try std.fmt.allocPrint(a, "{s}, running {f}", .{ t.user, ui.values.duration(if (t.start) |s| @intCast(@max(ctx.ui.now - s, 0)) else null) }),
    });
    if (v.tasks.len == 0) try tasks.append(a, .{ .key = "Running", .value = "none", .role = .muted });

    try ui.blocks.detail(ctx.out, &ctx.ui, &.{
        .{ .title = "Host", .fields = host.items },
        .{ .title = "Sensors", .fields = sensors.items },
        .{ .title = "Tasks", .fields = tasks.items },
    });
    try ctx.out.writeByte('\n');

    if (v.processes.len == 0) {
        try ctx.out.print("{s}No process used CPU during the sample.{s}\n", .{ ctx.ui.palette.on(.muted), ctx.ui.palette.off(.muted) });
        return;
    }
    const rows = try a.alloc([]const ui.table.Cell, v.processes.len);
    for (v.processes, rows) |p, *row| {
        const cells = try a.alloc(ui.table.Cell, 4);
        cells[0] = .{ .text = p.command };
        cells[1] = if (p.vmid) |id|
            .{ .text = if (p.guest) |g| try std.fmt.allocPrint(a, "{s} ({d})", .{ g, id }) else try std.fmt.allocPrint(a, "{d}", .{id}), .role = .id }
        else
            .{ .text = "--", .role = .muted };
        cells[2] = .{ .text = try threadPercent(a, p.threads) };
        cells[3] = .{ .text = try std.fmt.allocPrint(a, "{d}", .{p.procs}) };
        row.* = cells;
    }
    try ui.table.render(ctx.out, &ctx.ui, a, &.{
        .{ .title = "PROCESS", .min = 8 },
        .{ .title = "GUEST", .truncate = false },
        .{ .title = "CPU", .alignment = .right, .truncate = false },
        .{ .title = "PROCS", .alignment = .right, .drop = 1 },
    }, rows);
}

/// top's figure: `190%`, `4.5%` below ten.
fn threadPercent(a: std.mem.Allocator, threads: f64) ![]const u8 {
    const pct = threads * 100;
    return if (pct < 10) std.fmt.allocPrint(a, "{d:.1}%", .{pct}) else std.fmt.allocPrint(a, "{d:.0}%", .{pct});
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const testkit = @import("../testkit.zig");
const FakeRunner = @import("../secrets/common.zig").FakeRunner;

const qemu_body = "{\"data\":[{\"vmid\":104,\"name\":\"dagobah\",\"status\":\"running\"},{\"vmid\":105,\"name\":\"naboo\",\"status\":\"running\"}]}";

const Answer = struct { code: ?u8 = 0, stdout: []const u8 = "", stderr: []const u8 = "" };

fn expectSsh(fake: *FakeRunner, g: *testkit.Gateway, a: std.mem.Allocator, interval: u8, result: Answer) !void {
    const identity = try std.fmt.allocPrint(a, "{s}/.ssh/id_ed25519", .{g.h.env.get("HOME").?});
    // FakeRunner keeps the slice: it must outlive this frame.
    try fake.expect(try a.dupe([]const u8, &.{
        "/usr/bin/ssh", "-i",                identity, "-o",                     "IdentitiesOnly=yes", "-o",    "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o",           "ConnectTimeout=10", "-o",     "ServerAliveInterval=10", "root@192.168.1.10",  "sh -s",
    }), try top_data.script(a, interval), .{ .code = result.code, .stdout = result.stdout, .stderr = result.stderr });
}

test "host top: sensors, tasks, and processes by guest" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try g.init(&.{
        .{ .respond = .{ .body = qemu_body } },
        .{ .respond = .{ .body = "{\"data\":[{\"upid\":\"UPID:pve:0006B482:00B442ED:6ACA1C3A:vzdump:104:root@pam:\",\"type\":\"vzdump\",\"id\":\"104\",\"user\":\"root@pam\",\"starttime\":1}]}" } },
    });
    defer g.deinit();
    var fake: FakeRunner = .{ .arena = a };
    try expectSsh(&fake, &g, a, 2, .{ .stdout = top_data.sample_answer });
    g.h.hooks.runner = fake.runner();
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top"));
    try fake.done();
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/qemu HTTP/1.1", g.request(0));
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/tasks?limit=50&source=active HTTP/1.1", g.request(1));
    const out = g.h.stdout();
    for ([_][]const u8{
        "  CPU               50.0% of 4 threads, iowait 5.0%\n",
        "  Load              3.10  2.50  1.20  (1, 5, 15 min)\n",
        "  k10temp Tctl      81.3°C\n",
        "  nvme 1 Composite  52.9°C  (max 84.9°C, crit 89.9°C)\n",
        "  nvme 1 Sensor 2   46.9°C\n",
        "  nvme 2 Composite  91.0°C  (max 84.9°C, crit 89.9°C)\n",
        "  nct6798 fan2      2400 rpm\n",
        "  vzdump:104@",
        "root@pam, running",
        "PROCESS          GUEST           CPU  PROCS\n",
        "kvm              dagobah (104)  200%      1\n",
        "apt-get          --              20%      1\n",
        "Web (Content) x  --              15%      1\n",
        "kworker          --              15%      2\n",
        "kvm              naboo (105)     10%      1\n",
    }) |line| {
        if (std.mem.find(u8, out, line) == null) {
            std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
            return error.TestUnexpectedResult;
        }
    }
}

test "host top: flags are checked before anything is read; JSON in raw units" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try g.init(&.{
        .{ .respond = .{ .body = qemu_body } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
    });
    defer g.deinit();
    var fake: FakeRunner = .{ .arena = a };
    try expectSsh(&fake, &g, a, 5, .{ .stdout = top_data.sample_answer });
    g.h.hooks.runner = fake.runner();
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    try testing.expectEqual(testkit.Exit.usage, g.h.run(&root, "host top -i 0"));
    try testing.expectEqual(testkit.Exit.usage, g.h.run(&root, "host top -i 11"));
    try testing.expectEqual(testkit.Exit.usage, g.h.run(&root, "host top -l 0"));
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top -i 5 -l 2 -o json"));
    try fake.done();
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, g.h.stdout(), .{});
    const data = parsed.object.get("data").?.object;
    try testing.expectEqual(@as(i64, 4), data.get("cpus").?.integer);
    try testing.expectEqual(@as(f64, 0.5), data.get("cpu").?.float);
    try testing.expectEqual(@as(f64, 0.05), data.get("iowait").?.float);
    try testing.expectEqual(@as(f64, 3.1), data.get("load").?.array.items[0].float);
    const t0 = data.get("temperatures").?.array.items[0].object;
    try testing.expectEqualStrings("k10temp Tctl", t0.get("sensor").?.string);
    try testing.expectEqual(@as(f64, 81.25), t0.get("celsius").?.float);
    try testing.expect(t0.get("max").? == .null);
    try testing.expectEqualStrings("critical", data.get("temperatures").?.array.items[3].object.get("level").?.string);
    try testing.expectEqual(@as(i64, 2400), data.get("fans").?.array.items[0].object.get("rpm").?.integer);
    try testing.expectEqual(@as(usize, 0), data.get("tasks").?.array.items.len);
    const procs = data.get("processes").?.array.items;
    try testing.expectEqual(@as(usize, 2), procs.len);
    try testing.expectEqualStrings("dagobah", procs[0].object.get("guest").?.string);
    try testing.expectEqual(@as(i64, 104), procs[0].object.get("vmid").?.integer);
    try testing.expect(procs[1].object.get("guest").? == .null);
    try testing.expectEqual(@as(f64, 0.2), procs[1].object.get("threads").?.float);
    try testing.expectEqual(@as(i64, 5), parsed.object.get("meta").?.object.get("interval_seconds").?.integer);
}

test "host top: ssh failure is a network error; a cut answer is a protocol error" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try g.init(&.{
        .{ .respond = .{ .body = qemu_body } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
        .{ .respond = .{ .body = qemu_body } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
        .{ .respond = .{ .body = qemu_body } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
    });
    defer g.deinit();
    var fake: FakeRunner = .{ .arena = a };
    try expectSsh(&fake, &g, a, 2, .{ .code = 255, .stderr = "Host key verification failed.\n" });
    try expectSsh(&fake, &g, a, 2, .{ .code = 1, .stderr = "sh: 1: awk: not found\n" });
    try expectSsh(&fake, &g, a, 2, .{ .stdout = "artoo-top 1\nncpu 4\nsample 0\n" });
    g.h.hooks.runner = fake.runner();
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    try testing.expectEqual(testkit.Exit.network, g.h.run(&root, "host top"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "ssh to root@192.168.1.10 failed: Host key verification failed.") != null);
    try testing.expectEqual(testkit.Exit.network, g.h.run(&root, "host top"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "the sampling script on Proxmox failed: sh: 1: awk: not found") != null);
    try testing.expectEqual(testkit.Exit.network, g.h.run(&root, "host top"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "incomplete or unreadable") != null);
    try fake.done();
}

test "host top: no sensors, nothing busy" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try g.init(&.{
        .{ .respond = .{ .body = qemu_body } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
    });
    defer g.deinit();
    var fake: FakeRunner = .{ .arena = a };
    try expectSsh(&fake, &g, a, 2, .{ .stdout = "artoo-top 1\nncpu 2\nsample 0\ncpu 10 0 0 90 0 0 0 0\np 1 5 5 systemd\nsample 1\ncpu 10 0 0 190 0 0 0 0\np 1 5 5 systemd\nend\n" });
    g.h.hooks.runner = fake.runner();
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --ascii"));
    try fake.done();
    const out = g.h.stdout();
    for ([_][]const u8{
        "  CPU           0.0% of 2 threads, iowait 0.0%\n",
        "  Load          --\n",
        "  Temperatures  none exposed\n",
        "  Fans          none exposed\n",
        "  Running       none\n",
        "No process used CPU during the sample.\n",
    }) |line| {
        if (std.mem.find(u8, out, line) == null) {
            std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
            return error.TestUnexpectedResult;
        }
    }
}
