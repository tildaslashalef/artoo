//! `artoo host top`: what keeps the Proxmox node busy — host CPU and
//! iowait, hwmon temperatures and fans, running tasks, and the busiest
//! processes, a VM's kvm process named by its guest. Read-only: one fixed
//! script over root SSH samples the host; the API names the guests and
//! lists running tasks. With `--since`, the same question over a past
//! window, answered from the watchdog's history instead.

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
const watch = @import("watch.zig");
const agent = @import("../pve/agent.zig");
const history = @import("../watch/history.zig");
const rrd = @import("../pve/rrd.zig");
const vm_cmd = @import("vm.zig");
const pve_task = @import("../pve/task.zig");
const edge = @import("edge.zig");

const Context = app.Context;

const default_limit = 15;
const default_interval = 2;
/// History lists tasks that ran this long or longer, at most `shown_tasks`.
const long_task = 60;
const shown_tasks = 5;
/// Journal lookups need a peak known to the minute.
const journal_step = 60;
/// The export may start this late in the window before it counts as not
/// covering it.
const coverage_slack = 120;
/// History reads tasks that started up to `task_lead` seconds before the
/// window (a long backup begun earlier still overlaps it), at most
/// `task_limit` of them.
const task_lead = 86400;
const task_limit = 500;

/// Seconds from `start` to `end`; 0 when reversed, null when the
/// difference does not fit (times from the API are not trusted).
fn lasted(start: i64, end: i64) ?u64 {
    const d = std.math.sub(i64, end, start) catch return null;
    return @intCast(@max(d, 0));
}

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
        \\so kernel workers of one kind group (kworker/3:1 under kworker).
        \\A temperature is marked only against the chip's own max and crit;
        \\without them it is shown as read. Many boards expose no fan speed
        \\without an extra kernel module.
        \\
        \\--since 10m (m, h or d; 1m-7d) looks back instead, for a burst that is
        \\over by the time you look. It reads the watchdog VM (role-watch)
        \\through its guest agent: Proxmox's metric export gives the host's and
        \\each guest's CPU peak, when it was, the average, and how long the guest
        \\stayed above half its vCPUs; Loki gives the systemd units that wrote
        \\to each guest's journal in the minute up to 20 s after its peak,
        \\which usually names the culprit. Proxmox records one point per guest
        \\per stats cycle (10 s), so a shorter burst shows averaged. The API
        \\lists the tasks that ran in the window. Temperatures and the host's
        \\own processes are not recorded: only a live run shows them.
        \\
        \\Without a watchdog that answers (none, stopped, its agent silent,
        \\metrics for none or only part of the window), it reads Proxmox's
        \\own history of the node and every guest, stopped ones too:
        \\one point per minute up to a day, per 30 minutes beyond, so a short
        \\burst shows smaller. The Source line says which was read and why; a
        \\running guest missing from the export is read the same way. A guest
        \\tagged no-watch sends no journal: its column reads "not watched".
    ;
    pub const flags = [_]cli.Flag{
        .{ .long = "limit", .short = 'l', .kind = .int, .metavar = "N", .default = "15", .help = "Rows of processes (of guests with --since), 1-100" },
        .{ .long = "interval", .short = 'i', .kind = .int, .metavar = "SECONDS", .default = "2", .help = "Sample length, 1-10 seconds (not with --since)" },
        .{ .long = "since", .kind = .string, .metavar = "DURATION", .help = "Look back over the last 10m, 1h, 2d (1m-7d) from the watchdog's or Proxmox's history" },
    };
    pub const examples = [_][]const u8{ "artoo host top", "artoo host top -i 5 -l 30", "artoo host top --since 1h", "artoo host top -o json" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const limit = args.int("limit") orelse default_limit;
        if (limit < 1 or limit > 100) return ctx.fail(error.Usage, "--limit must be 1-100, got {d}", .{limit});
        if (args.string("since")) |text| {
            if (args.int("interval") != null) return ctx.fail(error.Usage, "--interval sets a live sample's length; --since reads history: use one", .{});
            const seconds = history.parseSince(text) orelse
                return ctx.fail(error.Usage, "--since takes minutes, hours or days (10m, 1h, 2d), got '{s}'", .{try k.clean(ctx, text)});
            if (seconds < history.min_since or seconds > history.max_since)
                return ctx.fail(error.Usage, "--since must be 1m-7d, got '{s}'", .{try k.clean(ctx, text)});
            return runHistory(ctx, @intCast(limit), seconds);
        }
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
    // Temperatures and fans are each in hwmon order; together they are not.
    std.sort.insertion(Each, all.items, {}, struct {
        fn f(_: void, x: Each, y: Each) bool {
            return top_data.hwmonIndex(x.hwmon) < top_data.hwmonIndex(y.hwmon);
        }
    }.f);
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
        .value = try std.fmt.allocPrint(a, "{s}, running {f}", .{ t.user, ui.values.duration(if (t.start) |s| lasted(s, ctx.ui.now) else null) }),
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

// ---------------------------------------------------------------- history

const PastTask = struct {
    handle: []const u8,
    upid: []const u8,
    user: []const u8,
    start: ?i64,
    end: ?i64,
    /// Null while still running.
    status: ?[]const u8,
};

/// Where a window's figures came from.
const Source = enum {
    /// Proxmox's metric export in the watchdog's VictoriaMetrics.
    watchdog,
    /// Proxmox's own round-robin history: coarser, but always there.
    proxmox_rrd,
};

const PastGuest = struct {
    vmid: u32,
    guest: []const u8,
    vcpus: ?u32,
    /// Busy threads (1 = one thread).
    peak: f64,
    peak_at: ?i64,
    average: f64,
    busy_seconds: u64,
    source: Source,
    /// False for a guest tagged no-watch: it sends no journal.
    watched: bool,
    /// Journal lines by unit around the peak; null when not read.
    logs: ?[]const history.Unit,
};

const PastView = struct {
    node: []const u8,
    source: Source,
    /// Why Proxmox's RRD was read instead of the watchdog; null when the
    /// watchdog answered.
    fallback: ?[]const u8,
    /// Seconds between Proxmox's RRD points, when they were read.
    rrd_step_seconds: ?u64,
    /// The watchdog whose agent was used (figures or journal); null when none.
    watchdog: ?[]const u8,
    since_seconds: u64,
    from: i64,
    to: i64,
    cpus: ?u32,
    cpu: struct { peak: ?f64, peak_at: ?i64, average: ?f64 },
    iowait: ?f64,
    load_peak: ?f64,
    tasks: []const PastTask,
    /// True when `task_limit` tasks were read: older ones in the window
    /// may be missing.
    tasks_capped: bool,
    /// Guests whose RRD could not be read (left out of the table).
    unread: []const []const u8,
    guests: []const PastGuest,
};

const Found = struct { g: history.Guest, source: Source };

fn runHistory(ctx: *Context, limit: usize, seconds: u64) !void {
    const a = ctx.arena;
    var c = try pve.Client.open(ctx);
    defer c.deinit();
    const to = ctx.test_hooks.now orelse ctx.ui.now;
    const from = to - @as(i64, @intCast(seconds));
    const all = try vms.list(&c);
    const recent = try task.listStarted(&c, task_limit, from - task_lead, to);

    // The watchdog when it can answer; otherwise Proxmox's own history,
    // with the reason shown.
    var why: ?[]const u8 = null;
    const w = try usableWatchdog(ctx, all, &c, &why);
    var m: ?history.Metrics = null;
    if (w) |wd| {
        ctx.busy("reading the last {f} from {s}", .{ ui.values.duration(seconds), wd.name });
        m = try readExport(ctx, &c, wd, from, to, seconds, &why);
    }

    var found: std.ArrayList(Found) = .empty;
    var unread: std.ArrayList([]const u8) = .empty;
    var host: history.Host = .{};
    var step: ?u64 = null;
    const tf = rrd.Timeframe.of(seconds);
    if (m) |got| {
        host = got.host;
        for (got.guests) |g| try found.append(a, .{ .g = g, .source = .watchdog });
        // A running guest the export does not carry still has Proxmox's own.
        for (all) |v| {
            if (v.template or !v.running()) continue;
            if (std.mem.findScalar(u32, got.seen, v.vmid) != null) continue;
            const s = try guestRrdOrNote(ctx, &c, v, tf, from, to, &unread) orelse continue;
            step = step orelse s.step;
            if (s.g) |g| try found.append(a, .{ .g = g, .source = .proxmox_rrd });
        }
    } else {
        ctx.busy("reading the last {f} from Proxmox's RRD", .{ui.values.duration(seconds)});
        const node_max = try rrd.read(&c, null, tf, .MAX);
        const node_avg = try rrd.read(&c, null, tf, .AVERAGE);
        const s = rrd.summarize(node_max, node_avg, from, to, 1, tf.nominal());
        step = s.step;
        host = .{ .cpus = s.maxcpu, .peak = s.peak, .peak_at = s.peak_at, .average = s.average, .iowait = s.iowait, .load_peak = s.load_peak };
        // Stopped guests too: one may have stopped after its burst.
        for (all) |v| {
            if (v.template) continue;
            const gs = try guestRrdOrNote(ctx, &c, v, tf, from, to, &unread) orelse continue;
            if (gs.g) |g| try found.append(a, .{ .g = g, .source = .proxmox_rrd });
        }
    }
    std.sort.insertion(Found, found.items, {}, struct {
        fn f(_: void, x: Found, y: Found) bool {
            return history.busier({}, x.g, y.g);
        }
    }.f);
    const shown = found.items[0..@min(found.items.len, limit)];

    // The journal is a hint: without it the figures still stand. A guest
    // tagged no-watch sends none, so it is not looked up; nor is one whose
    // peak is a coarse RRD step, since the minute after it says little.
    var logs: ?[]const history.Logs = null;
    if (w) |wd| {
        var asked: std.ArrayList(history.Guest) = .empty;
        for (shown) |f| {
            if (!isWatched(all, f.g.vmid)) continue;
            if (f.source == .proxmox_rrd and (step orelse 0) > journal_step) continue;
            try asked.append(a, f.g);
        }
        logs = try readJournal(ctx, &c, wd, asked.items);
    }

    var tasks: std.ArrayList(PastTask) = .empty;
    // Read newest first: when the cap was hit before reaching the window's
    // start, tasks inside the window may be missing.
    var oldest: ?i64 = null;
    for (recent) |t| if (t.start) |s| {
        oldest = @min(oldest orelse s, s);
    };
    for (recent) |t| {
        const start = t.start orelse continue;
        if (start > to or (t.end orelse to) < from) continue;
        try tasks.append(a, .{
            .handle = try k.clean(ctx, t.handle),
            .upid = try k.clean(ctx, t.upid),
            .user = try k.clean(ctx, t.user),
            .start = t.start,
            .end = t.end,
            .status = if (t.exitstatus) |s| try k.clean(ctx, s) else null,
        });
    }

    const guests = try a.alloc(PastGuest, shown.len);
    for (shown, guests) |f, *out| {
        const g = f.g;
        var units: ?[]const history.Unit = null;
        if (logs) |found_logs| for (found_logs) |l| {
            if (!std.mem.eql(u8, l.host, g.name)) continue;
            if (l.units) |us| {
                const clean = try a.alloc(history.Unit, us.len);
                for (us, clean) |u, *cu| cu.* = .{ .unit = try k.clean(ctx, u.unit), .lines = u.lines };
                units = clean;
            }
            break;
        };
        out.* = .{
            .vmid = g.vmid,
            .guest = try k.clean(ctx, g.name),
            .vcpus = g.vcpus,
            .peak = g.peak,
            .peak_at = g.peak_at,
            .average = g.average,
            .busy_seconds = g.busy_seconds,
            .source = f.source,
            .watched = isWatched(all, g.vmid),
            .logs = units,
        };
    }

    const view: PastView = .{
        .node = try k.clean(ctx, c.node),
        .source = if (m != null) .watchdog else .proxmox_rrd,
        .fallback = if (m == null) try k.clean(ctx, why orelse "the watchdog did not answer") else null,
        .rrd_step_seconds = step,
        .watchdog = if (w) |wd| try k.clean(ctx, wd.name) else null,
        .since_seconds = seconds,
        .from = from,
        .to = to,
        .cpus = host.cpus,
        .cpu = .{ .peak = host.peak, .peak_at = host.peak_at, .average = host.average },
        .iowait = host.iowait,
        .load_peak = host.load_peak,
        .tasks = tasks.items,
        .tasks_capped = recent.len >= task_limit and (oldest orelse to) > from,
        .unread = unread.items,
        .guests = guests,
    };
    if (ctx.json()) return ui.json.envelope(ctx.out, .pve, view, .{
        .collected_at = ctx.ui.now,
        .since_seconds = seconds,
        .cpu_unit = "cpu and iowait: fraction of host threads; guests[].peak and average: busy threads (1 = one thread)",
    });
    try k.header(ctx, &c);
    try renderHistory(ctx, view);
}

/// Whether the guest sends its journal (not tagged no-watch).
fn isWatched(all: []const vms.Vm, vmid: u32) bool {
    for (all) |v| if (v.vmid == vmid) return !watch.unwatched(v.tags);
    return true;
}

/// The one running VM tagged role-watch whose agent answers, or null
/// with `why` set.
fn usableWatchdog(ctx: *Context, all: []const vms.Vm, c: *pve.Client, why: *?[]const u8) !?vms.Vm {
    var found: ?vms.Vm = null;
    for (all) |v| {
        const r = vm_cmd.roleOf(v.tags) orelse continue;
        if (!std.mem.eql(u8, r, watch.role) or v.template) continue;
        if (found) |f| {
            why.* = try std.fmt.allocPrint(ctx.arena, "several VMs carry role-{s} ({s}, {s})", .{ watch.role, f.name, v.name });
            return null;
        }
        found = v;
    }
    const v = found orelse {
        why.* = "no VM is tagged role-" ++ watch.role;
        return null;
    };
    if (!v.running()) {
        why.* = try std.fmt.allocPrint(ctx.arena, "the watchdog {s} is {s}", .{ v.name, v.status });
        return null;
    }
    if (!try agent.ping(c, v.vmid)) {
        why.* = try std.fmt.allocPrint(ctx.arena, "the guest agent of the watchdog {s} does not answer", .{v.name});
        return null;
    }
    return v;
}

/// The window from the watchdog's VictoriaMetrics, or null with `why`
/// set when it cannot give one.
fn readExport(ctx: *Context, c: *pve.Client, w: vms.Vm, from: i64, to: i64, seconds: u64, why: *?[]const u8) !?history.Metrics {
    const a = ctx.arena;
    const q = try history.query(a, c.node, seconds);
    const r = agent.exec(c, w.vmid, &.{
        "curl",             "-fsS",                                       "-G",               "--max-time",                                 "30", history.metrics_url,
        "--data-urlencode", try std.fmt.allocPrint(a, "query={s}", .{q}), "--data-urlencode", try std.fmt.allocPrint(a, "time={d}", .{to}),
    }, null, 60_000) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {
            why.* = try std.fmt.allocPrint(a, "reading Proxmox's metrics on {s} failed: {s}", .{ w.name, ctx.diag orelse @errorName(err) });
            ctx.diag = null;
            return null;
        },
    };
    if (!r.ok()) {
        const line = edge.firstLine(if (r.err.len > 0) r.err else r.out);
        why.* = if (line.len > 0)
            try std.fmt.allocPrint(a, "reading Proxmox's metrics on {s} failed: {s}", .{ w.name, line })
        else
            try std.fmt.allocPrint(a, "reading Proxmox's metrics on {s} failed: curl exited {?d}", .{ w.name, r.code });
        return null;
    }
    const m = history.parseMetrics(a, r.out, from, to) catch |err| switch (err) {
        error.OutOfMemory => |e| return e,
        error.Malformed => {
            why.* = try std.fmt.allocPrint(a, "VictoriaMetrics on {s} sent an unexpected answer", .{w.name});
            return null;
        },
    };
    if (m.host.peak == null) {
        why.* = try std.fmt.allocPrint(a, "{s} holds no Proxmox metrics for {s} in the window ('artoo watch status' checks the metric server)", .{ w.name, c.node });
        return null;
    }
    // History that starts late in the window would hide what came before.
    const first = m.host.first orelse from;
    if (first > from + coverage_slack) {
        why.* = try std.fmt.allocPrint(a, "{s} has Proxmox metrics for {s} only since {f}", .{ w.name, c.node, ui.values.absolute(first, &ctx.ui.zone) });
        return null;
    }
    return m;
}

/// The journal's busiest units around each guest's peak; null when the
/// watchdog could not read it.
fn readJournal(ctx: *Context, c: *pve.Client, w: vms.Vm, guests: []const history.Guest) !?[]const history.Logs {
    const input = try history.logsInput(ctx.arena, guests);
    if (input.len == 0) return null;
    const each = std.mem.count(u8, input, "\n");
    const budget: u64 = 30_000 + each * history.log_seconds_each * 1000;
    const r = agent.exec(c, w.vmid, &.{ "sh", "-c", history.logs_script }, input, budget) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {
            ctx.diag = null;
            return null;
        },
    };
    if (!r.ok()) return null;
    return try history.parseLogs(ctx.arena, r.out);
}

const GuestRrd = struct { g: ?history.Guest, step: ?u64 };

/// One guest from Proxmox's RRD; `g` is null when it has no point in the
/// window, never used CPU, or its figures are not finite.
fn guestRrd(c: *pve.Client, v: vms.Vm, tf: rrd.Timeframe, from: i64, to: i64) !GuestRrd {
    const max = try rrd.read(c, v.vmid, tf, .MAX);
    const avg = try rrd.read(c, v.vmid, tf, .AVERAGE);
    const s = rrd.summarize(max, avg, from, to, history.busy_share, tf.nominal());
    const peak = s.peak orelse return .{ .g = null, .step = s.step };
    if (peak <= 0) return .{ .g = null, .step = s.step };
    const n: f64 = @floatFromInt(s.maxcpu orelse 1);
    const threads = peak * n;
    const average = (s.average orelse 0) * n;
    if (!std.math.isFinite(threads) or !std.math.isFinite(average)) return .{ .g = null, .step = s.step };
    return .{ .g = .{
        .vmid = v.vmid,
        .name = v.name,
        .vcpus = s.maxcpu,
        .peak = threads,
        .peak_at = s.peak_at,
        .average = average,
        .busy_seconds = s.busy_seconds,
    }, .step = s.step };
}

/// `guestRrd`, or null with the guest noted in `unread` when Proxmox
/// cannot give its RRD (one made seconds ago has none yet): one guest
/// does not sink the rest.
fn guestRrdOrNote(ctx: *Context, c: *pve.Client, v: vms.Vm, tf: rrd.Timeframe, from: i64, to: i64, unread: *std.ArrayList([]const u8)) !?GuestRrd {
    return guestRrd(c, v, tf, from, to) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {
            ctx.diag = null;
            try unread.append(ctx.arena, try std.fmt.allocPrint(ctx.arena, "{s} ({d})", .{ try k.clean(ctx, v.name), v.vmid }));
            return null;
        },
    };
}

/// `17:00:50` within a day's window, the full date beyond.
fn moment(ctx: *Context, t: ?i64, long: bool) ![]const u8 {
    const at = t orelse return "--";
    if (long) return std.fmt.allocPrint(ctx.arena, "{f}", .{ui.values.absolute(at, &ctx.ui.zone)});
    return std.fmt.allocPrint(ctx.arena, "{f}", .{ui.values.clockSeconds(at, &ctx.ui.zone)});
}

fn renderHistory(ctx: *Context, v: PastView) !void {
    const a = ctx.arena;
    const long = v.since_seconds > 86400;

    var host: std.ArrayList(ui.blocks.Field) = .empty;
    try host.append(a, .{ .key = "Window", .value = try std.fmt.allocPrint(a, "last {f}, {s} to {s}", .{
        ui.values.duration(v.since_seconds), try moment(ctx, v.from, long), try moment(ctx, v.to, long),
    }) });
    switch (v.source) {
        .watchdog => {
            var from_rrd: usize = 0;
            for (v.guests) |g| {
                if (g.source == .proxmox_rrd) from_rrd += 1;
            }
            try host.append(a, .{ .key = "Source", .value = if (from_rrd == 0)
                try std.fmt.allocPrint(a, "Proxmox's metric export on {s}", .{v.watchdog orelse "--"})
            else
                try std.fmt.allocPrint(a, "Proxmox's metric export on {s}; {f} not in it, from Proxmox's RRD", .{ v.watchdog orelse "--", ui.values.count(from_rrd, "guest") }) });
        },
        .proxmox_rrd => try host.append(a, .{
            .key = "Source",
            .value = try std.fmt.allocPrint(a, "Proxmox's RRD, one point per {f}: {s}", .{ ui.values.duration(v.rrd_step_seconds), v.fallback orelse "--" }),
            .role = .warn,
        }),
    }
    if (v.unread.len > 0) {
        var names: std.ArrayList(u8) = .empty;
        for (v.unread, 0..) |n, i| {
            if (i > 0) try names.appendSlice(a, ", ");
            try names.appendSlice(a, n);
        }
        try host.append(a, .{ .key = "Not read", .value = try std.fmt.allocPrint(a, "{s}: Proxmox gave no RRD", .{names.items}), .role = .warn });
    }
    var cpu: std.ArrayList(u8) = .empty;
    try cpu.print(a, "peak {f}", .{ui.values.percent(v.cpu.peak)});
    if (v.cpus) |n| try cpu.print(a, " of {d} threads", .{n});
    if (v.cpu.peak_at) |t| try cpu.print(a, " at {s}", .{try moment(ctx, t, long)});
    try cpu.print(a, ", average {f}, iowait {f}", .{ ui.values.percent(v.cpu.average), ui.values.percent(v.iowait) });
    try host.append(a, .{ .key = "CPU", .value = cpu.items });
    try host.append(a, .{ .key = "Load", .value = if (v.load_peak) |l| try std.fmt.allocPrint(a, "peak {d:.2} (1 min)", .{l}) else "--" });

    // A task that keeps a CPU busy runs for minutes (a backup, a disk
    // import); the many quick ones (a start, a snapshot) are only counted.
    const Long = struct { t: PastTask, took: u64 };
    var long_tasks: std.ArrayList(Long) = .empty;
    for (v.tasks) |t| {
        const start = t.start orelse continue;
        const took = lasted(start, t.end orelse v.to) orelse continue;
        if (took >= long_task) try long_tasks.append(a, .{ .t = t, .took = took });
    }
    std.sort.insertion(Long, long_tasks.items, {}, struct {
        fn f(_: void, x: Long, y: Long) bool {
            return x.took > y.took;
        }
    }.f);
    var tasks: std.ArrayList(ui.blocks.Field) = .empty;
    for (long_tasks.items[0..@min(long_tasks.items.len, shown_tasks)]) |l| try tasks.append(a, .{
        .key = l.t.handle,
        .value = try std.fmt.allocPrint(a, "{s}, {s}, {f}", .{ l.t.user, l.t.status orelse "running", ui.values.duration(l.took) }),
        .role = if (l.t.status) |s| (if (pve_task.succeeded(s)) |warn| (if (warn) .warn else .text) else .fail) else .text,
    });
    const rest = v.tasks.len - tasks.items.len;
    if (v.tasks.len == 0)
        try tasks.append(a, .{ .key = "In the window", .value = "none", .role = .muted })
    else if (rest > 0) try tasks.append(a, .{
        .key = if (tasks.items.len == 0) "In the window" else "More",
        .value = try std.fmt.allocPrint(a, "{d} {s} ('artoo task ls')", .{ rest, if (long_tasks.items.len > shown_tasks) "more" else "under a minute" }),
        .role = .muted,
    });
    if (v.tasks_capped) try tasks.append(a, .{ .key = "Read", .value = try std.fmt.allocPrint(a, "the newest {d} tasks only: older ones may be missing", .{task_limit}), .role = .warn });

    try ui.blocks.detail(ctx.out, &ctx.ui, &.{
        .{ .title = "Host", .fields = host.items },
        .{ .title = "Sensors", .fields = &.{.{ .key = "Temperatures", .value = "not recorded; 'artoo host top' without --since reads them live", .role = .muted }} },
        .{ .title = "Tasks", .fields = tasks.items },
    });
    try ctx.out.writeByte('\n');

    if (v.guests.len == 0) {
        try ctx.out.print("{s}No guest used CPU in the window.{s}\n", .{ ctx.ui.palette.on(.muted), ctx.ui.palette.off(.muted) });
        return;
    }
    const rows = try a.alloc([]const ui.table.Cell, v.guests.len);
    for (v.guests, rows) |g, *row| {
        const cells = try a.alloc(ui.table.Cell, 6);
        cells[0] = .{ .text = try std.fmt.allocPrint(a, "{s} ({d})", .{ g.guest, g.vmid }), .role = .id };
        cells[1] = .{ .text = try threadPercent(a, g.peak) };
        cells[2] = .{ .text = try moment(ctx, g.peak_at, long) };
        cells[3] = .{ .text = try threadPercent(a, g.average) };
        cells[4] = if (g.busy_seconds > 0) .{ .text = try std.fmt.allocPrint(a, "{f}", .{ui.values.duration(g.busy_seconds)}) } else .{ .text = "--", .role = .muted };
        cells[5] = if (g.watched) try journal(a, g.logs) else .{ .text = "not watched", .role = .muted };
        row.* = cells;
    }
    try ui.table.render(ctx.out, &ctx.ui, a, &.{
        .{ .title = "GUEST", .truncate = false },
        .{ .title = "PEAK", .alignment = .right, .truncate = false },
        .{ .title = "AT", .truncate = false },
        .{ .title = "AVERAGE", .alignment = .right, .drop = 2 },
        .{ .title = "BUSY", .alignment = .right, .drop = 1 },
        .{ .title = "JOURNAL AT THE PEAK", .min = 12 },
    }, rows);
}

/// The busiest units: `worker.service 23, embedder.service 12`.
fn journal(a: std.mem.Allocator, logs: ?[]const history.Unit) !ui.table.Cell {
    const units = logs orelse return .{ .text = "--", .role = .muted };
    if (units.len == 0) return .{ .text = "quiet", .role = .muted };
    var text: std.ArrayList(u8) = .empty;
    for (units[0..@min(units.len, history.shown_units)], 0..) |u, i| {
        if (i > 0) try text.appendSlice(a, ", ");
        try text.print(a, "{s} {d}", .{ if (u.unit.len > 0) u.unit else "(no unit)", u.lines });
    }
    return .{ .text = text.items };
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

const watch_list = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"running\",\"tags\":\"artoo;role-watch\"},{\"vmid\":104,\"name\":\"dagobah\",\"status\":\"running\",\"tags\":\"artoo\"},{\"vmid\":105,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;no-watch\"},{\"vmid\":9000,\"name\":\"ubuntu-2604\",\"status\":\"stopped\",\"template\":1}]}";
const plain_list = "{\"data\":[{\"vmid\":104,\"name\":\"dagobah\",\"status\":\"running\",\"tags\":\"artoo\"},{\"vmid\":105,\"name\":\"naboo\",\"status\":\"stopped\",\"tags\":\"artoo\"}]}";
const agent_pid = "{\"data\":{\"pid\":42}}";
const agent_ping = "{\"data\":{\"result\":{}}}";
const no_tasks = "{\"data\":[]}";
const no_points = "{\"data\":[]}";
/// A finished task from 1970 (outside any window) and one still running.
const past_tasks = "{\"data\":[{\"upid\":\"UPID:pve:0006B482:00B442ED:6ACA1C3A:vzdump:104:root@pam:\",\"type\":\"vzdump\",\"id\":\"104\",\"user\":\"root@pam\",\"starttime\":1},{\"upid\":\"UPID:pve:0006B483:00B442EE:6ACA1C3B:qmstart:105:root@pam:\",\"type\":\"qmstart\",\"id\":\"105\",\"user\":\"root@pam\",\"starttime\":1,\"endtime\":2,\"status\":\"OK\"}]}";

fn agentOut(a: std.mem.Allocator, code: i64, out: []const u8) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, .{ .data = .{ .exited = 1, .exitcode = code, .@"out-data" = out, .@"err-data" = "" } }, .{});
}

fn expectLines(out: []const u8, lines: []const []const u8) !void {
    for (lines) |line| {
        if (std.mem.find(u8, out, line) == null) {
            std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
            return error.TestUnexpectedResult;
        }
    }
}

test "host top --since: the window from the watchdog, a guest missing from it from the RRD, journal at the peak" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try g.init(&.{
        .{ .respond = .{ .body = watch_list } },                                 .{ .respond = .{ .body = past_tasks } },
        .{ .respond = .{ .body = agent_ping } },                                 .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 0, history.sample_metrics) } }, .{ .respond = .{ .body = rrd.sample_guest } },
        .{ .respond = .{ .body = rrd.sample_guest } },                           .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 0, history.sample_logs) } },
    });
    defer g.deinit();
    g.h.hooks.now = history.sample_to;
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 1h"));
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/tasks?limit=500&source=all&since=1795965000&until=1796055000 HTTP/1.1", g.request(1));
    const q = g.body(3);
    for ([_][]const u8{ "command=curl", "count_gt_over_time", "tfirst_over_time", "nodename", "3600s", "command=time%3D1796055000" }) |part|
        try testing.expect(std.mem.find(u8, q, part) != null);
    // scarif is running but not in the export: its own RRD.
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/qemu/202/rrddata?timeframe=hour&cf=MAX HTTP/1.1", g.request(5));
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/qemu/202/rrddata?timeframe=hour&cf=AVERAGE HTTP/1.1", g.request(6));
    // naboo is tagged no-watch: no journal lookup.
    try testing.expect(std.mem.find(u8, g.body(7), "dagobah") != null);
    try testing.expect(std.mem.find(u8, g.body(7), "1796054470") != null);
    try testing.expect(std.mem.find(u8, g.body(7), "scarif") != null);
    try testing.expect(std.mem.find(u8, g.body(7), "naboo") == null);
    const out = g.h.stdout();
    try expectLines(out, &.{
        "  Window            last 1h, ",
        "  Source            Proxmox's metric export on scarif; 1 guest not in it, from Proxmox's RRD\n",
        "  CPU               peak 6.9% of 32 threads at ",
        ", average 1.0%, iowait 0.1%\n",
        "  Load              peak 1.16 (1 min)\n",
        "  Temperatures      not recorded; 'artoo host top' without --since reads them live\n",
        "  vzdump:104@",
        "root@pam, running, ",
        "GUEST          PEAK  AT        AVERAGE  BUSY  JOURNAL AT THE PEAK\n",
        "dagobah (104)  194%  ",
        "     4.0%   30s  worker.service 23, embedder.service 12, init.scope 3\n",
        "scarif (202)    68%  ",
        "      23%    --  --\n",
        "naboo (105)     10%  ",
        "     4.0%    --  not watched\n",
    });
    try testing.expect(std.mem.find(u8, out, "qmstart") == null);
    try testing.expect(std.mem.find(u8, out, "ubuntu-2604") == null);
    try testing.expectEqual(@as(usize, 9), g.sent());
}

test "host top --since: refusals before anything is read; JSON with an unread journal" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try g.init(&.{
        .{ .respond = .{ .body = watch_list } },                                 .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = agent_ping } },                                 .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 0, history.sample_metrics) } }, .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                                  .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 1, "") } },
    });
    defer g.deinit();
    g.h.hooks.now = history.sample_to;
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    for ([_][]const u8{ "host top --since 1h -i 2", "host top --since 5s", "host top --since 0m", "host top --since 8d", "host top --since 1h -l 0" }) |line|
        try testing.expectEqual(testkit.Exit.usage, g.h.run(&root, line));
    try testing.expectEqual(@as(usize, 0), g.sent());

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 10m -l 1 -o json"));
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, g.h.stdout(), .{});
    const data = parsed.object.get("data").?.object;
    try testing.expectEqualStrings("watchdog", data.get("source").?.string);
    try testing.expect(data.get("fallback").? == .null);
    try testing.expectEqualStrings("scarif", data.get("watchdog").?.string);
    try testing.expectEqual(@as(i64, 600), data.get("since_seconds").?.integer);
    try testing.expectEqual(@as(i64, 32), data.get("cpus").?.integer);
    try testing.expectEqual(@as(f64, 0.069), data.get("cpu").?.object.get("peak").?.float);
    try testing.expect(data.get("tasks_capped").? == .bool and !data.get("tasks_capped").?.bool);
    const guests = data.get("guests").?.array.items;
    try testing.expectEqual(@as(usize, 1), guests.len);
    try testing.expectEqualStrings("dagobah", guests[0].object.get("guest").?.string);
    try testing.expectEqualStrings("watchdog", guests[0].object.get("source").?.string);
    try testing.expect(guests[0].object.get("watched").?.bool);
    try testing.expectEqual(@as(i64, 30), guests[0].object.get("busy_seconds").?.integer);
    try testing.expect(guests[0].object.get("logs").? == .null);
    try testing.expectEqual(@as(i64, 600), parsed.object.get("meta").?.object.get("since_seconds").?.integer);
}

test "host top --since: Proxmox's RRD when the watchdog has no metrics, fails, or does not exist" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const empty = "{\"status\":\"success\",\"data\":{\"resultType\":\"vector\",\"result\":[]}}";
    try g.init(&.{
        // the watchdog holds nothing for the node: RRD, the journal still read
        .{ .respond = .{ .body = watch_list } },                              .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = agent_ping } },                              .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 0, empty) } },               .{ .respond = .{ .body = rrd.sample_node } },
        .{ .respond = .{ .body = rrd.sample_node } },                         .{ .respond = .{ .body = rrd.sample_guest } },
        .{ .respond = .{ .body = rrd.sample_guest } },                        .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                               .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                               .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 0, history.sample_logs) } },
        // its query fails
        .{ .respond = .{ .body = watch_list } },
        .{ .respond = .{ .body = no_tasks } },                                .{ .respond = .{ .body = agent_ping } },
        .{ .respond = .{ .body = agent_pid } },                               .{ .respond = .{ .body = try agentOut(a, 7, "") } },
        .{ .respond = .{ .body = rrd.sample_node } },                         .{ .respond = .{ .body = rrd.sample_node } },
        .{ .respond = .{ .body = no_points } },                               .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                               .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                               .{ .respond = .{ .body = no_points } },
        // no watchdog at all: one running guest, one stopped
        .{ .respond = .{ .body = plain_list } },                              .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = rrd.sample_node } },                         .{ .respond = .{ .body = rrd.sample_node } },
        .{ .respond = .{ .body = rrd.sample_guest } },                        .{ .respond = .{ .body = rrd.sample_guest } },
    });
    defer g.deinit();
    g.h.hooks.now = 1796054580;
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 10m"));
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/rrddata?timeframe=hour&cf=MAX HTTP/1.1", g.request(5));
    // Guests in VMID order, templates skipped.
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/qemu/104/rrddata?timeframe=hour&cf=AVERAGE HTTP/1.1", g.request(8));
    try expectLines(g.h.stdout(), &.{
        "  Source         Proxmox's RRD, one point per 1m: scarif holds no Proxmox metrics for pve in the window ('artoo watch status' checks the metric server)\n",
        "  CPU            peak 2.9% of 32 threads at ",
        "  Load           peak 0.88 (1 min)\n",
        "dagobah (104)   68%  ",
        "  worker.service 23, embedder.service 12, init.scope 3\n",
    });
    try testing.expect(std.mem.find(u8, g.h.stdout(), "naboo") == null);

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 10m -o json"));
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, g.h.stdout(), .{});
    const data = parsed.object.get("data").?.object;
    try testing.expectEqualStrings("proxmox_rrd", data.get("source").?.string);
    try testing.expectEqual(@as(i64, 60), data.get("rrd_step_seconds").?.integer);
    try testing.expect(std.mem.startsWith(u8, data.get("fallback").?.string, "reading Proxmox's metrics on scarif failed: "));
    try testing.expectEqual(@as(usize, 0), data.get("guests").?.array.items.len);

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 10m"));
    try expectLines(g.h.stdout(), &.{
        "  Source         Proxmox's RRD, one point per 1m: no VM is tagged role-watch\n",
        "dagobah (104)   68%  ",
        "  --\n",
    });
    try testing.expectEqual(@as(usize, 34), g.sent());
}

test "host top --since: partial history, a guest without an RRD, the agent's own error, odd watchdogs" {
    var g: testkit.Gateway = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The export starts 20 minutes into the hour: not trusted for it.
    const late = try std.mem.replaceOwned(u8, a, history.sample_metrics, "\"1796051410\"", "\"1796052600\"");
    const two_watch = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"running\",\"tags\":\"artoo;role-watch\"},{\"vmid\":203,\"name\":\"hoth\",\"status\":\"running\",\"tags\":\"role-watch\"}]}";
    const stopped_watch = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"stopped\",\"tags\":\"artoo;role-watch\"}]}";
    try g.init(&.{
        // late export: RRD for all; dagobah's RRD refused, the rest read
        .{ .respond = .{ .body = watch_list } },               .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = agent_ping } },               .{ .respond = .{ .body = agent_pid } },
        .{ .respond = .{ .body = try agentOut(a, 0, late) } }, .{ .respond = .{ .body = rrd.sample_node } },
        .{ .respond = .{ .body = rrd.sample_node } },          .{ .respond = .{ .status = 400, .body = "{\"errors\":{\"rrd\":\"no such file\"}}" } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        // the agent refuses the exec
        .{ .respond = .{ .body = watch_list } },               .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = agent_ping } },               .{ .respond = .{ .status = 400, .body = "{\"errors\":{\"command\":\"refused\"}}" } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        // two watchdogs
        .{ .respond = .{ .body = two_watch } },                .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        // a stopped one
        .{ .respond = .{ .body = stopped_watch } },            .{ .respond = .{ .body = no_tasks } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
        .{ .respond = .{ .body = no_points } },                .{ .respond = .{ .body = no_points } },
    });
    defer g.deinit();
    g.h.hooks.now = history.sample_to;
    const root = cli.group("artoo", "t", &.{@import("host.zig").group});

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 1h"));
    try expectLines(g.h.stdout(), &.{
        "  Source         Proxmox's RRD, one point per 1m: scarif has Proxmox metrics for pve only since ",
        "  Not read       dagobah (104): Proxmox gave no RRD\n",
    });
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 1h -o json"));
    var parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, g.h.stdout(), .{});
    try testing.expect(std.mem.startsWith(u8, parsed.object.get("data").?.object.get("fallback").?.string, "reading Proxmox's metrics on scarif failed: "));
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 1h -o json"));
    parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, g.h.stdout(), .{});
    try testing.expectEqualStrings("several VMs carry role-watch (scarif, hoth)", parsed.object.get("data").?.object.get("fallback").?.string);
    try testing.expect(parsed.object.get("data").?.object.get("watchdog").? == .null);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "host top --since 1h"));
    try expectLines(g.h.stdout(), &.{"  Source         Proxmox's RRD, one point per 1m: the watchdog scarif is stopped\n"});
    try testing.expectEqual(@as(usize, 38), g.sent());
}
