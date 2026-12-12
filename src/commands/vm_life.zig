//! VM mutations: power actions, `set`, `clone`, `rm`
//! and snapshots — all on the one pipeline: read → plan (no-ops refused)
//! → confirm (typed target for destructive ones) → send once → track the
//! returned task → verify with a fresh read.

const std = @import("std");
const app = @import("../app.zig");
const cli = @import("../cli.zig");
const exec = @import("../exec.zig");
const ui = @import("../ui.zig");
const pve = @import("../pve/client.zig");
const tasks = @import("../pve/task.zig");
const vms = @import("../pve/vm.zig");
const bk = @import("../pve/backup.zig");
const backup = @import("backup.zig");
const agent = @import("../pve/agent.zig");
const unifi = @import("../unifi/client.zig");
const dns = @import("../unifi/dns.zig");
const classic = @import("../unifi/classic.zig");
const k = @import("node.zig");
const known_hosts = @import("../guest/known_hosts.zig");
const ssh_config = @import("../guest/ssh_config.zig");
const rex_hosts = @import("../rex/hosts.zig");
const vm_ssh = @import("vm_ssh.zig");
const svc = @import("svc.zig");

const watch = @import("watch.zig");
const snapguard = @import("snapguard.zig");
const template = @import("template.zig");
const vm_new = @import("vm_new.zig");
const tsapi = @import("../tailscale/client.zig");
const tn = @import("../tailscale/tailnet.zig");
const ts_cmd = @import("ts.zig");

const Context = app.Context;
const Value = std.json.Value;

const vm_arg: cli.Positional = .{ .name = "VM", .complete = .vm, .help = "VMID or exact VM name" };
const optional_vm_arg: cli.Positional = .{ .name = "VM", .complete = .vm, .help = "VMID or exact VM name", .required = false };
const pending_flag: cli.Flag = .{ .long = "pending", .help = "Every artoo guest that wants a reboot after updates, one after another" };
const confirm_flag: cli.Flag = .{ .long = "confirm", .kind = .string, .metavar = "TARGET", .help = "The target's name, to confirm with --yes" };
const force_agents_flag: cli.Flag = .{ .long = "force-agents", .help = "With --pending: also reboot guests where a Rex agent is working or blocked" };
const pending_confirm_flag: cli.Flag = .{ .long = "confirm", .kind = .string, .metavar = "TARGET", .help = "With --pending --force-agents and --yes: every-guest" };

fn vmLabel(ctx: *Context, v: vms.Vm) ![]const u8 {
    return if (v.name.len > 0) k.clean(ctx, v.name) else std.fmt.allocPrint(ctx.arena, "{d}", .{v.vmid});
}

const nodeTarget = k.nodeTarget;
const waitTask = k.waitTask;

// ---------------------------------------------------------------- power

const Power = enum {
    start,
    shutdown,
    reboot,
    stop,

    fn expected(p: Power) []const u8 {
        return switch (p) {
            .start, .reboot => "running",
            .shutdown, .stop => "stopped",
        };
    }

    /// Task deadline (s). Shutdown asks PVE to give up after 180 s itself.
    fn deadline(p: Power) u64 {
        return switch (p) {
            .start, .stop => 120,
            .shutdown, .reboot => 240,
        };
    }
};

const PowerOp = struct {
    c: *pve.Client,
    action: Power,
    word: []const u8,
    risk: ui.blocks.Risk,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    vm: ?vms.Vm = null,
    state: []const u8 = "",
    upid: []const u8 = "",
    result: []const u8 = "",

    pub fn read(op: *PowerOp, ctx: *Context) !void {
        const v = try vms.resolve(op.c, op.word);
        op.vm = v;
        op.target = try vmLabel(ctx, v);
        op.state = try std.fmt.allocPrint(ctx.arena, "{s}:{s}", .{ v.status, v.lock orelse "" });
    }

    pub fn plan(op: *PowerOp, ctx: *Context) !?exec.Plan {
        const v = op.vm.?;
        if (v.template) return ctx.fail(error.Refused, "{s} is a template; templates are not started or stopped", .{op.target});
        const running = v.running();
        switch (op.action) {
            .start => if (running) return null,
            .shutdown, .stop => if (std.mem.eql(u8, v.status, "stopped")) return null,
            .reboot => if (!running) return ctx.fail(error.Refused, "{s} is {s}; use 'artoo vm start {s}'", .{ op.target, v.status, op.target }),
        }
        const a = ctx.arena;
        const impact: []const u8 = switch (op.action) {
            .start => "The VM boots",
            .shutdown => "The guest OS is asked to shut down cleanly (ACPI); Proxmox gives up after 180 s",
            .reboot => "The guest restarts; its services are briefly unavailable",
            .stop => "Power is cut immediately: unsaved guest data can be lost",
        };
        return .{
            .action = try std.fmt.allocPrint(a, "{s} VM {s} ({d})", .{ switch (op.action) {
                .start => "Start",
                .shutdown => "Shut down",
                .reboot => "Reboot",
                .stop => "Force-stop",
            }, op.target, v.vmid }),
            .risk = op.risk,
            .target = try nodeTarget(ctx, op.c),
            .changes = try a.dupe(ui.blocks.Change, &.{.{ .field = "status", .from = try k.clean(ctx, v.status), .to = op.action.expected() }}),
            .impact = try a.dupe([]const u8, &.{impact}),
            .recovery = switch (op.action) {
                .start => try std.fmt.allocPrint(a, "artoo vm shutdown {s}", .{op.target}),
                .shutdown, .stop => try std.fmt.allocPrint(a, "artoo vm start {s}", .{op.target}),
                .reboot => null,
            },
        };
    }

    pub fn fingerprint(op: *PowerOp) []const u8 {
        return op.state;
    }

    pub fn send(op: *PowerOp, ctx: *Context) !void {
        const c = op.c;
        const params: []const pve.Param = if (op.action == .shutdown) &.{.{ .name = "timeout", .value = "180" }} else &.{};
        const path = try c.nodePath("/qemu/{d}/status/{s}", .{ op.vm.?.vmid, @tagName(op.action) });
        op.upid = try tasks.upidOf(c, try c.send(.POST, path, params), try std.fmt.allocPrint(ctx.arena, "{s} of {s}", .{ @tagName(op.action), op.target }));
    }

    pub fn track(op: *PowerOp, _: *Context) !void {
        op.result = try waitTask(op.c, op.upid, op.action.deadline());
    }

    pub fn verify(op: *PowerOp, ctx: *Context) !bool {
        // `qmreboot` ends once the guest has shut down; Proxmox starts it
        // again right after (live 2026-10-10), so a reboot is given a
        // short grace period to show `running`.
        return waitStatus(ctx, op.c, op.vm.?.vmid, op.action.expected(), if (op.action == .reboot) 30 else 1);
    }

    pub fn done(op: *PowerOp) []const u8 {
        return std.fmt.allocPrint(op.c.ctx.arena, "{s} is {s} ({s})", .{ op.target, op.action.expected(), op.result }) catch "done";
    }
};

/// Poll the VM's status (once a second) until it is `want`.
fn waitStatus(ctx: *Context, c: *pve.Client, vmid: u32, want: []const u8, tries: usize) !bool {
    for (0..tries) |i| {
        if (i > 0) try ctx.io.sleep(.fromMilliseconds(@intCast(ctx.test_hooks.poll_ms orelse 1000)), .awake);
        const st = try vms.status(c, vmid);
        if (std.mem.eql(u8, pve.str(st, "status") orelse "", want)) return true;
    }
    return false;
}

fn PowerCmd(comptime action: Power) type {
    const destructive = action == .stop;
    return struct {
        pub const name = @tagName(action);
        pub const summary = switch (action) {
            .start => "Start a VM",
            .shutdown => "Shut a VM down cleanly through its OS",
            .reboot => "Reboot a running VM",
            .stop => "Force-stop a VM by cutting its power",
        };
        pub const details = switch (action) {
            .start =>
            \\Boots a stopped VM and waits until Proxmox reports it running. A VM
            \\that already runs is left alone; templates are refused.
            \\
            \\Configuration changes waiting for the next start are applied now.
            ,
            .shutdown =>
            \\Asks the guest OS to shut down (ACPI) and waits until the VM is
            \\stopped; Proxmox gives up after 180 seconds. A stopped VM is left
            \\alone; templates are refused.
            \\
            \\If the guest does not react, 'artoo vm stop' cuts the power.
            ,
            .reboot =>
            \\Restarts the guest through Proxmox and waits until it runs again;
            \\its services are briefly unavailable. Use it to apply configuration
            \\changes that wait for a restart. A stopped VM is refused (use
            \\'artoo vm start'), and so are templates.
            \\
            \\--pending reboots, instead of one VM, every running artoo guest that
            \\wants it after updates (/run/reboot-required), one after another:
            \\each must run again, its agent answer and the request be gone
            \\before the next, and the first that does not come back stops the
            \\run. The edge, the router and the watchdog are named but left to
            \\their own 'artoo vm reboot VM'. On guests tagged rex the agents are
            \\read first: a guest where one is working or blocked (or whose
            \\agents cannot be read) is skipped. --force-agents reboots those
            \\too; type every-guest to confirm, or pass --yes --confirm
            \\every-guest.
            ,
            .stop =>
            \\Cuts the VM's power at once, like pulling the plug: unsaved data
            \\in the guest can be lost. Use it only when 'artoo vm shutdown'
            \\does not work. A stopped VM is left alone; templates are refused.
            \\
            \\Type the VM name to confirm, or pass --yes --confirm VM.
            ,
        };
        pub const positionals = [_]cli.Positional{if (action == .reboot) optional_vm_arg else vm_arg};
        pub const flags = if (destructive) [_]cli.Flag{confirm_flag} else if (action == .reboot) [_]cli.Flag{ pending_flag, force_agents_flag, pending_confirm_flag } else [_]cli.Flag{};
        pub const examples = if (destructive)
            [_][]const u8{ "artoo vm stop web-01 -n", "artoo vm stop web-01", "artoo vm stop web-01 --yes --confirm web-01" }
        else if (action == .reboot)
            [_][]const u8{ "artoo vm reboot web-01 -n", "artoo vm reboot web-01", "artoo vm reboot --pending -n" }
        else
            [_][]const u8{ "artoo vm " ++ @tagName(action) ++ " web-01 -n", "artoo vm " ++ @tagName(action) ++ " web-01" };

        pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
            const word = if (comptime action == .reboot) blk: {
                if (args.has("pending")) {
                    if (args.optPos("VM") != null) return ctx.fail(error.Usage, "give a VM or --pending, not both", .{});
                    if (ctx.globals.no_wait) return ctx.fail(error.Usage, "--no-wait goes with one VM: --pending waits for each guest before the next", .{});
                    return @import("vm_reboot.zig").runPending(ctx, args.has("force-agents"), args.string("confirm"));
                }
                if (args.has("force-agents") or args.string("confirm") != null) return ctx.fail(error.Usage, "--force-agents and --confirm go with --pending", .{});
                break :blk args.optPos("VM") orelse return ctx.fail(error.Usage, "missing VM (or --pending)", .{});
            } else args.pos("VM");
            var c = try pve.Client.open(ctx);
            defer c.deinit();
            var op: PowerOp = .{ .c = &c, .action = action, .word = word, .risk = if (destructive) .destructive else .normal };
            const confirm: ?[]const u8 = if (comptime destructive) args.string("confirm") else null;
            try exec.run(ctx, &op, .{ .confirm = confirm });
        }
    };
}

// ---------------------------------------------------------------- set

/// Config keys `vm set` accepts (an allowlist).
const Key = enum {
    name,
    description,
    tags,
    onboot,
    startup,
    protection,
    cores,
    sockets,
    vcpus,
    cpulimit,
    cpuunits,
    memory,
    balloon,
    numa,
    hotplug,

    /// May wait for the next start on a running VM.
    fn hot(key: Key) bool {
        return switch (key) {
            .cores, .sockets, .vcpus, .memory, .balloon, .numa => true,
            else => false,
        };
    }

    const allowed = blk: {
        var s: []const u8 = "";
        for (std.meta.fieldNames(Key), 0..) |n, i| s = s ++ (if (i > 0) ", " else "") ++ n;
        break :blk s;
    };
};

const Assignment = struct { key: Key, value: []const u8 };

/// `yes`/`no` (and `1`/`0`, `true`/`false`) → `1`/`0`.
fn parseBool(raw: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, raw, "1") or std.ascii.eqlIgnoreCase(raw, "yes") or std.ascii.eqlIgnoreCase(raw, "true")) return "1";
    if (std.mem.eql(u8, raw, "0") or std.ascii.eqlIgnoreCase(raw, "no") or std.ascii.eqlIgnoreCase(raw, "false")) return "0";
    return null;
}

/// `2`, `order=2,up=30` or `up=30,order=2` → `order=2,up=30` (Proxmox's
/// `[[order=]\d+] [,up=\d+] [,down=\d+]`).
fn parseStartup(arena: std.mem.Allocator, raw: []const u8) !?[]const u8 {
    const names = [_][]const u8{ "order", "up", "down" };
    var vals: [3]?u32 = .{ null, null, null };
    var it = std.mem.splitScalar(u8, raw, ',');
    var first = true;
    while (it.next()) |part| : (first = false) {
        const eq = std.mem.findScalar(u8, part, '=');
        const name = if (eq) |i| part[0..i] else if (first) "order" else return null;
        const num = if (eq) |i| part[i + 1 ..] else part;
        const i = for (names, 0..) |n, j| {
            if (std.mem.eql(u8, n, name)) break j;
        } else return null;
        if (vals[i] != null or num.len == 0) return null;
        vals[i] = std.fmt.parseInt(u32, num, 10) catch return null;
    }
    var out: std.ArrayList(u8) = .empty;
    for (names, vals) |n, v| if (v) |x| try out.print(arena, "{s}{s}={d}", .{ if (out.items.len > 0) "," else "", n, x });
    return if (out.items.len == 0) null else out.items;
}

/// `cpu,memory` → itself; `0` (none) and `1` (Proxmox's default) kept.
fn parseHotplug(arena: std.mem.Allocator, raw: []const u8) !?[]const u8 {
    if (std.mem.eql(u8, raw, "0") or std.mem.eql(u8, raw, "1")) return raw;
    const known = [_][]const u8{ "network", "disk", "usb", "cpu", "memory", "cloudinit" };
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, raw, ',');
    while (it.next()) |t| {
        for (known) |x| {
            if (std.ascii.eqlIgnoreCase(x, t)) break;
        } else return null;
        if (hasFeature(out.items, t)) continue;
        if (out.items.len > 0) try out.append(arena, ',');
        for (t) |ch| try out.append(arena, std.ascii.toLower(ch));
    }
    return if (out.items.len == 0) null else out.items;
}

/// `feature` is on in a `hotplug` value (`1` = `network,disk,usb`).
fn hasFeature(hotplug: []const u8, feature: []const u8) bool {
    if (std.mem.eql(u8, hotplug, "1")) return hasFeature("network,disk,usb", feature);
    var it = std.mem.tokenizeScalar(u8, hotplug, ',');
    while (it.next()) |t| if (std.ascii.eqlIgnoreCase(t, feature)) return true;
    return false;
}

/// Validate and normalize `KEY=VALUE` (sizes to MiB, booleans to 0/1).
fn parseAssignment(ctx: *Context, word: []const u8) !Assignment {
    const eq = std.mem.findScalar(u8, word, '=') orelse return ctx.fail(error.Usage, "expected KEY=VALUE, got '{s}'", .{word});
    const key = std.meta.stringToEnum(Key, word[0..eq]) orelse
        return ctx.fail(error.Usage, "'{s}' cannot be set here (allowed: {s})", .{ word[0..eq], Key.allowed });
    const raw = word[eq + 1 ..];
    const a = ctx.arena;
    const value: []const u8 = switch (key) {
        .name => blk: {
            if (raw.len == 0 or raw.len > 63 or !validLabel(raw)) return ctx.fail(error.Usage, "name must be a DNS label (letters, digits, '-'), got '{s}'", .{raw});
            break :blk raw;
        },
        .description => blk: {
            if (raw.len > 8192) return ctx.fail(error.Usage, "description is longer than 8192 bytes", .{});
            break :blk raw;
        },
        .tags => blk: {
            var out: std.ArrayList(u8) = .empty;
            var it = std.mem.tokenizeAny(u8, raw, ",; ");
            while (it.next()) |t| {
                for (t) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.')
                    return ctx.fail(error.Usage, "tag '{s}' may only use letters, digits, '-', '_' and '.'", .{t});
                // Proxmox keeps one of two tags that differ only in case
                // (its default tag style): which one would be a guess.
                var seen = std.mem.tokenizeScalar(u8, out.items, ';');
                while (seen.next()) |s| if (std.ascii.eqlIgnoreCase(s, t) and !std.mem.eql(u8, s, t))
                    return ctx.fail(error.Usage, "tags '{s}' and '{s}' differ only in case; keep one", .{ s, t });
                if (out.items.len > 0) try out.append(a, ';');
                try out.appendSlice(a, t);
            }
            break :blk out.items;
        },
        .cores, .sockets => blk: {
            const n = std.fmt.parseInt(u32, raw, 10) catch return ctx.fail(error.Usage, "{t} must be a whole number, got '{s}'", .{ key, raw });
            const max: u32 = if (key == .cores) 128 else 4;
            if (n < 1 or n > max) return ctx.fail(error.Usage, "{t} must be 1-{d}, got {d}", .{ key, max, n });
            break :blk raw;
        },
        .memory, .balloon => blk: {
            if (key == .balloon and std.mem.eql(u8, raw, "0")) break :blk "0";
            const mib = parseMiB(raw) orelse return ctx.fail(error.Usage, "{t} must be a size like 2048, 2G or 512M (MiB without a unit), got '{s}'", .{ key, raw });
            if (key == .memory and mib < 16) return ctx.fail(error.Usage, "memory must be at least 16 MiB", .{});
            break :blk try std.fmt.allocPrint(a, "{d}", .{mib});
        },
        .onboot, .protection, .numa => parseBool(raw) orelse return ctx.fail(error.Usage, "{t} must be yes or no, got '{s}'", .{ key, raw }),
        .startup => (try parseStartup(a, raw)) orelse
            return ctx.fail(error.Usage, "startup must be order=N[,up=SECONDS][,down=SECONDS] (or just N), got '{s}'", .{raw}),
        .vcpus, .cpuunits => blk: {
            const n = std.fmt.parseInt(u32, raw, 10) catch return ctx.fail(error.Usage, "{t} must be a whole number, got '{s}'", .{ key, raw });
            const max: u32 = if (key == .vcpus) 512 else 10000;
            if (n < 1 or n > max) return ctx.fail(error.Usage, "{t} must be 1-{d}, got {d}", .{ key, max, n });
            break :blk raw;
        },
        .cpulimit => blk: {
            for (raw) |ch| if (!std.ascii.isDigit(ch) and ch != '.') return ctx.fail(error.Usage, "cpulimit must be a number of CPUs 0-128 (0 = no limit), got '{s}'", .{raw});
            const v = std.fmt.parseFloat(f64, raw) catch return ctx.fail(error.Usage, "cpulimit must be a number of CPUs 0-128 (0 = no limit), got '{s}'", .{raw});
            if (v > 128) return ctx.fail(error.Usage, "cpulimit must be 0-128, got '{s}'", .{raw});
            break :blk try std.fmt.allocPrint(a, "{d}", .{v});
        },
        .hotplug => (try parseHotplug(a, raw)) orelse
            return ctx.fail(error.Usage, "hotplug must be a comma list of network, disk, usb, cpu, memory, cloudinit — or 0 (none) or 1 (network,disk,usb) — got '{s}'", .{raw}),
    };
    return .{ .key = key, .value = value };
}

pub fn validLabel(s: []const u8) bool {
    if (s[0] == '-' or s[s.len - 1] == '-') return false;
    for (s) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-') return false;
    return true;
}

/// `2048` (MiB), `512M`, `2G`, `1.5G`.
pub fn parseMiB(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    const last = std.ascii.toUpper(s[s.len - 1]);
    const scale: f64 = switch (last) {
        'G' => 1024,
        'M' => 1,
        else => if (std.ascii.isDigit(last)) 1 else return null,
    };
    const digits = if (std.ascii.isDigit(last)) s else s[0 .. s.len - 1];
    const v = std.fmt.parseFloat(f64, digits) catch return null;
    if (!(v > 0) or v * scale > 4 * 1024 * 1024) return null;
    return @intFromFloat(@round(v * scale));
}

const SetOp = struct {
    c: *pve.Client,
    word: []const u8,
    wanted: []const Assignment,
    risk: ui.blocks.Risk = .normal,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    vm: ?vms.Vm = null,
    config: Value = .null,
    digest: []const u8 = "",
    changes: []const Assignment = &.{},
    /// `--reboot`: apply changes that wait for a restart.
    reboot: bool = false,
    rebooted: ?[]const u8 = null,
    result: []const u8 = "configuration applied and verified",

    pub fn read(op: *SetOp, ctx: *Context) !void {
        op.vm = try vms.resolve(op.c, op.word);
        op.target = try vmLabel(ctx, op.vm.?);
        // An artoo guest's name lives in many places; Proxmox's label
        // alone would leave it half-renamed.
        for (op.wanted) |w| if (w.key == .name and template.taggedWith(op.vm.?.tags, "artoo"))
            return ctx.fail(error.Refused, "{s} is an artoo guest: its name is also its hostname, DNS and UniFi records, pinned key, password entry, services, fences, tailnet name and watchdog series — use 'artoo vm rename {s} {s}'", .{ op.vm.?.name, op.vm.?.name, w.value });
        op.config = try vms.config(op.c, op.vm.?.vmid);
        op.digest = pve.str(op.config, "digest") orelse "";
    }

    /// Proxmox stores tags sorted and without duplicates: they are a set,
    /// not a string. Case is kept, so it counts.
    fn sameValue(key: Key, stored: []const u8, wanted: []const u8) bool {
        if (key != .tags) return std.mem.eql(u8, stored, wanted);
        return tagsWithin(stored, wanted) and tagsWithin(wanted, stored);
    }

    fn tagsWithin(xs: []const u8, ys: []const u8) bool {
        var it = std.mem.tokenizeAny(u8, xs, ",; ");
        outer: while (it.next()) |x| {
            var jt = std.mem.tokenizeAny(u8, ys, ",; ");
            while (jt.next()) |y| if (std.mem.eql(u8, x, y)) continue :outer;
            return false;
        }
        return true;
    }

    fn current(op: *SetOp, ctx: *Context, key: Key) !?[]const u8 {
        if (op.config != .object) return null;
        const v = op.config.object.get(@tagName(key)) orelse return null;
        return switch (v) {
            .string => |s| s,
            .integer => |n| try std.fmt.allocPrint(ctx.arena, "{d}", .{n}),
            .float => |f| try std.fmt.allocPrint(ctx.arena, "{d}", .{f}),
            else => null,
        };
    }

    /// The value after this change: the one given, else the stored one.
    fn effective(op: *SetOp, ctx: *Context, key: Key) !?[]const u8 {
        for (op.wanted) |w| if (w.key == key) return w.value;
        return op.current(ctx, key);
    }

    fn effectiveInt(op: *SetOp, ctx: *Context, key: Key, default: u64) !u64 {
        const t = (try op.effective(ctx, key)) orelse return default;
        // `memory` may be stored as `current=2048`.
        return std.fmt.parseInt(u64, std.mem.cutPrefix(u8, t, "current=") orelse t, 10) catch default;
    }

    /// Checks across keys, against what is stored: what Proxmox would only
    /// refuse at the next start (or not at all) is refused here.
    fn check(op: *SetOp, ctx: *Context) !void {
        var cpu = false;
        var mem = false;
        var plug = false;
        for (op.changes) |w| switch (w.key) {
            .cores, .sockets, .vcpus => cpu = true,
            .memory, .balloon => mem = true,
            .hotplug, .numa => plug = true,
            else => {},
        };
        if (cpu) {
            const cores = try op.effectiveInt(ctx, .cores, 1);
            const sockets = try op.effectiveInt(ctx, .sockets, 1);
            const total = cores * sockets;
            if (try op.effective(ctx, .vcpus)) |_| {
                const vcpus = try op.effectiveInt(ctx, .vcpus, total);
                if (vcpus > total) return ctx.fail(error.Usage, "vcpus {d} is more than cores × sockets = {d}", .{ vcpus, total });
            }
            const host = try op.c.get(try op.c.nodePath("/status", .{}));
            if (pve.uint(pve.obj(host, "cpuinfo"), "cpus")) |n| if (total > n)
                return ctx.fail(error.Usage, "cores × sockets = {d} vCPUs, but the host has {d} CPUs; Proxmox would refuse to start the VM", .{ total, n });
        }
        if (mem) {
            const memory = try op.effectiveInt(ctx, .memory, 512);
            const balloon = try op.effectiveInt(ctx, .balloon, 0);
            if (balloon > memory) return ctx.fail(error.Usage, "balloon {d} MiB (the least RAM the guest keeps) is more than memory {d} MiB", .{ balloon, memory });
        }
        if (plug) {
            const hotplug = (try op.effective(ctx, .hotplug)) orelse "1";
            if (hasFeature(hotplug, "memory") and !std.mem.eql(u8, (try op.effective(ctx, .numa)) orelse "0", "1"))
                return ctx.fail(error.Usage, "memory hotplug needs NUMA: add numa=yes", .{});
        }
    }

    pub fn plan(op: *SetOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        var real: std.ArrayList(Assignment) = .empty;
        var hot = false;
        for (op.wanted) |w| {
            const cur = try op.current(ctx, w.key);
            if (cur != null and sameValue(w.key, cur.?, w.value)) continue;
            try real.append(a, w);
            hot = hot or w.key.hot();
            try changes.append(a, .{ .field = @tagName(w.key), .from = if (cur) |x| try k.clean(ctx, x) else null, .to = try k.clean(ctx, w.value) });
        }
        if (real.items.len == 0) return null;
        op.changes = real.items;
        try op.check(ctx);
        const v = op.vm.?;
        var notes: std.ArrayList([]const u8) = .empty;
        var impact: std.ArrayList([]const u8) = .empty;
        if (op.reboot) {
            op.reboot = hot and v.running();
            if (!v.running())
                try notes.append(a, try std.fmt.allocPrint(a, "--reboot: the VM is {s}; the changes apply when it starts ('artoo vm start {s}').", .{ try k.clean(ctx, v.status), op.target }))
            else if (!hot)
                try notes.append(a, "--reboot: none of these changes waits for a restart; the VM is not rebooted.")
            else {
                try changes.append(a, .{ .field = "status", .from = "running", .to = "rebooted, if a change waits for it" });
                try impact.append(a, "If a change stays pending, Proxmox reboots the VM (stop and start); its services are briefly unavailable");
            }
        } else if (hot and v.running()) try notes.append(a, "The VM is running: CPU/memory changes may stay pending until it restarts ('artoo vm config' shows them; --reboot applies them).");
        for (op.changes) |w| if (w.key == .memory) try op.memoryNotes(ctx, w.value, &notes);
        try notes.append(a, "Guarded by the config digest: a concurrent change makes Proxmox refuse the write.");
        return .{
            .action = try std.fmt.allocPrint(a, "Configure VM {s} ({d})", .{ op.target, v.vmid }),
            .target = try nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = impact.items,
            .notes = notes.items,
        };
    }

    pub fn fingerprint(op: *SetOp) []const u8 {
        return op.digest;
    }

    /// What a running guest with an answering agent uses now,
    /// and a warning when the new size (MiB) leaves less than 512 MiB
    /// above it.
    fn memoryNotes(op: *SetOp, ctx: *Context, mib_text: []const u8, notes: *std.ArrayList([]const u8)) !void {
        const v = op.vm.?;
        if (!v.running() or !vms.agentEnabled(op.config) or !try agent.ping(op.c, v.vmid)) return;
        const g = (try vms.guestMem(op.c, v.vmid, true)) orelse return;
        if (g.source != .agent) return;
        const a = ctx.arena;
        const used = try k.fmt(ctx, ui.values.bytes(g.used));
        try notes.append(a, try std.fmt.allocPrint(a, "The guest uses {s} of {s} now (MemTotal − MemAvailable).", .{ used, try k.fmt(ctx, ui.values.bytes(g.total)) }));
        const mib = std.fmt.parseInt(u64, mib_text, 10) catch return;
        const margin: u64 = 512 * 1024 * 1024;
        if (mib * 1024 * 1024 < g.used +| margin)
            try notes.append(a, try std.fmt.allocPrint(a, "Warning: {d} MiB leaves less than 512 MiB above the {s} the guest uses now.", .{ mib, used }));
    }

    pub fn send(op: *SetOp, ctx: *Context) !void {
        var params: std.ArrayList(pve.Param) = .empty;
        for (op.changes) |w| try params.append(ctx.arena, .{ .name = @tagName(w.key), .value = w.value });
        try params.append(ctx.arena, .{ .name = "digest", .value = op.digest });
        _ = try op.c.send(.PUT, try op.c.nodePath("/qemu/{d}/config", .{op.vm.?.vmid}), params.items);
    }

    /// `--reboot`: when a change waits for the restart, reboot through
    /// Proxmox (a reboot inside the guest would not apply it).
    pub fn track(op: *SetOp, ctx: *Context) !void {
        if (!op.reboot) return;
        const v = op.vm.?;
        const ks = try vms.keys(ctx.arena, try vms.pendingRaw(op.c, v.vmid));
        var waits = false;
        for (op.changes) |w| for (ks) |key| {
            waits = waits or (key.waiting() and std.mem.eql(u8, key.key, @tagName(w.key)));
        };
        if (!waits) return;
        op.rebootNow(ctx) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                ctx.diag = try std.fmt.allocPrint(ctx.arena, "configuration saved, but the reboot failed: {s}; 'artoo vm reboot {s}'", .{ ctx.diag orelse @errorName(err), op.target });
                return err;
            },
        };
    }

    fn rebootNow(op: *SetOp, ctx: *Context) !void {
        const c = op.c;
        const id = op.vm.?.vmid;
        const upid = try tasks.upidOf(c, try c.send(.POST, try c.nodePath("/qemu/{d}/status/reboot", .{id}), &.{}), "the reboot");
        const task = try waitTask(c, upid, Power.reboot.deadline());
        if (!try waitStatus(ctx, c, id, "running", 30)) return ctx.fail(error.Partial, "the reboot ran ({s}), but {s} is not running", .{ task, op.target });
        op.rebooted = task;
    }

    /// The stored configuration must hold every change; one that waits
    /// for the next start is named in the result.
    pub fn verify(op: *SetOp, ctx: *Context) !bool {
        const a = ctx.arena;
        const ks = try vms.keys(a, try vms.pendingRaw(op.c, op.vm.?.vmid));
        op.config = try vms.storedConfig(a, ks);
        for (op.changes) |w| {
            const cur = try op.current(ctx, w.key) orelse return false;
            if (!sameValue(w.key, cur, w.value)) return false;
        }
        var later: std.ArrayList([]const u8) = .empty;
        for (op.changes) |w| for (ks) |key| {
            if (key.waiting() and std.mem.eql(u8, key.key, @tagName(w.key))) try later.append(a, try std.fmt.allocPrint(a, "{s} {s}", .{ @tagName(w.key), try k.clean(ctx, w.value) }));
        };
        if (op.rebooted) |task| {
            if (later.items.len > 0) return ctx.fail(error.Partial, "{s} rebooted ({s}), but {s} still pending", .{ op.target, task, try std.mem.join(a, ", ", later.items) });
            op.result = try std.fmt.allocPrint(a, "configuration applied; {s} rebooted ({s})", .{ op.target, task });
        } else if (later.items.len > 0) {
            const v = op.vm.?;
            op.result = try std.fmt.allocPrint(a, "configuration saved; {s} pending until {s} — 'artoo vm {s} {s}'", .{
                try std.mem.join(a, ", ", later.items),
                if (v.running()) "restart" else "the next start",
                if (v.running()) "reboot" else "start",
                op.target,
            });
        }
        return true;
    }

    pub fn done(op: *SetOp) []const u8 {
        return op.result;
    }
};

pub const set = struct {
    pub const name = "set";
    pub const summary = "Change a VM's settings: CPU, memory, tags, boot order, …";
    pub const details =
        \\Changes one or more of the VM's Proxmox settings in one write. Only
        \\these keys are accepted:
        \\  name=NAME              rename (a DNS label; artoo guests: vm rename)
        \\  description=TEXT       notes shown in Proxmox
        \\  tags=A,B               replaces all tags (keep artoo, role-ROLE)
        \\  onboot=yes|no          start with the host
        \\  startup=order=N[,up=S][,down=S]   boot order and delays (seconds)
        \\  protection=yes|no      Proxmox refuses to destroy the VM
        \\  cores=N  sockets=N  vcpus=N       CPU layout
        \\  cpulimit=N             CPU cap in CPUs (0 = none)
        \\  cpuunits=N             CPU weight under load (1-10000)
        \\  memory=SIZE            RAM in MiB, or 512M / 2G
        \\  balloon=SIZE           least RAM ballooning leaves (0 = off)
        \\  numa=yes|no            needed for memory hotplug
        \\  hotplug=LIST|0|1       network,disk,usb,cpu,memory,cloudinit
        \\
        \\The values are checked together: cores × sockets within the host's
        \\CPUs, vcpus within cores × sockets, balloon within memory, memory
        \\hotplug only with numa. Keys that already have the value are left
        \\out; if nothing changes, the command exits 5. The write is refused
        \\if the configuration changed since artoo read it.
        \\
        \\CPU and memory changes on a running VM may wait for a restart;
        \\--reboot reboots it through Proxmox, or run 'artoo vm reboot' later.
        \\An artoo guest's name is changed with 'artoo vm rename'.
    ;
    pub const positionals = [_]cli.Positional{ vm_arg, .{ .name = "KEY=VALUE", .help = "One or more assignments", .variadic = true, .choices = &.{
        .{ .text = "name=", .help = "Rename (a DNS label)" },
        .{ .text = "description=", .help = "Notes shown in Proxmox" },
        .{ .text = "tags=", .help = "Comma list; replaces all tags (keep artoo, role-ROLE)" },
        .{ .text = "onboot=", .help = "Start with the host (yes/no)", .values = &.{ "yes", "no" } },
        .{ .text = "startup=", .help = "Boot order and delays: order=N[,up=S][,down=S]" },
        .{ .text = "protection=", .help = "Proxmox refuses to destroy the VM (yes/no)", .values = &.{ "yes", "no" } },
        .{ .text = "cores=", .help = "vCPU cores per socket (1-128)" },
        .{ .text = "sockets=", .help = "CPU sockets (1-4)" },
        .{ .text = "vcpus=", .help = "vCPUs online (up to cores × sockets)" },
        .{ .text = "cpulimit=", .help = "CPU cap in CPUs (0-128, 0 = none)" },
        .{ .text = "cpuunits=", .help = "CPU weight under load (1-10000, default 100)" },
        .{ .text = "memory=", .help = "RAM in MiB, or 512M/2G" },
        .{ .text = "balloon=", .help = "Least RAM ballooning leaves (MiB, 512M/2G; 0 = off)" },
        .{ .text = "numa=", .help = "NUMA (yes/no; needed for memory hotplug)", .values = &.{ "yes", "no" } },
        .{ .text = "hotplug=", .help = "Live-pluggable: network,disk,usb,cpu,memory,cloudinit (0/1)" },
    } } };
    pub const flags = [_]cli.Flag{.{ .long = "reboot", .help = "Reboot the VM when a change waits for a restart" }};
    pub const examples = [_][]const u8{ "artoo vm set web-01 protection=yes -n", "artoo vm set web-01 memory=4G cores=2 --reboot", "artoo vm set 100 tags=artoo,web onboot=yes startup=order=1,up=30" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const words = args.rest("KEY=VALUE");
        if (words.len == 0) return ctx.fail(error.Usage, "give at least one KEY=VALUE", .{});
        var wanted: std.ArrayList(Assignment) = .empty;
        for (words) |w| {
            const asg = try parseAssignment(ctx, w);
            for (wanted.items) |x| if (x.key == asg.key) return ctx.fail(error.Usage, "{t} is given twice", .{asg.key});
            try wanted.append(ctx.arena, asg);
        }
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: SetOp = .{ .c = &c, .word = args.pos("VM"), .wanted = wanted.items, .reboot = args.has("reboot") };
        try exec.run(ctx, &op, .{});
        try refreshSshBlock(ctx, &op);
    }
};

/// `ssh-jump` is a tag: a guest whose tags changed gets its block in
/// `~/.artoo/ssh_config` rewritten, when the file has one.
fn refreshSshBlock(ctx: *Context, op: *const SetOp) !void {
    if (ctx.globals.dry_run or ctx.globals.no_wait) return;
    const v = op.vm orelse return;
    for (op.changes) |w| {
        if (w.key != .tags) continue;
        if (!try vm_ssh.present(ctx) or !try vm_ssh.hasBlock(ctx, v.name)) return;
        const block = vm_ssh.blockOf(v.name, op.config) orelse return;
        vm_ssh.put(ctx, v.name, block) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => return ctx.fail(error.Partial, "tags changed, but {s} was not updated: {s}; run 'artoo vm ssh-config'", .{ ssh_config.default_path, ctx.diag orelse @errorName(err) }),
        };
        try ctx.err.print("artoo: updated Host {s} in {s}\n", .{ v.name, ssh_config.default_path });
        return;
    }
}

// ---------------------------------------------------------------- clone

const CloneOp = struct {
    c: *pve.Client,
    word: []const u8,
    new_name: []const u8,
    want_id: ?u32,
    /// `--backup`: the copy joins this pool (`backup.pool`).
    backup_pool: ?[]const u8 = null,
    risk: ui.blocks.Risk = .normal,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    src: ?vms.Vm = null,
    new_id: u32 = 0,
    state: []const u8 = "",
    upid: []const u8 = "",
    result: []const u8 = "",

    pub fn read(op: *CloneOp, ctx: *Context) !void {
        const c = op.c;
        const all = try vms.list(c);
        op.src = switch (try vms.find(all, ctx.arena, op.word)) {
            .vm => |v| v,
            else => try vms.resolve(c, op.word),
        };
        for (all) |v| if (std.ascii.eqlIgnoreCase(v.name, op.new_name))
            return ctx.fail(error.Refused, "a VM named '{s}' already exists ({d})", .{ op.new_name, v.vmid });
        if (op.want_id) |id| {
            for (pve.items(try c.get("/cluster/resources?type=vm"))) |v| if (pve.uint(v, "vmid") == id)
                return ctx.fail(error.Refused, "VMID {d} is taken", .{id});
            op.new_id = id;
        } else op.new_id = try vms.freeVmid(c, 200);
        if (op.backup_pool) |pool_id| _ = try backup.readPool(c, pool_id);
        op.target = op.new_name;
        op.state = try std.fmt.allocPrint(ctx.arena, "{d}:{d}", .{ op.src.?.vmid, op.new_id });
    }

    pub fn plan(op: *CloneOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        const s = op.src.?;
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        try changes.appendSlice(a, &.{
            .{ .field = "VM", .from = null, .to = try std.fmt.allocPrint(a, "{d} {s}", .{ op.new_id, op.new_name }) },
            .{ .field = "disks", .from = null, .to = try std.fmt.allocPrint(a, "full copy ({f})", .{ui.values.bytes(s.maxdisk)}) },
        });
        if (op.backup_pool) |p| {
            try changes.append(a, .{ .field = "backup", .from = null, .to = try std.fmt.allocPrint(a, "pool {s}", .{p}) });
        } else if (try backup.configured(ctx)) |p| try changes.append(a, .{ .field = "backup", .from = null, .to = try std.fmt.allocPrint(a, "none: not in pool {s} (--backup adds it)", .{p}) });
        return .{
            .action = try std.fmt.allocPrint(a, "Clone {s} ({d}) to {s} ({d})", .{ try vmLabel(ctx, s), s.vmid, op.new_name, op.new_id }),
            .target = try nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = try a.dupe([]const u8, &.{"Copies the source disks on Proxmox's storage; large disks take minutes"}),
            .recovery = try std.fmt.allocPrint(a, "artoo vm rm {s}", .{op.new_name}),
        };
    }

    pub fn fingerprint(op: *CloneOp) []const u8 {
        return op.state;
    }

    pub fn send(op: *CloneOp, ctx: *Context) !void {
        const c = op.c;
        var params: std.ArrayList(pve.Param) = .empty;
        try params.appendSlice(ctx.arena, &.{
            .{ .name = "newid", .value = try std.fmt.allocPrint(ctx.arena, "{d}", .{op.new_id}) },
            .{ .name = "name", .value = op.new_name },
            .{ .name = "full", .value = "1" },
        });
        if (op.backup_pool) |p| try params.append(ctx.arena, .{ .name = "pool", .value = p });
        op.upid = try tasks.upidOf(c, try c.send(.POST, try c.nodePath("/qemu/{d}/clone", .{op.src.?.vmid}), params.items), "the clone");
    }

    pub fn track(op: *CloneOp, _: *Context) !void {
        op.result = try waitTask(op.c, op.upid, 1800);
    }

    pub fn verify(op: *CloneOp, ctx: *Context) !bool {
        const made = switch (try vms.find(try vms.list(op.c), ctx.arena, try std.fmt.allocPrint(ctx.arena, "{d}", .{op.new_id}))) {
            .vm => |v| std.mem.eql(u8, v.name, op.new_name),
            else => false,
        };
        if (!made) return false;
        const pool_id = op.backup_pool orelse return true;
        return (try backup.readPool(op.c, pool_id)).has(op.new_id);
    }

    pub fn done(op: *CloneOp) []const u8 {
        return std.fmt.allocPrint(op.c.ctx.arena, "{s} ({d}) created ({s})", .{ op.new_name, op.new_id, op.result }) catch "done";
    }
};

pub const clone = struct {
    pub const name = "clone";
    pub const summary = "Copy a VM or template to a new VM";
    pub const details =
        \\Makes a full, independent copy of a VM or template, disks included,
        \\under a new name; large disks take minutes. Only Proxmox changes;
        \\the copy keeps the source's settings and gets no UniFi or DNS
        \\record, stored password or pinned host key. For a ready guest use
        \\'artoo vm new' instead.
        \\
        \\Copies are often short-lived, so a copy is not backed up: --backup
        \\adds it to backup.pool, the Proxmox pool a vzdump job backs up.
        \\
        \\Refused when a VM of that name exists or the VMID is taken. Undo
        \\with 'artoo vm rm NEWNAME'.
    ;
    pub const positionals = [_]cli.Positional{ vm_arg, .{ .name = "NEWNAME", .help = "Name of the new VM (a DNS label)" } };
    pub const flags = [_]cli.Flag{
        .{ .long = "id", .kind = .int, .metavar = "VMID", .help = "VMID for the copy (default: lowest free ≥ 200)" },
        .{ .long = "backup", .help = "Add the copy to backup.pool, so it is backed up" },
    };
    pub const examples = [_][]const u8{ "artoo vm clone ubuntu-2604 web-01 -n", "artoo vm clone ubuntu-2604 web-01", "artoo vm clone 9000 web-02 --id 210" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const new_name = args.pos("NEWNAME");
        if (new_name.len > 63 or !validLabel(new_name)) return ctx.fail(error.Usage, "NEWNAME must be a DNS label (letters, digits, '-'), got '{s}'", .{new_name});
        const want: ?u32 = if (args.int("id")) |id| blk: {
            if (id < 100 or id > 999_999_999) return ctx.fail(error.Usage, "--id must be 100-999999999, got {d}", .{id});
            break :blk @intCast(id);
        } else null;
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const pool_id: ?[]const u8 = if (args.has("backup")) try backup.required(ctx) else null;
        var op: CloneOp = .{ .c = &c, .word = args.pos("VM"), .new_name = new_name, .want_id = want, .backup_pool = pool_id };
        try exec.run(ctx, &op, .{});
    }
};

// ---------------------------------------------------------------- rm

/// `ip=192.168.1.200/24,gw=…` → `192.168.1.200`.
pub fn staticAddress(cfg: Value) ?[]const u8 {
    const ipc = pve.str(cfg, "ipconfig0") orelse return null;
    var it = std.mem.tokenizeScalar(u8, ipc, ',');
    while (it.next()) |part| {
        const v = std.mem.cutPrefix(u8, part, "ip=") orelse continue;
        return v[0 .. std.mem.findScalar(u8, v, '/') orelse v.len];
    }
    return null;
}

const RmOp = struct {
    c: *pve.Client,
    word: []const u8,
    keep_dns: bool,
    risk: ui.blocks.Risk = .destructive,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    vm: ?vms.Vm = null,
    config: Value = .null,
    state: []const u8 = "",
    /// DNS record to remove (matched by name and address), or why not.
    record: ?dns.ARecord = null,
    dns_note: ?[]const u8 = null,
    /// UniFi client record to forget (the VM's MAC and name), or why not.
    client: ?classic.Record = null,
    client_note: ?[]const u8 = null,
    /// Why service routes could not be checked.
    svc_note: ?[]const u8 = null,
    secret: bool = false,
    host_key: bool = false,
    /// Its block in `~/.artoo/ssh_config`.
    ssh_block: bool = false,
    /// The watchdog holding this VM's metrics, or why not.
    watch_vm: ?vms.Vm = null,
    watch_series: usize = 0,
    watch_note: ?[]const u8 = null,
    /// The Tailscale API, when set up, and the lab device of
    /// this VM on the tailnet, or why not.
    tsc: ?tsapi.Client = null,
    ts_dev: ?tn.Device = null,
    ts_note: ?[]const u8 = null,
    /// Its Rex host on this machine, when artoo recorded it.
    rex: ?rex_hosts.Recorded = null,
    /// `backup.pool`, when the VM is in it, or why it was not checked.
    backup_pool: ?[]const u8 = null,
    backup_note: ?[]const u8 = null,
    ledger: exec.Ledger = .{},

    /// Its device on the tailnet: removed after the destroy, when it is a
    /// lab device.
    fn readTailnet(op: *RmOp, ctx: *Context) !void {
        const v = op.vm.?;
        if (op.tsc == null) {
            if (!try tsapi.configured(ctx)) return;
            op.tsc = tsapi.Client.open(ctx, .main) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    op.ts_note = try std.fmt.allocPrint(ctx.arena, "Tailnet not checked: {s}; remove its device with 'artoo ts device rm {s}'", .{ ctx.diag orelse @errorName(err), v.name });
                    ctx.diag = null;
                    return;
                },
            };
        }
        const c = &op.tsc.?;
        const list = tn.devices(c) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                op.ts_note = try std.fmt.allocPrint(ctx.arena, "Tailnet not checked: {s}", .{ctx.diag orelse @errorName(err)});
                ctx.diag = null;
                return;
            },
        };
        const own: tn.Ownership = .{
            .artoo_vms = if (template.taggedWith(v.tags, "artoo")) try ctx.arena.dupe([]const u8, &.{v.name}) else &.{},
            .tags = try ts_cmd.labTags(ctx),
        };
        op.ts_dev = null;
        for (list) |d| if (std.ascii.eqlIgnoreCase(d.machine, v.name)) {
            if (own.reason(d) == null) {
                op.ts_note = try std.fmt.allocPrint(ctx.arena, "Tailnet device {s} kept: it is not a lab device", .{try k.clean(ctx, d.name)});
                continue;
            }
            op.ts_dev = d;
        };
    }

    pub fn read(op: *RmOp, ctx: *Context) !void {
        const v = try vms.resolve(op.c, op.word);
        op.vm = v;
        op.target = try vmLabel(ctx, v);
        op.config = try vms.config(op.c, v.vmid);
        op.state = try std.fmt.allocPrint(ctx.arena, "{s}:{s}", .{ v.status, pve.str(op.config, "digest") orelse "" });
        if (v.template) return ctx.fail(error.Refused, "{s} is a template; use 'artoo template rm'", .{op.target});
        // Proxmox would refuse the destroy only after the forced stop.
        if (pve.flag(op.config, "protection")) return ctx.fail(error.Refused, "{s} is protected; 'artoo vm set {s} protection=no' first", .{ op.target, op.target });
        if (v.name.len > 0) {
            const used = try svc.pointingAt(ctx, op.c, v.name);
            if (used.names.len > 0) return ctx.fail(error.Refused, "{s} {s} {s} at {s}; move {s} ('artoo svc set NAME VM:PORT') or remove {s} ('artoo svc rm NAME') first", .{ if (used.names.len == 1) "service" else "services", try std.mem.join(ctx.arena, ", ", used.names), if (used.names.len == 1) "points" else "point", op.target, if (used.names.len == 1) "it" else "them", if (used.names.len == 1) "it" else "them" });
            op.svc_note = used.note;
        }
        try op.readUnifi(ctx);
        const store = try ctx.secretStore();
        if (v.name.len > 0) op.secret = store.exists(ctx.io, ctx.arena, try std.fmt.allocPrint(ctx.arena, "guest/{s}", .{v.name})) catch false;
        if (v.name.len > 0) {
            const kh = std.Io.Dir.cwd().readFileAlloc(ctx.io, try known_hosts.path(ctx), ctx.arena, .limited(1 << 20)) catch "";
            op.host_key = !std.mem.eql(u8, try known_hosts.update(ctx.arena, kh, v.name, null), kh);
            op.ssh_block = try vm_ssh.present(ctx) and try vm_ssh.hasBlock(ctx, v.name);
        }
        if (v.name.len > 0) try op.readWatch(ctx);
        if (v.name.len > 0) try op.readTailnet(ctx);
        if (v.name.len > 0) op.rex = try rex_hosts.recordedHost(ctx, v.name);
        try op.readBackup(ctx);
    }

    /// Proxmox drops a destroyed guest from its pool; a step checks it.
    fn readBackup(op: *RmOp, ctx: *Context) !void {
        op.backup_pool = null;
        const pool_id = (try backup.configured(ctx)) orelse return;
        const p = bk.pool(op.c, pool_id) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                op.backup_note = try std.fmt.allocPrint(ctx.arena, "Backup pool {s} not checked: {s}", .{ pool_id, ctx.diag orelse @errorName(err) });
                ctx.diag = null;
                return;
            },
        };
        if (p) |x| if (x.has(op.vm.?.vmid)) {
            op.backup_pool = pool_id;
        };
    }

    /// Its metrics on the watchdog: forgotten after the destroy, so alerts
    /// about a VM that no longer exists resolve instead of firing for a day.
    fn readWatch(op: *RmOp, ctx: *Context) !void {
        const v = op.vm.?;
        const w = (watch.findWatchVm(op.c) catch null) orelse return;
        if (w.vmid == v.vmid) return;
        const later = try std.fmt.allocPrint(ctx.arena, "'artoo watch forget {s}' afterwards", .{v.name});
        if (!w.running()) {
            op.watch_note = try std.fmt.allocPrint(ctx.arena, "Watchdog {s} is {s}: its metrics of {s} stay; {s}", .{ w.name, w.status, v.name, later });
            return;
        }
        op.watch_series = watch.hostSeries(op.c, w, v.name) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                op.watch_note = try std.fmt.allocPrint(ctx.arena, "Watchdog not checked: {s}; {s}", .{ ctx.diag orelse @errorName(err), later });
                ctx.diag = null;
                return;
            },
        };
        if (op.watch_series > 0) op.watch_vm = w;
    }

    fn readUnifi(op: *RmOp, ctx: *Context) !void {
        const v = op.vm.?;
        if (v.name.len == 0) return;
        var u = unifi.Client.open(ctx) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                op.dns_note = try std.fmt.allocPrint(ctx.arena, "UniFi not checked: {s}", .{ctx.diag orelse @errorName(err)});
                ctx.diag = null;
                return;
            },
        };
        defer u.deinit();
        try op.readClient(ctx, &u);
        try op.readDns(ctx, &u);
    }

    /// Only the record for this VM's MAC that carries the VM's name.
    fn readClient(op: *RmOp, ctx: *Context, u: *unifi.Client) !void {
        const v = op.vm.?;
        const mac = try classic.netMac(ctx.arena, pve.str(op.config, "net0") orelse "") orelse return;
        const records = classic.records(u) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                op.client_note = try std.fmt.allocPrint(ctx.arena, "Client record not checked: {s}", .{ctx.diag orelse @errorName(err)});
                ctx.diag = null;
                return;
            },
        };
        const r = classic.find(records, mac) orelse return;
        if (std.mem.eql(u8, r.name, v.name)) {
            op.client = r;
        } else {
            op.client_note = try std.fmt.allocPrint(ctx.arena, "Client record {s} kept: it is named '{s}', not {s}", .{ mac, try k.clean(ctx, r.name), v.name });
        }
    }

    fn readDns(op: *RmOp, ctx: *Context, u: *unifi.Client) !void {
        if (op.keep_dns) return;
        const v = op.vm.?;
        const cfg = try ctx.config();
        const fqdn = dns.fqdn(ctx.arena, v.name, cfg.guests.domain) catch return;
        const records = dns.list(u) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                op.dns_note = try std.fmt.allocPrint(ctx.arena, "DNS not checked: {s}", .{ctx.diag orelse @errorName(err)});
                ctx.diag = null;
                return;
            },
        };
        const r = dns.find(records, fqdn) orelse return;
        const addr = staticAddress(op.config);
        if (addr != null and std.mem.eql(u8, addr.?, r.ipv4)) {
            op.record = r;
        } else {
            op.dns_note = try std.fmt.allocPrint(ctx.arena, "{s} → {s} kept: it does not match this VM's address ({s})", .{ fqdn, r.ipv4, addr orelse "none configured" });
        }
    }

    pub fn plan(op: *RmOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        const v = op.vm.?;
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        if (v.running()) try changes.append(a, .{ .field = "status", .from = "running", .to = "stopped (forced)" });
        try changes.append(a, .{ .field = "VM", .from = try std.fmt.allocPrint(a, "{d} {s}", .{ v.vmid, op.target }), .to = null });
        try changes.append(a, .{ .field = "disks", .from = try std.fmt.allocPrint(a, "all ({f})", .{ui.values.bytes(v.maxdisk)}), .to = null });
        if (op.client) |r| try changes.append(a, .{ .field = "client record", .from = try std.fmt.allocPrint(a, "{s} ({s}), Fixed IP {s} on UniFi", .{ try k.clean(ctx, r.name), r.mac, r.fixed_ip orelse "off" }), .to = null });
        if (op.record) |r| try changes.append(a, .{ .field = "DNS record", .from = try std.fmt.allocPrint(a, "{s} {s} {s}", .{ try k.clean(ctx, r.domain), ctx.ui.glyphs.arrow, r.ipv4 }), .to = null });
        if (op.secret) try changes.append(a, .{ .field = "Keychain", .from = try std.fmt.allocPrint(a, "guest/{s} password", .{op.target}), .to = null });
        if (op.host_key) try changes.append(a, .{ .field = "host key", .from = try std.fmt.allocPrint(a, "{s} entry {s}", .{ known_hosts.default_path, op.target }), .to = null });
        if (op.ssh_block) try changes.append(a, .{ .field = "ssh config", .from = try std.fmt.allocPrint(a, "Host {s} in {s}", .{ op.target, ssh_config.default_path }), .to = null });
        if (op.watch_vm) |w| try changes.append(a, .{ .field = "metrics", .from = try std.fmt.allocPrint(a, "{d} series with host={s} on {s}", .{ op.watch_series, op.target, w.name }), .to = null });
        if (op.ts_dev) |d| try changes.append(a, .{ .field = "tailnet device", .from = try std.fmt.allocPrint(a, "{s} ({s})", .{ try k.clean(ctx, d.name), try k.clean(ctx, d.id) }), .to = null });
        if (op.backup_pool) |p| try changes.append(a, .{ .field = "backup pool", .from = try std.fmt.allocPrint(a, "{s} (its backups stay until the retention prunes them)", .{p}), .to = null });
        var notes: std.ArrayList([]const u8) = .empty;
        if (op.rex) |r| {
            if (r.skipped()) |why| {
                try notes.append(a, try std.fmt.allocPrint(a, "Rex host {s} kept: {s}; 'artoo rex hosts sync' removes it later.", .{ r.label, why }));
            } else try changes.append(a, .{ .field = "Rex host", .from = if (r.listed) |h| try std.fmt.allocPrint(a, "{s} ({s})", .{ try k.clean(ctx, h.label), try k.clean(ctx, try std.mem.join(a, ", ", h.endpoints)) }) else try std.fmt.allocPrint(a, "{s} in {s} (no such host now)", .{ r.label, rex_hosts.record_path }), .to = null });
            if (r.listed) |h| if (h.in_app and r.rex() != null) try notes.append(a, try rex_hosts.appNote(a, try k.clean(ctx, h.label), "remove it"));
        }
        if (op.client_note) |n| try notes.append(a, n);
        if (op.client) |r| if (r.fixed_ip) |ip|
            try notes.append(a, try std.fmt.allocPrint(a, "UniFi keeps {s} as a connected client for several minutes after the VM stops; until it drops, {s} cannot be reserved for a new VM.", .{ r.mac, ip }));
        if (op.dns_note) |n| try notes.append(a, n);
        if (op.svc_note) |n| try notes.append(a, n);
        if (op.watch_note) |n| try notes.append(a, n);
        if (op.ts_note) |n| try notes.append(a, n);
        if (op.backup_note) |n| try notes.append(a, n);
        if (op.keep_dns) try notes.append(a, "--keep-dns: DNS records are left alone.");
        try notes.append(a, "Steps run in order and stop at the first failure; nothing is undone automatically.");
        return .{
            .action = try std.fmt.allocPrint(a, "Destroy VM {s} ({d})", .{ op.target, v.vmid }),
            .risk = .destructive,
            .target = try nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = try a.dupe([]const u8, &.{"The VM and its disks are gone for good (snapshots included)"}),
            .notes = notes.items,
        };
    }

    pub fn fingerprint(op: *RmOp) []const u8 {
        return op.state;
    }

    pub fn send(op: *RmOp, ctx: *Context) !void {
        const a = ctx.arena;
        const c = op.c;
        const v = op.vm.?;
        const l = &op.ledger;
        const stop = if (v.running()) try l.add(a, "stop VM") else null;
        const destroy = try l.add(a, "destroy VM and disks");
        const client_step = if (op.client != null) try l.add(a, "forget client record") else null;
        const dns_step = if (op.record != null) try l.add(a, "remove DNS record") else null;
        const key_step = if (op.secret) try l.add(a, "delete Keychain password") else null;
        const host_step = if (op.host_key) try l.add(a, "forget SSH host key") else null;
        const ssh_step = if (op.ssh_block) try l.add(a, "remove from ssh config") else null;
        const rex_step = if (op.rex != null) try l.add(a, rex_step_name) else null;
        const watch_step = if (op.watch_vm != null) try l.add(a, "forget in watch") else null;
        const ts_step = if (op.ts_dev != null) try l.add(a, "remove from the tailnet") else null;
        const pool_step = if (op.backup_pool != null) try l.add(a, "leave backup pool") else null;
        errdefer {
            ctx.out.writeAll("\n") catch {};
            l.render(ctx.out, &ctx.ui) catch {};
        }
        // After the destroy, a failed local, watch or tailnet step fails
        // only itself: the others are independent, so they still run, and
        // the run fails at the end naming every leftover.
        var left: std.ArrayList([]const u8) = .empty;
        if (stop) |i| {
            const upid = try tasks.upidOf(c, try c.send(.POST, try c.nodePath("/qemu/{d}/status/stop", .{v.vmid}), &.{}), "the stop");
            l.set(i, .unknown, "");
            l.set(i, .done, try waitTask(c, upid, 120));
        }
        l.set(destroy, .unknown, "");
        const path = try c.nodePath("/qemu/{d}?purge=1&destroy-unreferenced-disks=1", .{v.vmid});
        const upid = try tasks.upidOf(c, try c.send(.DELETE, path, &.{}), "the destroy");
        l.set(destroy, .done, try waitTask(c, upid, 600));
        if (client_step) |i| {
            var u = try unifi.Client.open(ctx);
            defer u.deinit();
            l.set(i, .unknown, "");
            try classic.forget(&u, op.client.?.mac);
            l.set(i, .done, op.client.?.mac);
        }
        if (dns_step) |i| {
            var u = try unifi.Client.open(ctx);
            defer u.deinit();
            l.set(i, .unknown, "");
            try dns.delete(&u, op.record.?.id);
            l.set(i, .done, try k.clean(ctx, op.record.?.domain));
        }
        if (key_step) |i| key: {
            const store = try ctx.secretStore();
            _ = store.delete(ctx.io, a, try std.fmt.allocPrint(a, "guest/{s}", .{v.name})) catch |err| {
                l.set(i, .failed, @errorName(err));
                try left.append(a, try std.fmt.allocPrint(a, "the Keychain entry guest/{s} could not be deleted", .{v.name}));
                break :key;
            };
            l.set(i, .done, "");
        }
        if (host_step) |i| host: {
            known_hosts.record(ctx, v.name, null) catch |err| {
                l.set(i, .failed, @errorName(err));
                try left.append(a, try std.fmt.allocPrint(a, "its host key stays in {s}", .{known_hosts.default_path}));
                break :host;
            };
            l.set(i, .done, "");
        }
        if (ssh_step) |i| ssh: {
            vm_ssh.put(ctx, v.name, null) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    l.set(i, .failed, ctx.diag orelse @errorName(err));
                    ctx.diag = null;
                    try left.append(a, try std.fmt.allocPrint(a, "its block stays in {s}; run 'artoo vm ssh-config'", .{ssh_config.default_path}));
                    break :ssh;
                },
            };
            l.set(i, .done, "");
        }
        // A failure fails only this step; 'rex hosts sync' repairs it.
        if (rex_step) |i| try op.removeRexHost(ctx, i, &left);
        if (watch_step) |i| watch_blk: {
            l.set(i, .unknown, "");
            const n = watch.forgetHost(c, op.watch_vm.?, v.name) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    l.set(i, .failed, ctx.diag orelse @errorName(err));
                    ctx.diag = null;
                    try left.append(a, try std.fmt.allocPrint(a, "its metrics stay on {s}; run 'artoo watch forget {s}'", .{ op.watch_vm.?.name, v.name }));
                    break :watch_blk;
                },
            };
            l.set(i, .done, try std.fmt.allocPrint(a, "{d} series on {s}", .{ n, op.watch_vm.?.name }));
        }
        if (ts_step) |i| ts: {
            const d = op.ts_dev.?;
            l.set(i, .unknown, "");
            tn.deleteDevice(&op.tsc.?, d.id) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                // The request may have applied: never claimed either way.
                error.OutcomeUnknown => {
                    l.set(i, .unknown, ctx.diag orelse @errorName(err));
                    ctx.diag = null;
                    try left.append(a, try std.fmt.allocPrint(a, "whether its tailnet device was removed is unknown — check with 'artoo ts device show {s}', then 'artoo ts device rm {s}' if it is still listed", .{ v.name, v.name }));
                    break :ts;
                },
                else => {
                    l.set(i, .failed, ctx.diag orelse @errorName(err));
                    ctx.diag = null;
                    try left.append(a, try std.fmt.allocPrint(a, "its tailnet device stays; run 'artoo ts device rm {s}'", .{v.name}));
                    break :ts;
                },
            };
            l.set(i, .done, try k.clean(ctx, d.name));
        }
        // Proxmox removes a destroyed guest from its pool itself; this
        // step only reads that it did.
        if (pool_step) |i| pool: {
            const pool_id = op.backup_pool.?;
            const repair = try std.fmt.allocPrint(a, "VMID {d} may stay in pool {s}; run 'artoo backup rm {d}'", .{ v.vmid, pool_id, v.vmid });
            const p = bk.pool(c, pool_id) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    l.set(i, .failed, ctx.diag orelse @errorName(err));
                    ctx.diag = null;
                    try left.append(a, repair);
                    break :pool;
                },
            };
            if (p != null and p.?.has(v.vmid)) {
                l.set(i, .failed, "still a member");
                try left.append(a, try std.fmt.allocPrint(a, "VMID {d} stays in pool {s}; run 'artoo backup rm {d}'", .{ v.vmid, pool_id, v.vmid }));
                break :pool;
            }
            l.set(i, .done, try std.fmt.allocPrint(a, "Proxmox dropped it from {s}", .{pool_id}));
        }
        // In send, not verify, so --no-wait reports a leftover too.
        if (left.items.len > 0)
            return ctx.fail(error.Partial, "VM destroyed, but {s}", .{try std.mem.join(a, "; ", left.items)});
    }

    const rex_step_name = "remove Rex host";

    /// `rex hosts remove LABEL`, then the label dropped from the record;
    /// skipped without Rex. Never stops the run: a failure goes to `left`,
    /// saying which half failed.
    fn removeRexHost(op: *RmOp, ctx: *Context, i: usize, left: *std.ArrayList([]const u8)) !void {
        const a = ctx.arena;
        const l = &op.ledger;
        const r = op.rex.?;
        const x = r.rex() orelse return l.set(i, .skipped, r.skipped().?);
        if (r.listed != null) {
            l.set(i, .unknown, "");
            x.remove(r.label) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    const why = ctx.diag orelse @errorName(err);
                    l.set(i, if (err == error.OutcomeUnknown) .unknown else .failed, why);
                    ctx.diag = null;
                    return left.append(a, try std.fmt.allocPrint(a, "its Rex host {s} {s}: {s}; run 'artoo rex hosts sync' to remove it", .{ r.label, if (err == error.OutcomeUnknown) "may stay" else "stays", why }));
                },
            };
        }
        rex_hosts.saveRecord(ctx, try rex_hosts.without(a, r.record, r.label)) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                const why = ctx.diag orelse @errorName(err);
                l.set(i, .failed, why);
                ctx.diag = null;
                return left.append(a, try std.fmt.allocPrint(a, "{s}{s} still lists its Rex host {s}: {s}; run 'artoo rex hosts sync' to drop it", .{ if (r.listed != null) "its Rex host is removed, but " else "", rex_hosts.record_path, r.label, why }));
            },
        };
        l.set(i, .done, if (r.listed != null) r.label else "not listed; dropped from the record");
    }

    pub fn verify(op: *RmOp, ctx: *Context) !bool {
        var gone = (try vms.find(try vms.list(op.c), ctx.arena, try std.fmt.allocPrint(ctx.arena, "{d}", .{op.vm.?.vmid}))) == .missing;
        if (op.client) |r| {
            var u = try unifi.Client.open(ctx);
            defer u.deinit();
            if (classic.find(try classic.records(&u), r.mac) != null) gone = false;
        }
        if (op.ts_dev) |d| {
            if (try tn.getDevice(&op.tsc.?, d.id) != null) gone = false;
        }
        try ctx.out.writeAll("\n");
        try op.ledger.render(ctx.out, &ctx.ui);
        return gone;
    }

    pub fn done(op: *RmOp) []const u8 {
        return std.fmt.allocPrint(op.c.ctx.arena, "{s} destroyed", .{op.target}) catch "done";
    }
};

pub const rm = struct {
    pub const name = "rm";
    pub const summary = "Destroy a VM, its disks and every record artoo keeps of it";
    pub const details =
        \\Deletes a VM for good, with its disks and snapshots, and cleans up
        \\what pointed at it. In order, stopping at the first failure:
        \\  - force-stop the VM if it runs
        \\  - destroy the VM, its disks and snapshots
        \\  - forget UniFi's client record for its MAC (if it has the VM's name)
        \\  - remove the DNS record NAME.<guests.domain> (if it points at the
        \\    VM's address; --keep-dns leaves DNS alone)
        \\  - remove its stored password guest/NAME, its pinned host key and
        \\    its block in ~/.artoo/ssh_config
        \\  - remove its Rex host on this machine, when 'artoo rex hosts sync'
        \\    added it (skipped with a note without a running Rex)
        \\  - delete its metrics on the watchdog, so alerts about it resolve
        \\  - remove its device from the tailnet (lab devices only)
        \\  - check that Proxmox took it out of backup.pool (its backups stay
        \\    until the job's retention prunes them)
        \\
        \\Nothing is undone automatically.
        \\
        \\Refused: templates (use 'artoo template rm'), protected VMs ('artoo
        \\vm set VM protection=no' first), and VMs that services still point
        \\at (move or remove them with 'artoo svc' first).
        \\
        \\Type the VM's name to confirm, or pass --yes --confirm NAME.
    ;
    pub const positionals = [_]cli.Positional{vm_arg};
    pub const flags = [_]cli.Flag{ .{ .long = "keep-dns", .help = "Leave DNS records alone" }, confirm_flag };
    pub const examples = [_][]const u8{ "artoo vm rm web-01 -n", "artoo vm rm web-01", "artoo vm rm web-01 --keep-dns --yes --confirm web-01" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: RmOp = .{ .c = &c, .word = args.pos("VM"), .keep_dns = args.has("keep-dns") };
        defer if (op.tsc) |*t| t.deinit();
        try exec.run(ctx, &op, .{ .confirm = args.string("confirm") });
    }
};

// ---------------------------------------------------------------- snapshots

fn validSnapName(s: []const u8) bool {
    if (s.len < 2 or s.len > 40 or !std.ascii.isAlphabetic(s[0])) return false;
    for (s) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return false;
    return std.ascii.eqlIgnoreCase(s, "current") == false;
}

const Snap = enum { add, rm, rollback };

const SnapOp = struct {
    c: *pve.Client,
    kind: Snap,
    word: []const u8,
    snap: []const u8,
    description: ?[]const u8 = null,
    ram: bool = false,
    risk: ui.blocks.Risk,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    vm: ?vms.Vm = null,
    exists: bool = false,
    snap_has_ram: bool = false,
    /// Rollback: snapshots taken after the target on a ZFS disk.
    blockers: []const snapguard.Snap = &.{},
    /// Rollback: start the VM again (it ran and the snapshot has no RAM).
    start: bool = false,
    state: []const u8 = "",
    upid: []const u8 = "",
    result: []const u8 = "",

    pub fn read(op: *SnapOp, ctx: *Context) !void {
        const v = try vms.resolve(op.c, op.word);
        op.vm = v;
        op.target = try std.fmt.allocPrint(ctx.arena, "{s}@{s}", .{ try vmLabel(ctx, v), op.snap });
        op.exists = false;
        const snaps = try snapguard.read(op.c, v.vmid);
        for (snaps) |s| {
            if (std.mem.eql(u8, s.name, op.snap)) {
                op.exists = true;
                op.snap_has_ram = s.ram;
            }
        }
        if (op.kind == .rollback and op.exists) {
            op.start = v.running() and !op.snap_has_ram;
            op.blockers = &.{};
            for (try snapguard.vmStorages(op.c, try vms.config(op.c, v.vmid))) |st| {
                if (std.mem.eql(u8, st.type, "zfspool")) {
                    op.blockers = try snapguard.blockers(ctx.arena, snaps, op.snap);
                    break;
                }
            }
        }
        op.state = try std.fmt.allocPrint(ctx.arena, "{s}:{}:{d}", .{ v.status, op.exists, snaps.len });
    }

    pub fn plan(op: *SnapOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        const v = op.vm.?;
        const label = try vmLabel(ctx, v);
        switch (op.kind) {
            .add => if (op.exists) return null,
            .rm => if (!op.exists) return null,
            .rollback => {
                if (!op.exists) return ctx.fail(error.NotFound, "{s} has no snapshot '{s}' (see 'artoo vm snap ls {s}')", .{ label, op.snap, label });
                if (op.blockers.len > 0) {
                    var names: std.ArrayList([]const u8) = .empty;
                    for (op.blockers) |b| try names.append(a, try k.clean(ctx, b.name));
                    return ctx.fail(error.Refused, "{s} has {s}: {s} — on ZFS Proxmox rolls back only to the newest. Remove {s} first ('artoo vm snap rm {s} NAME'); {s} lost by this rollback anyway", .{ label, if (names.items.len == 1) "a newer snapshot" else "newer snapshots", try std.mem.join(a, ", ", names.items), if (names.items.len == 1) "it" else "them", label, if (names.items.len == 1) "it is" else "they are" });
                }
            },
        }
        var notes: std.ArrayList([]const u8) = .empty;
        var impact: std.ArrayList([]const u8) = .empty;
        const change: ui.blocks.Change = switch (op.kind) {
            .add => .{ .field = "snapshot", .from = null, .to = try std.fmt.allocPrint(a, "{s}{s}", .{ op.snap, if (op.ram) " (with RAM)" else "" }) },
            .rm => .{ .field = "snapshot", .from = op.snap, .to = null },
            .rollback => .{ .field = "state", .from = "current", .to = try std.fmt.allocPrint(a, "snapshot {s}", .{op.snap}) },
        };
        switch (op.kind) {
            .add => if (op.ram and !v.running()) try notes.append(a, "--ram has no effect on a stopped VM."),
            .rm => try impact.append(a, "The snapshot can no longer be rolled back to"),
            .rollback => {
                try impact.append(a, "Everything since the snapshot is lost (disks and config)");
                if (op.start) try notes.append(a, "The snapshot has no RAM state: the VM is started again afterwards.") else if (!op.snap_has_ram) try notes.append(a, "The snapshot has no RAM state: the VM stays stopped afterwards.");
            },
        }
        return .{
            .action = try std.fmt.allocPrint(a, "{s} {s}", .{ switch (op.kind) {
                .add => "Snapshot",
                .rm => "Delete snapshot",
                .rollback => "Roll back",
            }, op.target }),
            .risk = op.risk,
            .target = try nodeTarget(ctx, op.c),
            .changes = try a.dupe(ui.blocks.Change, &.{change}),
            .impact = impact.items,
            .notes = notes.items,
            .recovery = if (op.kind == .add) try std.fmt.allocPrint(a, "artoo vm snap rm {s} {s}", .{ label, op.snap }) else null,
        };
    }

    pub fn fingerprint(op: *SnapOp) []const u8 {
        return op.state;
    }

    pub fn send(op: *SnapOp, ctx: *Context) !void {
        const c = op.c;
        const id = op.vm.?.vmid;
        const data = switch (op.kind) {
            .add => blk: {
                var params: std.ArrayList(pve.Param) = .empty;
                try params.append(ctx.arena, .{ .name = "snapname", .value = op.snap });
                if (op.description) |d| try params.append(ctx.arena, .{ .name = "description", .value = d });
                if (op.ram) try params.append(ctx.arena, .{ .name = "vmstate", .value = "1" });
                break :blk try c.send(.POST, try c.nodePath("/qemu/{d}/snapshot", .{id}), params.items);
            },
            .rm => try c.send(.DELETE, try c.nodePath("/qemu/{d}/snapshot/{s}", .{ id, op.snap }), &.{}),
            .rollback => try c.send(.POST, try c.nodePath("/qemu/{d}/snapshot/{s}/rollback", .{ id, op.snap }), if (op.start) &.{.{ .name = "start", .value = "1" }} else &.{}),
        };
        op.upid = try tasks.upidOf(c, data, "the snapshot request");
    }

    pub fn track(op: *SnapOp, _: *Context) !void {
        op.result = try waitTask(op.c, op.upid, 600);
    }

    pub fn verify(op: *SnapOp, _: *Context) !bool {
        var present = false;
        for (try vms.snapshots(op.c, op.vm.?.vmid)) |s| present = present or std.mem.eql(u8, pve.str(s, "name") orelse "", op.snap);
        return switch (op.kind) {
            .add => present,
            .rollback => present and (!op.start or std.mem.eql(u8, pve.str(try vms.status(op.c, op.vm.?.vmid), "status") orelse "", "running")),
            .rm => !present,
        };
    }

    pub fn done(op: *SnapOp) []const u8 {
        return std.fmt.allocPrint(op.c.ctx.arena, "{s}: {s}", .{ op.target, op.result }) catch "done";
    }
};

const snap_ls = struct {
    pub const name = "ls";
    pub const summary = "List a VM's snapshots";
    pub const details =
        \\Read-only. One row per snapshot: name, when it was taken, who owns
        \\it, its parent, whether it holds RAM, and its description. Owner
        \\'artoo' marks the snapshots artoo took before a change (names
        \\starting with artoo-); those past guests.snapshot_max_age_days are
        \\flagged for 'artoo vm snap prune'. Your own snapshots show
        \\'operator' and are never pruned.
    ;
    pub const positionals = [_]cli.Positional{vm_arg};
    pub const examples = [_][]const u8{ "artoo vm snap ls web-01", "artoo vm snap ls 100 -o json" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const v = try vms.resolve(&c, args.pos("VM"));
        var list: std.ArrayList(Value) = .empty;
        for (try vms.snapshots(&c, v.vmid)) |s| if (!std.mem.eql(u8, pve.str(s, "name") orelse "", "current")) try list.append(ctx.arena, s);
        if (ctx.json()) return ui.json.envelope(ctx.out, .pve, list.items, .{ .collected_at = ctx.ui.now, .vmid = v.vmid });
        ctx.subject = try k.clean(ctx, v.name);
        try k.header(ctx, &c);
        if (list.items.len == 0) {
            try ctx.out.print("{s}No snapshots.{s}\n", .{ ctx.ui.palette.on(.muted), ctx.ui.palette.off(.muted) });
            return;
        }
        const max_age: i64 = @as(i64, (try ctx.config()).guests.snapshot_max_age_days) * 86400;
        const rows = try ctx.arena.alloc([]const ui.table.Cell, list.items.len);
        for (list.items, rows) |s, *row| {
            const cells = try ctx.arena.alloc(ui.table.Cell, 6);
            const sname = pve.str(s, "name") orelse "";
            cells[0] = .{ .text = try k.clean(ctx, sname) };
            cells[1] = .{ .text = try k.fmt(ctx, ui.values.relative(ctx.ui.now, pve.int(s, "snaptime"))) };
            const old = if (pve.int(s, "snaptime")) |t| ctx.ui.now - t > max_age else false;
            cells[2] = if (!snapguard.owned(sname)) .{ .text = "operator" } else if (old) try k.statusCell(ctx, .warning, "artoo, old: prune") else .{ .text = "artoo" };
            cells[3] = .{ .text = try k.clean(ctx, pve.str(s, "parent") orelse "--") };
            cells[4] = .{ .text = if (pve.flag(s, "vmstate")) "yes" else "no" };
            cells[5] = .{ .text = try k.clean(ctx, pve.str(s, "description") orelse "") };
            row.* = cells;
        }
        try ui.table.render(ctx.out, &ctx.ui, ctx.arena, &.{
            .{ .title = "NAME", .truncate = false },
            .{ .title = "TAKEN" },
            .{ .title = "OWNER" },
            .{ .title = "PARENT", .drop = 2 },
            .{ .title = "RAM", .drop = 1 },
            .{ .title = "DESCRIPTION", .drop = 3 },
        }, rows);
    }
};

/// `vm snap prune`: artoo-owned snapshots beyond the cap or
/// past the age, one DELETE each, oldest first, stopping at the first
/// failure. Operator snapshots are never selected; never `force`.
const PruneOp = struct {
    c: *pve.Client,
    /// A VM, or null for every artoo guest (`--all`).
    word: ?[]const u8,
    keep: ?u32 = null,
    older_days: ?u32 = null,
    risk: ui.blocks.Risk = .destructive,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    picks: []const Pick = &.{},
    fp: []const u8 = "",
    ledger: exec.Ledger = .{},
    removed: usize = 0,

    const Pick = struct { vm: vms.Vm, label: []const u8, snap: snapguard.Snap };

    pub fn read(op: *PruneOp, ctx: *Context) !void {
        const a = ctx.arena;
        const g = (try ctx.config()).guests;
        const keep = op.keep orelse g.snapshot_keep;
        const max_age: i64 = @as(i64, op.older_days orelse g.snapshot_max_age_days) * 86400;
        var guests: std.ArrayList(vms.Vm) = .empty;
        if (op.word) |w| {
            const v = try vms.resolve(op.c, w);
            op.target = try vmLabel(ctx, v);
            try guests.append(a, v);
        } else {
            op.target = "all";
            for (try vms.list(op.c)) |v| if (!v.template and template.taggedWith(v.tags, vm_new.tag)) try guests.append(a, v);
        }
        var picks: std.ArrayList(Pick) = .empty;
        var fp: std.ArrayList(u8) = .empty;
        for (guests.items) |v| {
            const label = try vmLabel(ctx, v);
            for (try snapguard.pruneSelect(a, try snapguard.read(op.c, v.vmid), keep, max_age, ctx.ui.now)) |s| {
                try picks.append(a, .{ .vm = v, .label = label, .snap = s });
                try fp.print(a, "{d}@{s} ", .{ v.vmid, s.name });
            }
        }
        op.picks = picks.items;
        op.fp = fp.items;
    }

    pub fn plan(op: *PruneOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        if (op.picks.len == 0) return null;
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        for (op.picks) |p| try changes.append(a, .{
            .field = try std.fmt.allocPrint(a, "{s}@{s}", .{ p.label, try k.clean(ctx, p.snap.name) }),
            .from = try std.fmt.allocPrint(a, "taken {f}, parent {s}", .{ ui.values.relative(ctx.ui.now, p.snap.time), try k.clean(ctx, p.snap.parent orelse "--") }),
            .to = null,
        });
        return .{
            .action = try std.fmt.allocPrint(a, "Prune {f} of {s}", .{ ui.values.count(op.picks.len, "artoo snapshot"), op.target }),
            .risk = .destructive,
            .target = try nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = try a.dupe([]const u8, &.{ "These snapshots can no longer be rolled back to", "Snapshots you named yourself are never selected" }),
            .notes = if (op.word == null) try a.dupe([]const u8, &.{"Covers every artoo guest: confirm with 'all'."}) else &.{},
        };
    }

    pub fn fingerprint(op: *PruneOp) []const u8 {
        return op.fp;
    }

    pub fn send(op: *PruneOp, ctx: *Context) !void {
        const a = ctx.arena;
        const c = op.c;
        const l = &op.ledger;
        const first = l.steps.items.len;
        for (op.picks) |p| _ = try l.add(a, try std.fmt.allocPrint(a, "delete {s}@{s}", .{ p.label, try k.clean(ctx, p.snap.name) }));
        errdefer {
            ctx.out.writeAll("\n") catch {};
            l.render(ctx.out, &ctx.ui) catch {};
        }
        for (op.picks, 0..) |p, n| {
            const i = first + n;
            l.set(i, .unknown, "");
            const data = c.send(.DELETE, try c.nodePath("/qemu/{d}/snapshot/{s}", .{ p.vm.vmid, p.snap.name }), &.{}) catch |err| return op.stopped(ctx, i, err);
            const upid = tasks.upidOf(c, data, "the snapshot removal") catch |err| return op.stopped(ctx, i, err);
            const r = waitTask(c, upid, 600) catch |err| return op.stopped(ctx, i, err);
            l.set(i, .done, r);
            op.removed += 1;
        }
    }

    /// The first failure ends the run: exit 6/7 when nothing was removed,
    /// 8 when some were.
    fn stopped(op: *PruneOp, ctx: *Context, i: usize, err: anyerror) anyerror {
        op.ledger.set(i, if (err == error.TaskFailed) .failed else .unknown, "");
        if (op.removed == 0) return err;
        return ctx.fail(error.Partial, "{d} of {f} removed; stopped at {s}: {s}", .{ op.removed, ui.values.count(op.picks.len, "snapshot"), op.ledger.steps.items[i].name, ctx.diag orelse @errorName(err) });
    }

    pub fn verify(op: *PruneOp, ctx: *Context) !bool {
        try ctx.out.writeAll("\n");
        try op.ledger.render(ctx.out, &ctx.ui);
        // Picks are grouped by VM: one fresh listing per VM.
        var vmid: ?u32 = null;
        var now: []const snapguard.Snap = &.{};
        for (op.picks) |p| {
            if (vmid != p.vm.vmid) {
                vmid = p.vm.vmid;
                now = try snapguard.read(op.c, p.vm.vmid);
            }
            for (now) |s| if (std.mem.eql(u8, s.name, p.snap.name)) return false;
        }
        return true;
    }

    pub fn done(op: *PruneOp) []const u8 {
        return std.fmt.allocPrint(op.c.ctx.arena, "{f} removed from {s}", .{ ui.values.count(op.removed, "artoo snapshot"), op.target }) catch "done";
    }
};

const snap_prune = struct {
    pub const name = "prune";
    pub const summary = "Delete old artoo-owned snapshots of a VM or every guest";
    pub const details =
        \\Frees the snapshots artoo took before its changes (--snapshot; names
        \\starting with artoo-) once they pile up. It selects those beyond the
        \\newest N and any older than DAYS. Snapshots you took yourself are
        \\never selected.
        \\
        \\They are deleted one by one, oldest first; the first failure stops
        \\the run. Type the VM's name to confirm, or pass --yes --confirm VM.
        \\--all covers every artoo guest (high-impact) and is confirmed with
        \\'all'.
        \\
        \\'artoo vm snap ls VM' shows what a guest holds.
    ;
    pub const positionals = [_]cli.Positional{.{ .name = "VM", .complete = .vm, .help = "VMID or exact VM name (or --all)", .required = false }};
    pub const flags = [_]cli.Flag{
        .{ .long = "all", .help = "Every artoo guest (high-impact; --confirm all)" },
        .{ .long = "keep", .kind = .string, .metavar = "N", .help = "Keep the newest N artoo snapshots (default: guests.snapshot_keep)" },
        .{ .long = "older-than", .kind = .string, .metavar = "DAYS", .help = "Also delete those older than DAYS (default: guests.snapshot_max_age_days)" },
        confirm_flag,
    };
    pub const examples = [_][]const u8{ "artoo vm snap prune naboo -n", "artoo vm snap prune naboo --keep 1 --yes --confirm naboo", "artoo vm snap prune --all -n" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const word = args.optPos("VM");
        const all = args.has("all");
        if ((word == null) == !all) return ctx.fail(error.Usage, "name one VM, or --all", .{});
        const keep = try countArg(ctx, args.string("keep"), "--keep", 0, 10);
        const older = try countArg(ctx, args.string("older-than"), "--older-than", 1, 3650);
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: PruneOp = .{ .c = &c, .word = word, .keep = keep, .older_days = older };
        try exec.run(ctx, &op, .{ .confirm = args.string("confirm") });
    }

    fn countArg(ctx: *Context, raw: ?[]const u8, flag: []const u8, lo: u32, hi: u32) !?u32 {
        const s = raw orelse return null;
        const n = std.fmt.parseInt(u32, s, 10) catch return ctx.fail(error.Usage, "{s} expects a whole number, got '{s}'", .{ flag, s });
        if (n < lo or n > hi) return ctx.fail(error.Usage, "{s} expects {d}..{d}, got {d}", .{ flag, lo, hi, n });
        return n;
    }
};

fn SnapCmd(comptime kind: Snap) type {
    const destructive = kind != .add;
    return struct {
        pub const name = @tagName(kind);
        pub const summary = switch (kind) {
            .add => "Take a snapshot of a VM",
            .rm => "Delete a snapshot of a VM",
            .rollback => "Roll a VM back to a snapshot",
        };
        pub const details = switch (kind) {
            .add =>
            \\Saves the VM's disks and configuration as they are now, as a point
            \\to roll back to before a risky change. It is not a backup: it
            \\lives on the same storage as the VM. With --ram, a running VM's
            \\memory is saved too, so a rollback resumes it where it was.
            \\
            \\Names: 2-40 letters, digits, '-' or '_', starting with a letter.
            \\Names starting with artoo- are reserved for the snapshots artoo
            \\takes itself. A snapshot of that name that already exists is left
            \\alone.
            ,
            .rm =>
            \\Deletes one snapshot; the VM can no longer be rolled back to it.
            \\The VM's current state is not touched. A snapshot that does not
            \\exist is nothing to delete.
            \\
            \\Type VM@SNAPSHOT to confirm, or pass --yes --confirm VM@SNAPSHOT.
            ,
            .rollback =>
            \\Returns the VM's disks and configuration to the snapshot;
            \\everything since is lost. A snapshot without RAM leaves a stopped
            \\VM stopped and starts a running one again afterwards.
            \\
            \\Refused while newer snapshots exist: Proxmox rolls back only to the
            \\newest. Delete them first ('artoo vm snap rm'); the rollback would
            \\lose them anyway.
            \\
            \\Type VM@SNAPSHOT to confirm, or pass --yes --confirm VM@SNAPSHOT.
            ,
        };
        pub const positionals = [_]cli.Positional{ vm_arg, .{ .name = "NAME", .help = "Snapshot name" } };
        pub const flags = switch (kind) {
            .add => [_]cli.Flag{
                .{ .long = "description", .short = 'd', .kind = .string, .metavar = "TEXT", .help = "Snapshot description" },
                .{ .long = "ram", .help = "Also save the running VM's memory" },
            },
            else => [_]cli.Flag{.{ .long = "confirm", .kind = .string, .metavar = "VM@SNAPSHOT", .help = "The VM and snapshot, to confirm with --yes" }},
        };
        pub const examples = switch (kind) {
            .add => [_][]const u8{ "artoo vm snap add web-01 pre-upgrade -n", "artoo vm snap add web-01 pre-upgrade", "artoo vm snap add web-01 pre-upgrade -d 'before the 26.04 upgrade' --ram" },
            else => [_][]const u8{ "artoo vm snap " ++ @tagName(kind) ++ " web-01 pre-upgrade -n", "artoo vm snap " ++ @tagName(kind) ++ " web-01 pre-upgrade", "artoo vm snap " ++ @tagName(kind) ++ " web-01 pre-upgrade --yes --confirm web-01@pre-upgrade" },
        };

        pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
            const snap = args.pos("NAME");
            if (!validSnapName(snap)) return ctx.fail(error.Usage, "invalid snapshot name '{s}' (2-40 letters, digits, '-' or '_', starting with a letter)", .{snap});
            if (comptime kind == .add) if (snapguard.owned(snap)) return ctx.fail(error.Usage, "names starting with '{s}' are reserved for the snapshots artoo takes (--snapshot)", .{snapguard.prefix});
            var c = try pve.Client.open(ctx);
            defer c.deinit();
            var op: SnapOp = .{ .c = &c, .kind = kind, .word = args.pos("VM"), .snap = snap, .risk = if (destructive) .destructive else .normal };
            if (comptime kind == .add) {
                op.description = args.string("description");
                op.ram = args.has("ram");
            }
            const confirm: ?[]const u8 = if (comptime destructive) args.string("confirm") else null;
            try exec.run(ctx, &op, .{ .confirm = confirm });
        }
    };
}

pub const snap_group = cli.group("snap", "VM snapshots: list, take, delete, roll back, prune", &.{
    cli.leaf(snap_ls),
    cli.leaf(SnapCmd(.add)),
    cli.leaf(SnapCmd(.rm)),
    cli.leaf(SnapCmd(.rollback)),
    cli.leaf(snap_prune),
});

pub const commands = [_]cli.Command{
    cli.leaf(PowerCmd(.start)),
    cli.leaf(PowerCmd(.shutdown)),
    cli.leaf(PowerCmd(.reboot)),
    cli.leaf(PowerCmd(.stop)),
    cli.leaf(set),
    cli.leaf(clone),
    cli.leaf(rm),
    snap_group,
};

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "parseMiB and validSnapName" {
    try testing.expectEqual(@as(?u64, 2048), parseMiB("2048"));
    try testing.expectEqual(@as(?u64, 2048), parseMiB("2G"));
    try testing.expectEqual(@as(?u64, 1536), parseMiB("1.5g"));
    try testing.expectEqual(@as(?u64, 512), parseMiB("512M"));
    try testing.expect(parseMiB("2T") == null);
    try testing.expect(parseMiB("-1") == null);
    try testing.expect(validSnapName("pre-upgrade"));
    try testing.expect(!validSnapName("1st"));
    try testing.expect(!validSnapName("current"));
    try testing.expect(!validSnapName("a b"));
}

test "staticAddress" {
    var a = std.heap.ArenaAllocator.init(testing.allocator);
    defer a.deinit();
    const cfg = try std.json.parseFromSliceLeaky(Value, a.allocator(), "{\"ipconfig0\":\"ip=192.168.1.200/24,gw=192.168.1.1\"}", .{});
    try testing.expectEqualStrings("192.168.1.200", staticAddress(cfg).?);
    try testing.expect(staticAddress(.null) == null);
}

const testkit = @import("../testkit.zig");
const Exit = testkit.Exit;
const FakeRunner = @import("../secrets/common.zig").FakeRunner;
const vm_cmd = @import("vm.zig");
const root = cli.group("artoo", "t", &.{vm_cmd.group});

const upid_body = "{\"data\":\"UPID:pve:0006B482:00B442ED:6ACA1C3A:qmstart:101:artoo@pve!cli:\"}";
const task_ok = "{\"data\":{\"status\":\"stopped\",\"exitstatus\":\"OK\"}}";

test "vm start: one POST, task tracked, state verified" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = "{\"data\":{\"status\":\"running\"}}" } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":{\"status\":\"running\",\"vmid\":101}}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm start db-01 -y"));
    try testing.expectEqualStrings("POST /api2/json/nodes/pve/qemu/101/status/start HTTP/1.1", g.request(1));
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/qemu/101/status/current HTTP/1.1", g.request(4));
    const out = g.h.stdout();
    try testing.expect(std.mem.startsWith(u8, out, "Plan · Start VM db-01 (101)\n"));
    try testing.expect(std.mem.find(u8, out, "db-01 is running (task qmstart:101@") != null);
}

test "vm power: no-ops refused, stop needs the typed name, failed task exits 6" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = "{\"data\":{\"status\":\"stopped\",\"exitstatus\":\"VM quit/powerdown failed - got timeout\"}}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm start web-01 -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "nothing to change") != null);
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm stop web-01 -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "--confirm web-01") != null);
    try testing.expectEqual(Exit.task_failed, g.h.run(&root, "vm shutdown web-01 -y"));
    try testing.expectEqualStrings("timeout=180", g.body(3));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "got timeout") != null);
    try testing.expectEqual(@as(usize, 5), g.sent());
}

test "vm set: tags compare as a set (Proxmox sorts them, drops duplicates), case counts" {
    try testing.expect(SetOp.sameValue(.tags, "artoo;rex-snapshot;role-dev;tailnet", "artoo;role-dev;tailnet;rex-snapshot"));
    try testing.expect(SetOp.sameValue(.tags, "artoo;web", "web;artoo;web"));
    try testing.expect(!SetOp.sameValue(.tags, "artoo;Web", "web;artoo"));
    try testing.expect(!SetOp.sameValue(.tags, "artoo", ""));
    try testing.expect(!SetOp.sameValue(.tags, "artoo;web", "artoo;web;db"));
    try testing.expect(!SetOp.sameValue(.tags, "artoo;web;db", "artoo;web"));
    try testing.expect(!SetOp.sameValue(.description, "a b", "b a"));
}

test "vm set: validated, digest-guarded PUT of changed keys only" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = "{\"data\":{\"result\":{}}}" } },
        .{ .respond = .{ .body = "{\"data\":{\"content\":\"MemTotal: 4000000 kB\\nMemAvailable: 200000 kB\\n\"}}" } },
        .{ .respond = .{ .body = "{\"data\":null}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"key\":\"cores\",\"value\":2},{\"key\":\"memory\",\"value\":\"4096\"},{\"key\":\"tags\",\"value\":\"artoo;web\"},{\"key\":\"digest\",\"value\":\"def\"}]}" } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = "{\"data\":{\"result\":{}}}" } },
        .{ .respond = .{ .body = "{\"data\":{\"content\":\"MemTotal: 4000000 kB\\nMemAvailable: 1000000 kB\\n\"}}" } },
        .{ .respond = .{ .body = "{\"data\":null}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"key\":\"cores\",\"value\":2},{\"key\":\"memory\",\"value\":\"2048\",\"pending\":\"4096\"},{\"key\":\"digest\",\"value\":\"def\"}]}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 bios=ovmf"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 memory=lots"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 tags=web,Web"));
    try testing.expect(std.mem.indexOf(u8, g.h.stderr(), "tags 'web' and 'Web' differ only in case; keep one") != null);
    // Proxmox stores the tags sorted: the fresh read's order differs.
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm set web-01 memory=4G cores=2 tags=web,artoo -y"));
    try testing.expectEqualStrings("PUT /api2/json/nodes/pve/qemu/100/config HTTP/1.1", g.request(4));
    try testing.expectEqualStrings("memory=4096&tags=web%3Bartoo&digest=abc123", g.body(4));
    const out = g.h.stdout();
    try testing.expect(std.mem.find(u8, out, "memory  2048 → 4096") != null);
    try testing.expect(std.mem.find(u8, out, "may stay pending until it restarts") != null);
    try testing.expect(std.mem.endsWith(u8, out, "✓ configuration applied and verified\n"));
    try testing.expectEqualStrings("GET /api2/json/nodes/pve/qemu/100/pending HTTP/1.1", g.request(5));
    try testing.expect(std.mem.find(u8, out, "The guest uses 3.6 GiB of 3.8 GiB now") != null);
    try testing.expect(std.mem.find(u8, out, "Warning: 4096 MiB leaves less than 512 MiB above the 3.6 GiB the guest uses now.") != null);
    // Stored, but waiting for the restart: the result says so.
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm set web-01 memory=4G -y"));
    try testing.expect(std.mem.find(u8, g.h.stdout(), "The guest uses 2.9 GiB of 3.8 GiB now") != null);
    try testing.expect(std.mem.find(u8, g.h.stdout(), "Warning:") == null);
    try testing.expect(std.mem.endsWith(u8, g.h.stdout(), "✓ configuration saved; memory 4096 pending until restart — 'artoo vm reboot web-01'\n"));
}

test "vm set name= refuses on an artoo guest and points to vm rename; foreign VMs keep it" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm set web-01 name=web-02 -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "use 'artoo vm rename web-01 web-02'") != null);
    try testing.expectEqual(@as(usize, 1), g.sent());
}

test "parseStartup, parseHotplug, hasFeature" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("order=2", (try parseStartup(a, "2")).?);
    try testing.expectEqualStrings("order=1,up=30,down=60", (try parseStartup(a, "down=60,up=30,order=1")).?);
    try testing.expectEqualStrings("up=30", (try parseStartup(a, "up=30")).?);
    for ([_][]const u8{ "", "x", "order=", "order=1,order=2", "up=30,5", "order=-1", "boot=1" }) |bad| try testing.expect(try parseStartup(a, bad) == null);
    try testing.expectEqualStrings("cpu,memory", (try parseHotplug(a, "CPU,memory,cpu")).?);
    try testing.expectEqualStrings("0", (try parseHotplug(a, "0")).?);
    try testing.expect(try parseHotplug(a, "cpu,ram") == null);
    try testing.expect(try parseHotplug(a, "") == null);
    try testing.expect(hasFeature("1", "disk") and !hasFeature("1", "cpu") and hasFeature("network,cpu", "cpu") and !hasFeature("0", "network"));
}

const host_status = "{\"data\":{\"cpuinfo\":{\"cpus\":16,\"cores\":8,\"sockets\":1}}}";

test "vm set: new keys normalized; cross-key checks refuse before any write" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = host_status } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 startup=first"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 cpuunits=0"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 cpulimit=200"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 hotplug=ram"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "hotplug must be a comma list") != null);
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 machine=q35"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "allowed: name, description, tags, onboot, startup, protection, cores, sockets, vcpus, cpulimit, cpuunits, memory, balloon, numa, hotplug") != null);
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 cores=32 -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "cores × sockets = 32 vCPUs, but the host has 16 CPUs") != null);
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 vcpus=3 -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "vcpus 3 is more than cores × sockets = 2") != null);
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 balloon=4G -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "balloon 4096 MiB (the least RAM the guest keeps) is more than memory 2048 MiB") != null);
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm set web-01 hotplug=network,disk,cpu,memory -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "memory hotplug needs NUMA: add numa=yes") != null);
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm set web-01 hotplug=network,disk,cpu,memory numa=yes startup=2,up=30 protection=yes cpulimit=1.50 cpuunits=200 balloon=0 -n"));
    const out = g.h.stdout();
    for ([_][]const u8{
        "hotplug     (none) → network,disk,cpu,memory\n",
        "numa        (none) → 1\n",
        "startup     (none) → order=2,up=30\n",
        "protection  (none) → 1\n",
        "cpulimit    (none) → 1.5\n",
        "cpuunits    (none) → 200\n",
        "balloon     (none) → 0\n",
        "Dry run: nothing was sent.",
    }) |line| {
        if (std.mem.find(u8, out, line) == null) {
            std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
            return error.TestUnexpectedResult;
        }
    }
    for (0..g.sent()) |i| try testing.expect(!std.mem.startsWith(u8, g.request(i), "PUT"));
}

test "vm set --reboot: a change that waits for the restart is applied by a Proxmox reboot" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = host_status } },
        .{ .respond = .{ .body = "{\"data\":null}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"key\":\"cores\",\"value\":2,\"pending\":4},{\"key\":\"digest\",\"value\":\"def\"}]}" } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":{\"status\":\"running\"}}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"key\":\"cores\",\"value\":4},{\"key\":\"digest\",\"value\":\"def\"}]}" } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = host_status } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm set web-01 cores=4 --reboot -y"));
    try testing.expectEqualStrings("PUT /api2/json/nodes/pve/qemu/100/config HTTP/1.1", g.request(3));
    try testing.expectEqualStrings("cores=4&digest=abc123", g.body(3));
    try testing.expectEqualStrings("POST /api2/json/nodes/pve/qemu/100/status/reboot HTTP/1.1", g.request(5));
    const out = g.h.stdout();
    try testing.expect(std.mem.find(u8, out, "status  running → rebooted, if a change waits for it\n") != null);
    try testing.expect(std.mem.find(u8, out, "If a change stays pending, Proxmox reboots the VM") != null);
    try testing.expect(std.mem.find(u8, out, "✓ configuration applied; web-01 rebooted (task qmstart:101@") != null);
    // Nothing waits for a restart, or the VM is stopped: no reboot.
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm set web-01 tags=artoo,web --reboot -n"));
    try testing.expect(std.mem.find(u8, g.h.stdout(), "--reboot: none of these changes waits for a restart; the VM is not rebooted.") != null);
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm set db-01 cores=4 --reboot -n"));
    try testing.expect(std.mem.find(u8, g.h.stdout(), "--reboot: the VM is stopped; the changes apply when it starts ('artoo vm start db-01').") != null);
}

test "vm clone: lowest free VMID ≥ 200, full clone, verified" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":[{\"type\":\"qemu\",\"node\":\"pve\",\"vmid\":200,\"name\":\"web-02\",\"status\":\"stopped\"}]}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm clone ubuntu-2604 web-02 -y"));
    try testing.expectEqualStrings("POST /api2/json/nodes/pve/qemu/9000/clone HTTP/1.1", g.request(2));
    try testing.expectEqualStrings("newid=200&name=web-02&full=1", g.body(2));
}

test "vm rm: stop, destroy, matching DNS record, Keychain entry, metrics on the watchdog — with a ledger" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const out_of = struct {
        fn f(ar: std.mem.Allocator, out: []const u8) ![]const u8 {
            return std.json.Stringify.valueAlloc(ar, .{ .data = .{ .exited = 1, .exitcode = 0, .@"out-data" = out, .@"err-data" = "" } }, .{});
        }
    }.f;
    const pid = "{\"data\":{\"pid\":42}}";
    const three = try out_of(a, "{\"status\":\"success\",\"data\":[{},{},{}]}");
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = "{\"meta\":{\"rc\":\"ok\"},\"data\":[{\"_id\":\"U1\",\"mac\":\"bc:24:11:00:00:01\",\"name\":\"web-01\",\"use_fixedip\":true,\"fixed_ip\":\"192.168.1.200\"}]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,\"data\":[{\"id\":\"S1\",\"internalReference\":\"default\",\"name\":\"Default\"}]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,\"data\":[{\"type\":\"A_RECORD\",\"id\":\"R7\",\"enabled\":true,\"domain\":\"web-01.lab.example.com\",\"ipv4Address\":\"192.168.1.200\",\"ttlSeconds\":300}]}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"running\",\"tags\":\"artoo;role-watch\"}]}" } },
        .{ .respond = .{ .body = pid } },
        .{ .respond = .{ .body = three } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,\"data\":[{\"id\":\"S1\",\"internalReference\":\"default\",\"name\":\"Default\"}]}" } },
        .{ .respond = .{ .body = "" } },
        .{ .respond = .{ .body = pid } },
        .{ .respond = .{ .body = three } },
        .{ .respond = .{ .body = pid } },
        .{ .respond = .{ .body = try out_of(a, "") } },
        .{ .respond = .{ .body = pid } },
        .{ .respond = .{ .body = try out_of(a, "{\"status\":\"success\",\"data\":[]}") } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
        .{ .respond = .{ .body = "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}" } },
    });
    defer g.deinit();
    try g.mem.map.put(g.h.arena.allocator(), "guest/web-01", "pw");
    try g.tmp.dir.createDirPath(testing.io, ".artoo");
    const blocks: []const ssh_config.Block = &.{ .{ .name = "web-01", .address = "192.168.1.200", .jump = false }, .{ .name = "naboo", .address = "192.168.1.230", .jump = false } };
    const s: ssh_config.Settings = .{ .domain = "lab.example.com", .user = "artoo", .identity = "/k", .known_hosts = "/kh", .proxy = "/p" };
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".artoo/ssh_config", .data = try ssh_config.render(a, s, blocks) });
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
    try testing.expectEqualStrings(try ssh_config.render(a, s, blocks[1..]), try g.tmp.dir.readFileAlloc(testing.io, ".artoo/ssh_config", a, .limited(1 << 16)));
    try testing.expectEqualStrings("GET /proxy/network/api/s/default/rest/user HTTP/1.1", g.request(3));
    try testing.expectEqualStrings("POST /api2/json/nodes/pve/qemu/202/agent/exec HTTP/1.1", g.request(7));
    try testing.expect(std.mem.find(u8, g.body(7), "api%2Fv1%2Fseries&command=--data-urlencode&command=match%5B%5D%3D%7Bhost%3D%22web-01%22%7D&command=--data-urlencode&command=start%3D-3d") != null);
    try testing.expectEqualStrings("POST /api2/json/nodes/pve/qemu/100/status/stop HTTP/1.1", g.request(9));
    try testing.expectEqualStrings("DELETE /api2/json/nodes/pve/qemu/100?purge=1&destroy-unreferenced-disks=1 HTTP/1.1", g.request(11));
    try testing.expectEqualStrings("POST /proxy/network/api/s/default/cmd/stamgr HTTP/1.1", g.request(13));
    try testing.expectEqualStrings("{\"cmd\":\"forget-sta\",\"macs\":[\"bc:24:11:00:00:01\"]}", g.body(13));
    try testing.expectEqualStrings("DELETE /v1/sites/S1/dns/policies/R7 HTTP/1.1", g.request(15));
    // The delete runs after the destroy: nothing pushes for the VM any more.
    try testing.expect(std.mem.find(u8, g.body(18), "command=-X&command=POST&command=http%3A%2F%2Flocalhost%3A8428%2Fapi%2Fv1%2Fadmin%2Ftsdb%2Fdelete_series") != null);
    try testing.expect(g.mem.map.get("guest/web-01") == null);
    const out = g.h.stdout();
    for ([_][]const u8{
        "Change    status         running → stopped (forced)\n",
        "client record  web-01 (bc:24:11:00:00:01), Fixed IP 192.168.1.200 on UniFi → (removed)\n",
        "DNS record     web-01.lab.example.com → 192.168.1.200 → (removed)\n",
        "Keychain       guest/web-01 password → (removed)\n",
        "metrics        3 series with host=web-01 on scarif → (removed)\n",
        "ssh config     Host web-01 in ~/.artoo/ssh_config → (removed)\n",
        "✓ remove from ssh config    done",
        "✓ forget in watch           done  3 series on scarif",
        "✓ stop VM                   done",
        "✓ destroy VM and disks      done",
        "✓ forget client record      done  bc:24:11:00:00:01",
        "✓ remove DNS record         done",
        "✓ delete Keychain password  done",
        "UniFi keeps bc:24:11:00:00:01 as a connected client for several minutes after the VM stops; until it drops, 192.168.1.200 cannot be reserved for a new VM.",
    }) |line| {
        if (std.mem.find(u8, out, line) == null) {
            std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
            return error.TestUnexpectedResult;
        }
    }
}

test "vm rm: with the Tailscale credential its lab device leaves the tailnet after the destroy" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const out_of = struct {
        fn f(ar: std.mem.Allocator, out: []const u8) ![]const u8 {
            return std.json.Stringify.valueAlloc(ar, .{ .data = .{ .exited = 1, .exitcode = 0, .@"out-data" = out, .@"err-data" = "" } }, .{});
        }
    }.f;
    const pid = "{\"data\":{\"pid\":42}}";
    const three = try out_of(a, "{\"status\":\"success\",\"data\":[{},{},{}]}");
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,\"data\":[{\"id\":\"S1\",\"internalReference\":\"default\",\"name\":\"Default\"}]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":0,\"totalCount\":0,\"data\":[]}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"running\",\"tags\":\"artoo;role-watch\"}]}" } },
        .{ .respond = .{ .body = pid } },
        .{ .respond = .{ .body = try out_of(a, "{\"status\":\"success\",\"data\":[]}") } },
        .{ .respond = .{ .body = "{\"access_token\":\"tskey-access-xyz\",\"expires_in\":3600,\"scope\":\"devices:core\"}" } },
        .{ .respond = .{ .body = "{\"devices\":[{\"nodeId\":\"nWeb\",\"name\":\"web-01.example.ts.net\",\"tags\":[]},{\"nodeId\":\"nMe\",\"name\":\"laptop.example.ts.net\"}]}" } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "" } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
        .{ .respond = .{ .status = 404, .body = "{\"message\":\"not found\"}" } },
    });
    defer g.deinit();
    _ = three;
    try g.tailscaleConfig("");
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
    try testing.expectEqualStrings("POST /oauth/token HTTP/1.1", g.request(9));
    try testing.expectEqualStrings("DELETE /device/nWeb HTTP/1.1", g.request(15));
    try testing.expectEqualStrings("GET /device/nWeb?fields=all HTTP/1.1", g.request(17));
    const out = g.h.stdout();
    for ([_][]const u8{
        "tailnet device  web-01.example.ts.net (nWeb) → (removed)\n",
        "✓ remove from the tailnet  done  web-01.example.ts.net",
    }) |line| if (std.mem.find(u8, out, line) == null) {
        std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
        return error.TestUnexpectedResult;
    };
}

/// `vm rm web-01 -y` (running, no client record, DNS record or metrics)
/// with web-01 recorded as artoo's Rex host and `fake` as the local rex.
fn rmWithRex(g: *testkit.Gateway, a: std.mem.Allocator) !void {
    const out_of = struct {
        fn f(ar: std.mem.Allocator, out: []const u8) ![]const u8 {
            return std.json.Stringify.valueAlloc(ar, .{ .data = .{ .exited = 1, .exitcode = 0, .@"out-data" = out, .@"err-data" = "" } }, .{});
        }
    }.f;
    // The script outlives this frame: it lives in `a`.
    try g.init(try a.dupe(testkit.Gateway.FakeServer.Behavior, &.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.config_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,\"data\":[{\"id\":\"S1\",\"internalReference\":\"default\",\"name\":\"Default\"}]}" } },
        .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":0,\"totalCount\":0,\"data\":[]}" } },
        .{ .respond = .{ .body = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"running\",\"tags\":\"artoo;role-watch\"}]}" } },
        .{ .respond = .{ .body = "{\"data\":{\"pid\":42}}" } },
        .{ .respond = .{ .body = try out_of(a, "{\"status\":\"success\",\"data\":[]}") } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":[]}" } },
    }));
    try g.tmp.dir.createDirPath(testing.io, ".artoo");
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".artoo/rex-hosts.json", .data = "{\"labels\":[\"naboo\",\"web-01\"]}\n" });
}

test "vm rm: removes the guest's recorded Rex host after the destroy" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var g: testkit.Gateway = undefined;
    try rmWithRex(&g, arena.allocator());
    defer g.deinit();
    const ar = g.h.arena.allocator();
    const exe = try @import("rex_hosts.zig").fakeRex(&g);
    var fake: FakeRunner = .{ .arena = ar };
    try @import("rex_hosts.zig").expectVersion(&fake, exe);
    try fake.expect(&.{ exe, "hosts", "list", "--json", "--autostart=false" }, null, .{ .stdout = try @import("rex_hosts.zig").listJson(ar, &.{.{ .label = "web-01", .endpoints = &.{"ssh://artoo@web-01.lab.example.com"} }}) });
    try fake.expect(&.{ exe, "hosts", "remove", "web-01", "--autostart=false" }, null, .{});
    g.h.hooks.runner = fake.runner();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
    try fake.done();
    const out = g.h.stdout();
    for ([_][]const u8{
        "Rex host  web-01 (ssh://artoo@web-01.lab.example.com) → (removed)\n",
        "✓ remove Rex host       done  web-01",
    }) |line| if (std.mem.find(u8, out, line) == null) {
        std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
        return error.TestUnexpectedResult;
    };
    try testing.expectEqualStrings("{\n  \"labels\": [\n    \"naboo\"\n  ]\n}\n", try g.tmp.dir.readFileAlloc(testing.io, ".artoo/rex-hosts.json", ar, .limited(1 << 16)));
}

test "vm rm: a Rex host saved in Rex for Mac is removed, and the plan says to remove it there too" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var g: testkit.Gateway = undefined;
    try rmWithRex(&g, arena.allocator());
    defer g.deinit();
    const ar = g.h.arena.allocator();
    const exe = try @import("rex_hosts.zig").fakeRex(&g);
    var fake: FakeRunner = .{ .arena = ar };
    try @import("rex_hosts.zig").expectVersion(&fake, exe);
    try fake.expect(&.{ exe, "hosts", "list", "--json", "--autostart=false" }, null, .{ .stdout = try @import("rex_hosts.zig").listJson(ar, &.{.{ .label = "web-01", .endpoints = &.{"ssh://artoo@web-01.lab.example.com"}, .in_app = true }}) });
    try fake.expect(&.{ exe, "hosts", "remove", "web-01", "--autostart=false" }, null, .{});
    g.h.hooks.runner = fake.runner();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
    try fake.done();
    try testing.expect(std.mem.find(u8, g.h.stdout(), "Rex host web-01 was saved in Rex for Mac, which keeps its own copy and puts it back: remove it there too") != null);
}

test "vm rm: a failed Rex host removal fails only its step (exit 8); no running Rex skips it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    {
        var g: testkit.Gateway = undefined;
        try rmWithRex(&g, arena.allocator());
        defer g.deinit();
        const ar = g.h.arena.allocator();
        const exe = try @import("rex_hosts.zig").fakeRex(&g);
        var fake: FakeRunner = .{ .arena = ar };
        try @import("rex_hosts.zig").expectVersion(&fake, exe);
        try fake.expect(&.{ exe, "hosts", "list", "--json", "--autostart=false" }, null, .{ .stdout = try @import("rex_hosts.zig").listJson(ar, &.{.{ .label = "web-01", .endpoints = &.{"ssh://artoo@web-01.lab.example.com"} }}) });
        try fake.expect(&.{ exe, "hosts", "remove", "web-01", "--autostart=false" }, null, .{ .code = 1, .stderr = "home unreachable\n" });
        g.h.hooks.runner = fake.runner();
        try testing.expectEqual(Exit.partial, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
        try fake.done();
        try testing.expect(std.mem.find(u8, g.h.stdout(), "✗ remove Rex host       failed  'rex hosts remove' failed (exit 1): home unreachable") != null);
        try testing.expect(std.mem.find(u8, g.h.stderr(), "VM destroyed, but its Rex host web-01 stays: 'rex hosts remove' failed (exit 1): home unreachable; run 'artoo rex hosts sync' to remove it") != null);
        try testing.expect(std.mem.find(u8, try g.tmp.dir.readFileAlloc(testing.io, ".artoo/rex-hosts.json", ar, .limited(1 << 16)), "web-01") != null);
    }
    {
        // --no-wait skips verify; the leftover is still exit 8.
        var g: testkit.Gateway = undefined;
        try rmWithRex(&g, arena.allocator());
        defer g.deinit();
        const ar = g.h.arena.allocator();
        const exe = try @import("rex_hosts.zig").fakeRex(&g);
        var fake: FakeRunner = .{ .arena = ar };
        try @import("rex_hosts.zig").expectVersion(&fake, exe);
        try fake.expect(&.{ exe, "hosts", "list", "--json", "--autostart=false" }, null, .{ .stdout = try @import("rex_hosts.zig").listJson(ar, &.{.{ .label = "web-01", .endpoints = &.{"ssh://artoo@web-01.lab.example.com"} }}) });
        try fake.expect(&.{ exe, "hosts", "remove", "web-01", "--autostart=false" }, null, .{ .code = 1, .stderr = "home unreachable\n" });
        g.h.hooks.runner = fake.runner();
        try testing.expectEqual(Exit.partial, g.h.run(&root, "vm rm web-01 -y --confirm web-01 --no-wait"));
        try fake.done();
        try testing.expect(std.mem.find(u8, g.h.stderr(), "VM destroyed, but its Rex host web-01 stays") != null);
    }
    {
        var g: testkit.Gateway = undefined;
        try rmWithRex(&g, arena.allocator());
        defer g.deinit();
        const ar = g.h.arena.allocator();
        const exe = try @import("rex_hosts.zig").fakeRex(&g);
        var fake: FakeRunner = .{ .arena = ar };
        try @import("rex_hosts.zig").expectVersion(&fake, exe);
        try fake.expect(&.{ exe, "hosts", "list", "--json", "--autostart=false" }, null, .{ .code = 1, .stderr = "no server\n" });
        g.h.hooks.runner = fake.runner();
        try testing.expectEqual(Exit.ok, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
        try fake.done();
        const out = g.h.stdout();
        try testing.expect(std.mem.find(u8, out, "Rex host web-01 kept: no running Rex on this machine ('rex hosts list' failed (exit 1): no server); 'artoo rex hosts sync' removes it later.") != null);
        try testing.expect(std.mem.find(u8, out, "remove Rex host       skipped  no running Rex on this machine") != null);
    }
}

test "vm rm: a failed ssh config step fails only itself; the later steps still run (exit 8)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var g: testkit.Gateway = undefined;
    try rmWithRex(&g, arena.allocator());
    defer g.deinit();
    const ar = g.h.arena.allocator();
    const blocks: []const ssh_config.Block = &.{.{ .name = "web-01", .address = "192.168.1.200", .jump = false }};
    const s: ssh_config.Settings = .{ .domain = "lab.example.com", .user = "artoo", .identity = "/k", .known_hosts = "/kh", .proxy = "/p" };
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".artoo/ssh_config", .data = try ssh_config.render(ar, s, blocks) });
    const exe = try @import("rex_hosts.zig").fakeRex(&g);
    var fake: FakeRunner = .{ .arena = ar };
    try @import("rex_hosts.zig").expectVersion(&fake, exe);
    try fake.expect(&.{ exe, "hosts", "list", "--json", "--autostart=false" }, null, .{ .stdout = try @import("rex_hosts.zig").listJson(ar, &.{.{ .label = "web-01", .endpoints = &.{"ssh://artoo@web-01.lab.example.com"} }}) });
    try fake.expect(&.{ exe, "hosts", "remove", "web-01", "--autostart=false" }, null, .{});
    g.h.hooks.runner = fake.runner();
    // A read-only ~/.artoo: the ssh config cannot be rewritten (nor the
    // Rex record), but the Rex host is still removed.
    // By path (fchmodat): Linux opens a plain directory handle O_PATH,
    // which fchmod refuses.
    try g.tmp.dir.setFilePermissions(testing.io, ".artoo", .fromMode(0o555), .{});
    defer g.tmp.dir.setFilePermissions(testing.io, ".artoo", .fromMode(0o755), .{}) catch {};
    try testing.expectEqual(Exit.partial, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
    try fake.done();
    const out = g.h.stdout();
    try testing.expect(std.mem.find(u8, out, "✗ remove from ssh config") != null);
    try testing.expect(std.mem.find(u8, out, "remove Rex host") != null);
    try testing.expect(std.mem.find(u8, out, "✓ destroy VM and disks") != null);
    const err = g.h.stderr();
    try testing.expect(std.mem.find(u8, err, "VM destroyed, but its block stays in ~/.artoo/ssh_config; run 'artoo vm ssh-config'") != null);
    // The host went; only the record could not be written.
    try testing.expect(std.mem.find(u8, err, "its Rex host is removed, but ~/.artoo/rex-hosts.json still lists its Rex host web-01") != null);
}

test "vm rm: a refused device removal (501) is a failed step, a 5xx an unknown one" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = struct {
        fn run(ar: std.mem.Allocator, status: u16, step: []const u8, err_text: []const u8) !void {
            const out = try std.json.Stringify.valueAlloc(ar, .{ .data = .{ .exited = 1, .exitcode = 0, .@"out-data" = "{\"status\":\"success\",\"data\":[]}", .@"err-data" = "" } }, .{});
            var g: testkit.Gateway = undefined;
            try g.init(&.{
                .{ .respond = .{ .body = vm_cmd.resources_body } },
                .{ .respond = .{ .body = vm_cmd.config_body } },
                .{ .respond = .{ .body = vm_cmd.resources_body } },
                .{ .respond = .{ .body = "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}" } },
                .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":1,\"data\":[{\"id\":\"S1\",\"internalReference\":\"default\",\"name\":\"Default\"}]}" } },
                .{ .respond = .{ .body = "{\"offset\":0,\"limit\":200,\"count\":0,\"totalCount\":0,\"data\":[]}" } },
                .{ .respond = .{ .body = "{\"data\":[{\"vmid\":202,\"name\":\"scarif\",\"status\":\"running\",\"tags\":\"artoo;role-watch\"}]}" } },
                .{ .respond = .{ .body = "{\"data\":{\"pid\":42}}" } },
                .{ .respond = .{ .body = out } },
                .{ .respond = .{ .body = "{\"access_token\":\"tskey-access-xyz\",\"expires_in\":3600,\"scope\":\"devices:core\"}" } },
                .{ .respond = .{ .body = "{\"devices\":[{\"nodeId\":\"nWeb\",\"name\":\"web-01.example.ts.net\",\"tags\":[]}]}" } },
                .{ .respond = .{ .body = upid_body } },
                .{ .respond = .{ .body = task_ok } },
                .{ .respond = .{ .body = upid_body } },
                .{ .respond = .{ .body = task_ok } },
                .{ .respond = .{ .status = status, .body = "{\"message\":\"Device not owned by tailnet\"}" } },
            });
            defer g.deinit();
            try g.tailscaleConfig("");
            try testing.expectEqual(Exit.partial, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
            try testing.expectEqualStrings("DELETE /device/nWeb HTTP/1.1", g.request(15));
            if (std.mem.find(u8, g.h.stdout(), step) == null or std.mem.find(u8, g.h.stderr(), err_text) == null) {
                std.debug.print("--- stdout:\n{s}\n--- stderr:\n{s}\n", .{ g.h.stdout(), g.h.stderr() });
                return error.TestUnexpectedResult;
            }
        }
    };
    try T.run(a, 501, "remove from the tailnet  failed  Tailscale refused DELETE /device/nWeb (501): Device not owned by tailnet; nothing was applied", "its tailnet device stays; run 'artoo ts device rm web-01'");
    try T.run(a, 502, "remove from the tailnet  unknown", "whether its tailnet device was removed is unknown");
}

test "vm rm: a protected VM is refused before anything is stopped" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = "{\"data\":{\"name\":\"web-01\",\"protection\":1,\"digest\":\"abc123\"}}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm rm web-01 -y --confirm web-01"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "web-01 is protected; 'artoo vm set web-01 protection=no' first") != null);
    try testing.expectEqual(@as(usize, 2), g.sent());
}

test "vm snap add: POST with name, verified in the list" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = "{\"data\":[{\"name\":\"current\"}]}" } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":[{\"name\":\"current\"},{\"name\":\"pre-upgrade\"}]}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm snap add web-01 1bad"));
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm snap add web-01 pre-upgrade -y"));
    try testing.expectEqualStrings("snapname=pre-upgrade", g.body(2));
}

test "vm snap add: the artoo- prefix is reserved" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{});
    defer g.deinit();
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm snap add web-01 artoo-upgrade-x -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "reserved for the snapshots artoo takes") != null);
    try testing.expectEqual(@as(usize, 0), g.sent());
}

const web01_config = "{\"data\":{\"scsi0\":\"local-zfs:vm-100-disk-0,size=20G\",\"ide2\":\"local-zfs:vm-100-cloudinit,media=cdrom\"}}";
const two_snaps = "{\"data\":[{\"name\":\"current\",\"parent\":\"later\"},{\"name\":\"pre-upgrade\",\"snaptime\":100},{\"name\":\"later\",\"parent\":\"pre-upgrade\",\"snaptime\":200}]}";

test "vm snap rollback: newer snapshots on ZFS refuse before any write" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = two_snaps } },
        .{ .respond = .{ .body = web01_config } },
        .{ .respond = .{ .body = @import("storage.zig").storage_body } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm snap rollback web-01 pre-upgrade --yes --confirm web-01@pre-upgrade"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "web-01 has a newer snapshot: later — on ZFS Proxmox rolls back only to the newest") != null);
    try testing.expectEqual(@as(usize, 4), g.sent());
}

test "vm snap rollback: a running VM without RAM state is started again (start=1) and verified running" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = two_snaps } },
        .{ .respond = .{ .body = web01_config } },
        .{ .respond = .{ .body = @import("storage.zig").storage_body } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = two_snaps } },
        .{ .respond = .{ .body = "{\"data\":{\"status\":\"running\"}}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm snap rollback web-01 later --yes --confirm web-01@later"));
    try testing.expectEqualStrings("POST /api2/json/nodes/pve/qemu/100/snapshot/later/rollback HTTP/1.1", g.request(4));
    try testing.expectEqualStrings("start=1", g.body(4));
    try testing.expect(std.mem.find(u8, g.h.stdout(), "the VM is started again afterwards") != null);
}

const owned_snaps = "{\"data\":[{\"name\":\"current\"},{\"name\":\"mine\",\"snaptime\":4000000050},{\"name\":\"artoo-upgrade-20261101T0100Z\",\"snaptime\":4000000100},{\"name\":\"artoo-edge-20261102T0100Z\",\"snaptime\":4000000200},{\"name\":\"artoo-upgrade-20261103T0100Z\",\"snaptime\":4000000300}]}";

test "vm snap prune: artoo-owned only, beyond --keep, oldest first, one DELETE each" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } }, // dry run
        .{ .respond = .{ .body = owned_snaps } },
        .{ .respond = .{ .body = vm_cmd.resources_body } }, // refused: no --confirm
        .{ .respond = .{ .body = owned_snaps } },
        .{ .respond = .{ .body = vm_cmd.resources_body } }, // run
        .{ .respond = .{ .body = owned_snaps } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":[{\"name\":\"current\"},{\"name\":\"mine\",\"snaptime\":4000000050},{\"name\":\"artoo-upgrade-20261103T0100Z\",\"snaptime\":4000000300}]}" } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm snap prune web-01 --keep 1 -n"));
    const plan = g.h.stdout();
    try testing.expect(std.mem.startsWith(u8, plan, "Plan · Prune 2 artoo snapshots of web-01  ▲ destructive\n"));
    try testing.expect(std.mem.find(u8, plan, "mine") == null);
    try testing.expect(std.mem.find(u8, plan, "Dry run: nothing was sent.") != null);
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm snap prune web-01 --keep 1 -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "add --confirm web-01") != null);
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm snap prune web-01 --keep 1 --yes --confirm web-01"));
    try testing.expectEqualStrings("DELETE /api2/json/nodes/pve/qemu/100/snapshot/artoo-upgrade-20261101T0100Z HTTP/1.1", g.request(6));
    try testing.expectEqualStrings("DELETE /api2/json/nodes/pve/qemu/100/snapshot/artoo-edge-20261102T0100Z HTTP/1.1", g.request(8));
    try testing.expect(std.mem.find(u8, g.h.stdout(), "2 artoo snapshots removed from web-01") != null);
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
}

test "vm snap prune: nothing selected is a no-op; a VM or --all, not both" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = owned_snaps } },
    });
    defer g.deinit();
    try testing.expectEqual(Exit.refused, g.h.run(&root, "vm snap prune web-01 --keep 5 --yes --confirm web-01"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm snap prune web-01 --all"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm snap prune"));
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm snap prune web-01 --keep 11"));
}

test "vm clone --backup: the clone joins backup.pool, checked afterwards" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = vm_cmd.resources_body } },
        .{ .respond = .{ .body = backup.pool_body } },
        .{ .respond = .{ .body = upid_body } },
        .{ .respond = .{ .body = task_ok } },
        .{ .respond = .{ .body = "{\"data\":[{\"type\":\"qemu\",\"node\":\"pve\",\"vmid\":200,\"name\":\"web-02\",\"status\":\"stopped\"}]}" } },
        .{ .respond = .{ .body = backup.pool_body } },
    });
    defer g.deinit();
    try backup.backupConfig(&g);
    try testing.expectEqual(Exit.ok, g.h.run(&root, "vm clone ubuntu-2604 web-02 --backup -y"));
    try testing.expectEqualStrings("newid=200&name=web-02&full=1&pool=backup", g.body(3));
    try testing.expect(std.mem.find(u8, g.h.stdout(), "backup  (none) → pool backup") != null);
}

test "vm clone --backup without backup.pool is a usage error" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{});
    defer g.deinit();
    try testing.expectEqual(Exit.usage, g.h.run(&root, "vm clone ubuntu-2604 web-02 --backup -y"));
    try testing.expectEqual(@as(usize, 0), g.sent());
}

test "vm rm: a guest in backup.pool; a step checks Proxmox dropped it" {
    const R = testkit.Gateway.FakeServer.Route;
    const r = struct {
        fn f(match: []const u8, body: []const u8) R {
            return .{ .match = match, .behavior = .{ .respond = .{ .body = body } } };
        }
    }.f;
    const gone = "{\"data\":[{\"vmid\":100,\"name\":\"web-01\",\"status\":\"running\",\"tags\":\"artoo\"}]}";
    const in_pool = "{\"data\":[{\"poolid\":\"backup\",\"members\":[{\"type\":\"qemu\",\"vmid\":101,\"name\":\"db-01\"}]}]}";
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu ", vm_cmd.resources_body),
        r("GET /api2/json/nodes/pve/qemu/101/config", "{\"data\":{\"name\":\"db-01\",\"digest\":\"d1\"}}"),
        // UniFi does not answer: its parts are noted, not removed.
        .{ .match = "GET /v1/sites", .behavior = .{ .respond = .{ .status = 503, .body = "{}" } } },
        r("GET /api2/json/nodes/pve/qemu ", vm_cmd.resources_body),
        r("GET /api2/json/nodes/pve/qemu ", vm_cmd.resources_body),
        r("GET /api2/json/pools?poolid=backup", in_pool),
        r("DELETE /api2/json/nodes/pve/qemu/101?purge=1", upid_body),
        r("/tasks/UPID", task_ok),
        r("GET /api2/json/pools?poolid=backup", "{\"data\":[{\"poolid\":\"backup\",\"members\":[]}]}"),
        r("GET /api2/json/nodes/pve/qemu ", gone),
    });
    defer g.deinit();
    try backup.backupConfig(&g);
    const exit = g.h.run(&root, "vm rm db-01 -y --confirm db-01");
    if (exit != .ok) std.debug.print("stderr:\n{s}\nstdout:\n{s}\n", .{ g.h.stderr(), g.h.stdout() });
    try testing.expectEqual(Exit.ok, exit);
    const out = g.h.stdout();
    try testing.expect(std.mem.find(u8, out, "backup pool  backup (its backups stay until the retention prunes them) → (removed)\n") != null);
    try testing.expect(std.mem.find(u8, out, "✓ leave backup pool") != null);
    try testing.expect(std.mem.find(u8, out, "Proxmox dropped it from backup") != null);
}
