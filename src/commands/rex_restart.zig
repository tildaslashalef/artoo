//! `artoo rex restart [VM…]`: move a guest's Rex server to the version
//! its package installed. An upgrade leaves the guest user's personal
//! server running the old version until it stops; this stops it, as the
//! guest user, on each guest tagged `rex` where the two differ. Stopping
//! ends every program in its sessions (the sessions come back when it
//! starts again, Claude Code resuming in the same conversation), so a
//! guest with an agent working or blocked is always skipped. artoo never
//! starts a Rex server: a connected Rex client reconnects and starts the
//! new version, or the next connection does.

const std = @import("std");
const app = @import("../app.zig");
const cli = @import("../cli.zig");
const exec = @import("../exec.zig");
const ui = @import("../ui.zig");
const pve = @import("../pve/client.zig");
const vms = @import("../pve/vm.zig");
const agent = @import("../pve/agent.zig");
const k = @import("node.zig");
const guest = @import("../rex/guest.zig");
const state = @import("../rex/state.zig");

const Context = app.Context;

const Guest = struct {
    vm: vms.Vm,
    name: []const u8,
    /// `rex version` of the running server, and of the installed package.
    running: []const u8,
    installed: []const u8,
    sessions: i64,
    /// The agents there now (none busy), described for the plan.
    agents: []const []const u8 = &.{},
    step: usize = 0,
};

/// Polls of the server after the stop, while its socket does not answer.
const settle_polls = 5;

pub const RestartOp = struct {
    c: *pve.Client,
    risk: ui.blocks.Risk = .normal,
    api: ui.json.Target = .pve,
    target: []const u8 = "Rex servers",
    /// `guests.user`, whose server it is.
    user: []const u8 = "",
    /// The guests to look at: named, or every guest tagged `rex`.
    candidates: []const vms.Vm = &.{},
    todo: []Guest = &.{},
    current: []const []const u8 = &.{},
    /// Not running: the next connection starts the installed version.
    stopped: []const []const u8 = &.{},
    skipped: []const []const u8 = &.{},
    /// Guests skipped in `send` because an agent was busy by then.
    agent_skips: usize = 0,
    fp: []const u8 = "",
    ledger: exec.Ledger = .{},

    pub fn read(op: *RestartOp, ctx: *Context) !void {
        const a = ctx.arena;
        var todo: std.ArrayList(Guest) = .empty;
        var current: std.ArrayList([]const u8) = .empty;
        var stopped: std.ArrayList([]const u8) = .empty;
        var skipped: std.ArrayList([]const u8) = .empty;
        var fp: std.ArrayList(u8) = .empty;
        for (op.candidates) |v| {
            const name = try k.clean(ctx, v.name);
            if (!v.running()) {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} ({s})", .{ name, try k.clean(ctx, v.status) }));
                continue;
            }
            if (!try agent.ping(op.c, v.vmid)) {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} (guest agent not answering)", .{name}));
                continue;
            }
            const st = state.probe(ctx, op.c, v.vmid, op.user) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    try skipped.append(a, try std.fmt.allocPrint(a, "{s} (Rex unreadable: {s})", .{ name, try reason(ctx, err) }));
                    continue;
                },
            };
            if (!st.isRex()) {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} (Rex not installed: 'artoo rex setup {s}')", .{ name, name }));
                continue;
            }
            const u = st.user orelse {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} (the server could not be read as the guest user)", .{name}));
                continue;
            };
            const installed = try k.clean(ctx, if (st.rex_version.len > 0) st.rex_version else st.package.version);
            if (!u.server.running) {
                try stopped.append(a, try std.fmt.allocPrint(a, "{s} (the next connection starts {s})", .{ name, installed }));
                continue;
            }
            if (u.server.version.len == 0) {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} (its server does not answer)", .{name}));
                continue;
            }
            if (try state.sameVersion(a, u.server.version, installed)) {
                try current.append(a, try std.fmt.allocPrint(a, "{s} ({s})", .{ name, installed }));
                continue;
            }
            // Ending a working or blocked agent is never worth it: the old
            // server keeps working, so the guest waits for a quiet moment.
            if (u.errors.len > 0) {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} (agents unreadable: {s} failed)", .{ name, try k.clean(ctx, try std.mem.join(a, ", ", u.errors)) }));
                continue;
            }
            const agents = try st.agents(a);
            if (try state.busyText(ctx, agents)) |b| {
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} ({s}; run again once it is idle)", .{ name, b }));
                continue;
            }
            var described: std.ArrayList([]const u8) = .empty;
            for (agents) |x| try described.append(a, try state.describe(ctx, x));
            const running = try k.clean(ctx, u.server.version);
            try fp.print(a, "{d}:{s}:{s}:{d};", .{ v.vmid, running, installed, u.server.sessions });
            try todo.append(a, .{ .vm = v, .name = name, .running = running, .installed = installed, .sessions = @max(u.server.sessions, 0), .agents = described.items });
        }
        op.todo = todo.items;
        op.current = current.items;
        op.stopped = stopped.items;
        op.skipped = skipped.items;
        op.fp = fp.items;
    }

    pub fn plan(op: *RestartOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        if (op.todo.len == 0) {
            var parts: std.ArrayList([]const u8) = .empty;
            if (op.current.len > 0) try parts.append(a, try std.fmt.allocPrint(a, "up to date: {s}", .{try std.mem.join(a, ", ", op.current)}));
            if (op.stopped.len > 0) try parts.append(a, try std.fmt.allocPrint(a, "not running: {s}", .{try std.mem.join(a, ", ", op.stopped)}));
            if (op.skipped.len > 0) try parts.append(a, try std.fmt.allocPrint(a, "skipped: {s}", .{try std.mem.join(a, "; ", op.skipped)}));
            if (parts.items.len == 0) try parts.append(a, "no guest tagged rex");
            return ctx.fail(error.NoChange, "no Rex server to restart ({s})", .{try std.mem.join(a, "; ", parts.items)});
        }
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        for (op.todo) |g| try changes.append(a, .{
            .field = g.name,
            .from = try std.fmt.allocPrint(a, "runs {s}, {f}", .{ g.running, ui.values.count(g.sessions, "session") }),
            .to = try std.fmt.allocPrint(a, "stopped; {s} at the next connection", .{g.installed}),
        });
        var notes: std.ArrayList([]const u8) = .empty;
        for (op.todo) |g| if (g.agents.len > 0)
            try notes.append(a, try std.fmt.allocPrint(a, "On {s}, not busy: {s}.", .{ g.name, try std.mem.join(a, ", ", g.agents) }));
        if (op.current.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "Up to date: {s}.", .{try std.mem.join(a, ", ", op.current)}));
        if (op.stopped.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "Not running: {s}.", .{try std.mem.join(a, ", ", op.stopped)}));
        for (op.skipped) |s| try notes.append(a, try std.fmt.allocPrint(a, "Skipped: {s}.", .{s}));
        try notes.append(a, "The agents are read again right before each stop; one working or blocked by then skips its guest.");
        return .{
            .action = try std.fmt.allocPrint(a, "Restart Rex on {f} (the installed version)", .{ui.values.count(op.todo.len, "guest")}),
            .risk = op.risk,
            .target = try k.nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = &.{
                "Every program running in those sessions ends; the sessions, windows and panes come back, each with a new shell",
                "Claude Code comes back in the same conversation (Rex's resume hook); other programs do not",
                "A connected Rex app reconnects and starts the new version; otherwise the next connection does (artoo starts no server)",
            },
            .notes = notes.items,
        };
    }

    pub fn fingerprint(op: *RestartOp) []const u8 {
        return op.fp;
    }

    pub fn send(op: *RestartOp, ctx: *Context) !void {
        const a = ctx.arena;
        const l = &op.ledger;
        for (op.todo) |*g| g.step = try l.add(a, try std.fmt.allocPrint(a, "restart {s}", .{g.name}));
        for (op.todo) |g| try restartOne(ctx, op, g);
    }

    pub fn verify(op: *RestartOp, ctx: *Context) !bool {
        const a = ctx.arena;
        if (!ctx.json()) {
            try ctx.out.writeAll("\n");
            try op.ledger.render(ctx.out, &ctx.ui);
        }
        var done_n: usize = 0;
        var unknown: usize = 0;
        var failed: usize = 0;
        for (op.ledger.steps.items) |st| switch (st.state) {
            .done => done_n += 1,
            .unknown => unknown += 1,
            .failed => failed += 1,
            else => {},
        };
        if (unknown > 0) return ctx.fail(error.OutcomeUnknown, "the outcome on {f} is unknown{s}; 'artoo rex status' shows each server", .{
            ui.values.count(unknown, "guest"), if (failed > 0) try std.fmt.allocPrint(a, " and {d} failed", .{failed}) else "",
        });
        if (failed > 0) return ctx.fail(error.Partial, "{d} of {f} not restarted (see above)", .{ failed, ui.values.count(op.todo.len, "guest") });
        if (done_n == 0) return ctx.fail(error.NoChange, "no Rex server was restarted: when its turn came, an agent was busy on {f}", .{ui.values.count(op.agent_skips, "guest")});
        return true;
    }

    pub fn done(op: *RestartOp) []const u8 {
        const a = op.c.ctx.arena;
        var n: usize = 0;
        for (op.ledger.steps.items) |st| n += @intFromBool(st.state == .done);
        return std.fmt.allocPrint(a, "{f} restarted on the installed version, or starting it at the next connection", .{ui.values.count(n, "Rex server")}) catch "restarted";
    }
};

/// One guest: the server and agents read again, the stop as the guest
/// user, then the server read until it settles. Sets the guest's step to
/// its final state on every return; a failure here never stops the next
/// guest.
fn restartOne(ctx: *Context, op: *RestartOp, g: Guest) !void {
    const a = ctx.arena;
    const l = &op.ledger;
    const now = state.serverAndAgents(ctx, op.c, g.vm.vmid, op.user) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {
            l.set(g.step, .skipped, try std.fmt.allocPrint(a, "agents unreadable since the plan ({s}); run again", .{try reason(ctx, err)}));
            op.agent_skips += 1;
            return;
        },
    };
    if (now.errors.len > 0) {
        l.set(g.step, .skipped, try std.fmt.allocPrint(a, "agents unreadable since the plan ({s} failed); run again", .{try k.clean(ctx, try std.mem.join(a, ", ", now.errors))}));
        op.agent_skips += 1;
        return;
    }
    if (try state.busyText(ctx, try state.perTerminal(a, now.agents))) |b| {
        l.set(g.step, .skipped, try std.fmt.allocPrint(a, "{s} since the plan; run again once it is idle", .{b}));
        op.agent_skips += 1;
        return;
    }
    // Gone or current since the plan: nothing to stop.
    if (!now.server.running) {
        l.set(g.step, .done, try std.fmt.allocPrint(a, "stopped since the plan; {s} at the next connection", .{g.installed}));
        return;
    }
    if (now.server.version.len > 0 and try state.sameVersion(a, now.server.version, g.installed)) {
        l.set(g.step, .done, try std.fmt.allocPrint(a, "runs {s} since the plan; not stopped", .{g.installed}));
        return;
    }
    const r = agent.sh(op.c, g.vm.vmid, try guest.asUser(a, op.user, "rex server stop"), 60_000) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| {
            l.set(g.step, .unknown, "interrupted: the stop may have been sent");
            return e;
        },
        else => {
            l.set(g.step, .unknown, try std.fmt.allocPrint(a, "the stop may have been sent ({s})", .{try reason(ctx, err)}));
            return;
        },
    };
    const stop_failed: ?[]const u8 = if (r.ok()) null else blk: {
        const why = try k.clean(ctx, lastLine(r.err));
        break :blk try std.fmt.allocPrint(a, "rex server stop exited {?d}{s}{s}", .{ r.code, if (why.len > 0) ": " else "", why });
    };
    settle(ctx, op, g, stop_failed) catch |err| {
        // Interrupted after the stop was sent: its outcome is not known.
        if (l.steps.items[g.step].state == .not_run) l.set(g.step, .unknown, "stopped; not verified (interrupted)");
        return err;
    };
}

/// After the stop: the server read until it settles. A client may start
/// the new version at once; a socket that does not answer, or the old
/// version still answering, may be a server still starting or exiting,
/// so either is read again. `stop_failed` names a stop that exited
/// non-zero: a server gone anyway is done all the same.
fn settle(ctx: *Context, op: *RestartOp, g: Guest, stop_failed: ?[]const u8) !void {
    const a = ctx.arena;
    const l = &op.ledger;
    var polls: usize = 0;
    while (true) : (polls += 1) {
        const s = state.server(ctx, op.c, g.vm.vmid, op.user) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                l.set(g.step, .unknown, try std.fmt.allocPrint(a, "{s}; the server could not be read again ({s})", .{ stop_failed orelse "stopped", try reason(ctx, err) }));
                return;
            },
        };
        if (!s.running) {
            l.set(g.step, .done, try std.fmt.allocPrint(a, "stopped; {s} at the next connection", .{g.installed}));
            return;
        }
        if (s.version.len > 0 and try state.sameVersion(a, s.version, g.installed)) {
            l.set(g.step, .done, try std.fmt.allocPrint(a, "runs {s} (a client reconnected), {f}", .{ g.installed, ui.values.count(@max(s.sessions, 0), "session") }));
            return;
        }
        if (polls + 1 >= settle_polls) {
            if (stop_failed) |why| {
                l.set(g.step, .failed, why);
            } else if (s.version.len > 0) {
                l.set(g.step, .failed, try std.fmt.allocPrint(a, "still runs {s} after the stop", .{try k.clean(ctx, s.version)}));
            } else l.set(g.step, .unknown, "stopped; its server socket does not answer since");
            return;
        }
        try ctx.io.sleep(.fromMilliseconds(@intCast(ctx.test_hooks.poll_ms orelse 2000)), .awake);
    }
}

fn reason(ctx: *Context, err: anyerror) ![]const u8 {
    defer ctx.diag = null;
    return k.clean(ctx, ctx.diag orelse @errorName(err));
}

fn lastLine(s: []const u8) []const u8 {
    const t = std.mem.trim(u8, s, " \t\r\n");
    return t[if (std.mem.findScalarLast(u8, t, '\n')) |i| i + 1 else 0..];
}

pub const restart = struct {
    pub const name = "restart";
    pub const summary = "Move guests' Rex servers to the installed version (stops the old one)";
    pub const details =
        \\An upgrade installs a new Rex, but the guest user's server keeps
        \\running the old version until it stops ('rex status' warns). This
        \\stops it, as the guest user, on each guest tagged rex whose server
        \\runs another version than the one installed.
        \\
        \\Stopping ends every program running in its sessions. The sessions,
        \\windows and panes come back when the server starts again, each with a
        \\new shell; Claude Code comes back in the same conversation through
        \\Rex's resume hook. artoo never starts a Rex server: a connected Rex
        \\app reconnects and starts the new version, otherwise the next
        \\connection does.
        \\
        \\A guest with an agent working or blocked, or whose agents cannot be
        \\read, is skipped: the old server keeps working, so run again once it
        \\is idle. The agents are read again right before each stop. Servers
        \\already on the installed version, or not running, are named and left
        \\alone; nothing to restart exits 5.
        \\
        \\Without a VM: every guest tagged rex.
    ;
    pub const positionals = [_]cli.Positional{.{ .name = "VM", .complete = .vm, .help = "VMID or exact VM name (default: every guest tagged rex)", .required = false, .variadic = true }};
    pub const examples = [_][]const u8{ "artoo rex restart -n", "artoo rex restart naboo", "artoo rex restart -y" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const a = ctx.arena;
        // Every outcome is judged after the stop: not waiting would hide a failed one.
        if (ctx.globals.no_wait) return ctx.fail(error.Usage, "--no-wait does not go with rex restart: each stop is checked before the next guest", .{});
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const all = try vms.list(&c);
        var targets: std.ArrayList(vms.Vm) = .empty;
        const words = args.rest("VM");
        if (words.len == 0) {
            for (all) |v| if (!v.template and guest.tagged(v)) try targets.append(a, v);
        } else for (words) |w| {
            const v = switch (try vms.find(all, a, w)) {
                .vm => |v| v,
                .missing => return ctx.fail(error.NotFound, "no VM '{s}' on {s} (see 'artoo vm ls --all')", .{ w, c.node }),
                .ambiguous => |hits| return ctx.fail(error.Usage, "{d} VMs are named '{s}'; use a VMID", .{ hits.len, w }),
            };
            const vname = try k.clean(ctx, v.name);
            if (!guest.tagged(v) or v.template) return ctx.fail(error.Refused, "{s} is not tagged {s}: Rex is not set up there ('artoo rex setup {s}')", .{ vname, guest.tag, vname });
            for (targets.items) |t| {
                if (t.vmid == v.vmid) break;
            } else try targets.append(a, v);
        }
        var op: RestartOp = .{ .c = &c, .user = (try ctx.config()).guests.user, .candidates = targets.items };
        try exec.run(ctx, &op, .{});
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const testkit = @import("../testkit.zig");
const Exit = testkit.Exit;
const B = testkit.Gateway.FakeServer.Behavior;

fn ans(s: []const u8) B {
    return .{ .respond = .{ .body = s } };
}

fn execStatus(a: std.mem.Allocator, code: i64, out: []const u8, err: []const u8) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, .{ .data = .{ .exited = 1, .exitcode = code, .@"out-data" = out, .@"err-data" = err } }, .{});
}

fn expectAll(out: []const u8, wants: []const []const u8) !void {
    for (wants) |want| if (std.mem.find(u8, out, want) == null) {
        std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ want, out });
        return error.TestUnexpectedResult;
    };
}

const pid = "{\"data\":{\"pid\":42}}";
const ping = "{\"data\":{\"result\":{}}}";

fn root() cli.Command {
    return cli.group("artoo", "t", &.{@import("rex.zig").group});
}

/// The probe of a guest whose package is at alpha.24 and whose server runs
/// `running` with `agents` (JSON array of records).
fn probe(a: std.mem.Allocator, running: []const u8, agents: []const u8) ![]const u8 {
    const user = try std.fmt.allocPrint(a, "{{\"server\":{{\"running\":true,\"version\":\"{s}\",\"sessions\":3}},\"terminfo\":\"Ready\",\"skills\":[],\"agents\":{s},\"errors\":[]}}", .{ running, agents });
    return execStatus(a, 0, try state.sample(a, .{ .version = "0.1.0~alpha.24", .rex_version = "0.1.0-snapshot.24", .user = user }), "");
}

/// The light agent read (`state.agents`).
fn agentsRead(a: std.mem.Allocator, agents: []const u8) ![]const u8 {
    return execStatus(a, 0, try std.fmt.allocPrint(a, "{{\"server\":{{\"running\":true}},\"agents\":{s},\"errors\":[]}}", .{agents}), "");
}

const idle = "[{\"session\":\"naboo-api\",\"block\":\"block:1\",\"app\":\"claude-code\",\"state\":\"idle\"}]";
const working = "[{\"session\":\"hoth-web\",\"block\":\"block:2\",\"app\":\"claude-code\",\"state\":\"working\"}]";

test "rex restart: stops an old server as the guest user; a guest with a working agent, one up to date and one not running are left alone" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const four = "{\"data\":[{\"vmid\":205,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex\"},{\"vmid\":206,\"name\":\"hoth\",\"status\":\"running\",\"tags\":\"artoo;rex\"},{\"vmid\":207,\"name\":\"endor\",\"status\":\"running\",\"tags\":\"artoo;rex\"},{\"vmid\":208,\"name\":\"tatooine\",\"status\":\"running\",\"tags\":\"artoo;rex\"},{\"vmid\":209,\"name\":\"other\",\"status\":\"running\",\"tags\":\"artoo\"}]}";
    const not_running = try execStatus(a, 0, try state.sample(a, .{ .version = "0.1.0~alpha.24", .rex_version = "0.1.0-snapshot.24", .user = "{\"server\":{\"running\":false},\"agents\":[],\"errors\":[]}" }), "");
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        ans(four),
        ans(ping), ans(pid), ans(try probe(a, "0.1.0-snapshot.23", idle)), // naboo: old, idle
        ans(ping), ans(pid), ans(try probe(a, "0.1.0-snapshot.23", working)), // hoth: old, busy
        ans(ping), ans(pid), ans(try probe(a, "0.1.0-snapshot.24", "[]")), // endor: current
        ans(ping), ans(pid), ans(not_running), // tatooine
        ans(pid), ans(try agentsRead(a, idle)), // naboo: read again
        ans(pid), ans(try execStatus(a, 0, "", "")), // rex server stop
        ans(pid), ans(try execStatus(a, 0, "{\"running\":false}", "")), // stopped
    });
    defer g.deinit();
    const r = root();
    try testing.expectEqual(Exit.ok, g.h.run(&r, "rex restart -y"));
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try expectAll(g.h.stdout(), &.{
        "Plan · Restart Rex on 1 guest (the installed version)\n",
        "naboo  runs 0.1.0-snapshot.23, 3 sessions → stopped; 0.1.0-snapshot.24 at the next connection",
        "Every program running in those sessions ends",
        "On naboo, not busy: claude-code idle in naboo-api.",
        "Up to date: endor (0.1.0-snapshot.24).",
        "Not running: tatooine (the next connection starts 0.1.0-snapshot.24).",
        "Skipped: hoth (claude-code working in hoth-web; run again once it is idle).",
        "✓ restart naboo  done  stopped; 0.1.0-snapshot.24 at the next connection",
        "✓ 1 Rex server restarted",
    });
    // The stop runs as the guest user, never starting a server.
    const stop = g.body(15);
    try testing.expect(std.mem.find(u8, stop, "runuser") != null);
    try testing.expect(std.mem.find(u8, stop, "REX_AUTOSTART%3D0") != null);
    try testing.expect(std.mem.find(u8, stop, "rex%20server%20stop") != null);
}

test "rex restart: a client reconnecting shows the new version; an agent busy by its turn skips the guest; nothing to do is exit 5" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one = "{\"data\":[{\"vmid\":205,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex\"}]}";
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        // A client starts the new version at once; a socket not answering is read again.
        ans(one), ans(ping),                                           ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")),
        ans(pid), ans(try agentsRead(a, "[]")),                        ans(pid), ans(try execStatus(a, 0, "", "")),
        ans(pid), ans(try execStatus(a, 0, "{\"running\":true}", "")), ans(pid), ans(try execStatus(a, 0, "{\"running\":true,\"version\":\"0.1.0-snapshot.24\",\"sessions\":3}", "")),
        // Busy by its turn: skipped, nothing restarted (exit 5).
        ans(one), ans(ping),                                           ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")),
        ans(pid), ans(try agentsRead(a, working)),
        // Up to date: no plan.
                            ans(one), ans(ping),
        ans(pid), ans(try probe(a, "0.1.0-snapshot.24", "[]")),
    });
    defer g.deinit();
    g.h.hooks.poll_ms = 1;
    const r = root();
    try testing.expectEqual(Exit.ok, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"✓ restart naboo  done  runs 0.1.0-snapshot.24 (a client reconnected), 3 sessions"});
    try testing.expectEqual(Exit.refused, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"– restart naboo  skipped  claude-code working in hoth-web since the plan; run again once it is idle"});
    try expectAll(g.h.stderr(), &.{"no Rex server was restarted: when its turn came, an agent was busy on 1 guest"});
    try testing.expectEqual(Exit.refused, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stderr(), &.{"no Rex server to restart (up to date: naboo (0.1.0-snapshot.24))"});
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
}

test "rex restart: a failed stop with the old server still there fails (exit 8); a lost answer is unknown (exit 7); refusals" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one = "{\"data\":[{\"vmid\":205,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex\"},{\"vmid\":209,\"name\":\"other\",\"status\":\"running\",\"tags\":\"artoo\"}]}";
    const gone: B = .{ .respond = .{ .status = 500, .body = "{\"message\":\"Agent error: PID 42 does not exist\\n\"}" } };
    const old = try execStatus(a, 0, "{\"running\":true,\"version\":\"0.1.0-snapshot.23\",\"sessions\":3}", "");
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        ans(one), ans(ping),                    ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")),
        ans(pid), ans(try agentsRead(a, "[]")), ans(pid), ans(try execStatus(a, 1, "", "rex: permission denied\n")),
        ans(pid), ans(old),  ans(pid), ans(old),                                     ans(pid), ans(old),                     ans(pid), ans(old), ans(pid), ans(old), // still the old one
        ans(one), ans(ping), ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")), ans(pid), ans(try agentsRead(a, "[]")), ans(pid), gone,     ans(one),
    });
    defer g.deinit();
    g.h.hooks.poll_ms = 1;
    const r = root();
    try testing.expectEqual(Exit.partial, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"✗ restart naboo  failed  rex server stop exited 1: rex: permission denied"});
    try testing.expectEqual(Exit.unknown, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"? restart naboo  unknown  the stop may have been sent"});
    try testing.expectEqual(Exit.refused, g.h.run(&r, "rex restart other -y"));
    try expectAll(g.h.stderr(), &.{"other is not tagged rex: Rex is not set up there ('artoo rex setup other')"});
    // Not waiting would hide a failed stop.
    try testing.expectEqual(Exit.usage, g.h.run(&r, "rex restart -y --no-wait"));
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
}

test "rex restart: a server gone since the plan is not stopped; a failed stop whose server is gone anyway, and the old version answering briefly, are done" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one = "{\"data\":[{\"vmid\":205,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex\"}]}";
    const off = try execStatus(a, 0, "{\"running\":false}", "");
    var g: testkit.Gateway = undefined;
    try g.init(&.{
        // Gone by its turn: no stop sent.
        ans(one), ans(ping),                                                                                            ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")),
        ans(pid), ans(try execStatus(a, 0, "{\"server\":{\"running\":false},\"agents\":[],\"errors\":[]}", "")),
        // The stop fails as the server exits on its own: done.
               ans(one), ans(ping),
        ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")),                                                         ans(pid), ans(try agentsRead(a, "[]")),
        ans(pid), ans(try execStatus(a, 1, "", "rex: no server is running\n")),                                         ans(pid), ans(off),
        // The old version answers once more, then is gone: done.
        ans(one), ans(ping),                                                                                            ans(pid), ans(try probe(a, "0.1.0-snapshot.23", "[]")),
        ans(pid), ans(try agentsRead(a, "[]")),                                                                         ans(pid), ans(try execStatus(a, 0, "", "")),
        ans(pid), ans(try execStatus(a, 0, "{\"running\":true,\"version\":\"0.1.0-snapshot.23\",\"sessions\":3}", "")), ans(pid), ans(off),
    });
    defer g.deinit();
    g.h.hooks.poll_ms = 1;
    const r = root();
    try testing.expectEqual(Exit.ok, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"✓ restart naboo  done  stopped since the plan; 0.1.0-snapshot.24 at the next connection"});
    for (g.srv.received) |req| if (req) |q| try testing.expect(std.mem.find(u8, q, "rex%20server%20stop") == null);
    try testing.expectEqual(Exit.ok, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"✓ restart naboo  done  stopped; 0.1.0-snapshot.24 at the next connection"});
    try testing.expectEqual(Exit.ok, g.h.run(&r, "rex restart naboo -y"));
    try expectAll(g.h.stdout(), &.{"✓ restart naboo  done  stopped; 0.1.0-snapshot.24 at the next connection"});
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
}
