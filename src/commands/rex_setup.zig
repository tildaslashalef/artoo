//! `artoo rex setup VM…`: Rex, the coding agents, Rex's skill for them
//! and the agy bridge on ordinary guests, through the guest agent. One plan for every
//! guest (a change row per step), confirmed once; each step is read first
//! and reported, not redone, when already right.

const std = @import("std");
const app = @import("../app.zig");
const cli = @import("../cli.zig");
const exec = @import("../exec.zig");
const ui = @import("../ui.zig");
const pve = @import("../pve/client.zig");
const vms = @import("../pve/vm.zig");
const k = @import("node.zig");
const setup_mod = @import("../rex/setup.zig");
const agy = @import("../rex/agy.zig");
const profile = @import("../rex/profile.zig");
const vm_new = @import("vm_new.zig");
const rex_status = @import("rex_status.zig");

const Context = app.Context;
const Guest = setup_mod.Guest;

pub const SetupOp = struct {
    c: *pve.Client,
    words: []const []const u8,
    /// `--force-profile`: overwrite profile files changed on the guest.
    force_profile: bool = false,
    risk: ui.blocks.Risk = .normal,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    guests: []Guest = &.{},
    ledger: exec.Ledger = .{},
    fp: []const u8 = "",
    /// Guests whose steps did not all converge, with what is left.
    left: std.ArrayList([]const u8) = .empty,

    /// Every guest is read first; one refused guest refuses the run.
    pub fn read(op: *SetupOp, ctx: *Context) !void {
        const a = ctx.arena;
        const c = op.c;
        const all = try vms.list(c);
        var guests: std.ArrayList(Guest) = .empty;
        var names: std.ArrayList([]const u8) = .empty;
        var fp: std.ArrayList(u8) = .empty;
        // Loaded (and refused) once, before any guest is read.
        const prof = try profile.loadConfigured(ctx);
        for (op.words) |w| {
            const v = switch (try vms.find(all, a, w)) {
                .vm => |v| v,
                .missing => return ctx.fail(error.NotFound, "no VM '{s}' on {s} (see 'artoo vm ls --all')", .{ try k.clean(ctx, w), c.node }),
                .ambiguous => return ctx.fail(error.Usage, "several VMs are named '{s}'; use a VMID", .{try k.clean(ctx, w)}),
            };
            const seen = for (guests.items) |g| {
                if (g.vm.vmid == v.vmid) break true;
            } else false;
            if (seen) continue;
            const g = try setup_mod.readGuestWith(ctx, c, v, .{ .agent_profile = prof, .force_profile = op.force_profile });
            try guests.append(a, g);
            try names.append(a, try k.clean(ctx, v.name));
            try fp.print(a, "{d}:{s}:{s};", .{ v.vmid, v.tags, g.state.raw });
            for (g.items.items) |it| for (it.changes) |ch| try fp.print(a, "{s}={s};", .{ ch.field, ch.to orelse "" });
        }
        op.guests = guests.items;
        op.target = try std.mem.join(a, ", ", names.items);
        op.fp = fp.items;
    }

    pub fn plan(op: *SetupOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        var notes: std.ArrayList([]const u8) = .empty;
        var todo: usize = 0;
        var install = false;
        var agents = false;
        for (op.guests) |*g| {
            if (g.items.items.len > 0) todo += 1;
            for (g.items.items) |it| {
                if (it.kind == .package) install = true;
                if (setup_mod.installerOf(it.kind) != null) agents = true;
                try changes.append(a, .{ .field = try std.fmt.allocPrint(a, "{s} {s}", .{ g.vm.name, it.label }), .from = it.from, .to = it.to });
                for (it.changes) |ch| try changes.append(a, .{ .field = try std.fmt.allocPrint(a, "{s} {s}", .{ g.vm.name, ch.field }), .from = ch.from, .to = ch.to });
            }
            const cur = try setup_mod.currentText(a, g);
            const skipped = try setup_mod.skippedText(a, g);
            if (g.items.items.len == 0) {
                try notes.append(a, try std.fmt.allocPrint(a, "{s}: nothing to change.", .{g.vm.name}));
            } else if (cur.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "{s}: already right: {s}.", .{ g.vm.name, cur }));
            if (skipped.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "{s}: not set up: {s}.", .{ g.vm.name, skipped }));
            try notes.appendSlice(a, g.notes.items);
        }
        if (todo == 0) return null;
        if (install) try notes.append(a, "Rex comes from pkgs.superlogical.com, signed by the key embedded in artoo and pinned over Ubuntu's unrelated rex; updates arrive with 'artoo vm upgrade'.");
        if (agents) try notes.append(a, "The agents come from their vendors' installers, the version of the day, not pinned by artoo; each updates itself. Sign in to each on the guest: artoo never handles their credentials.");
        try notes.append(a, "Commands as the guest user run with REX_AUTOSTART=0: no step starts a Rex server.");
        try notes.append(a, "Steps run in order and stop at the first failure; nothing is undone automatically. Re-running continues.");
        return .{
            .action = if (op.guests.len == 1)
                try std.fmt.allocPrint(a, "Set up Rex on {s} ({d})", .{ op.guests[0].vm.name, op.guests[0].vm.vmid })
            else
                try std.fmt.allocPrint(a, "Set up Rex on {f}", .{ui.values.count(op.guests.len, "guest")}),
            .target = try k.nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = try a.dupe([]const u8, &.{"Rex's server starts on first use as the guest user and stops when idle; with linger, sessions outlive the last logout"}),
            .recovery = "on the guest: 'sudo apt-get purge rex' and remove /etc/apt/{keyrings/rex-archive-keyring.gpg,sources.list.d/rex.sources,preferences.d/rex}; drop the tag with 'artoo vm set VM tags=…'",
            .notes = notes.items,
        };
    }

    pub fn fingerprint(op: *SetupOp) []const u8 {
        return op.fp;
    }

    pub fn send(op: *SetupOp, ctx: *Context) !void {
        op.sendSteps(ctx) catch |err| {
            op.ledger.settle(err);
            ctx.out.writeAll("\n") catch {};
            op.ledger.render(ctx.out, &ctx.ui) catch {};
            return err;
        };
    }

    fn sendSteps(op: *SetupOp, ctx: *Context) !void {
        const a = ctx.arena;
        var rows: std.ArrayList(setup_mod.Report.Rows) = .empty;
        for (op.guests) |*g| try rows.append(a, try setup_mod.addRows(a, &op.ledger, g));
        for (op.guests, rows.items) |*g, row| {
            if (g.items.items.len == 0) continue;
            try setup_mod.apply(ctx, op.c, g, .{ .rows = row });
        }
    }

    /// Every guest read again: each step converged.
    pub fn verify(op: *SetupOp, ctx: *Context) !bool {
        const a = ctx.arena;
        try ctx.out.writeAll("\n");
        try op.ledger.render(ctx.out, &ctx.ui);
        for (op.guests) |*g| {
            const left = try setup_mod.leftover(ctx, op.c, g);
            if (left.len > 0) try op.left.append(a, try std.fmt.allocPrint(a, "{s} ({s})", .{ g.vm.name, left }));
        }
        if (op.left.items.len > 0) {
            try ctx.out.print("\nStill not right: {s}\n", .{try std.mem.join(a, "; ", op.left.items)});
            return false;
        }
        // 'rex status's checks for each guest; a failed one is exit 8.
        var failed: usize = 0;
        for (op.guests) |*g| {
            const rep = try rex_status.report(ctx, op.c, g.vm);
            try ctx.out.print("\n{s} ({d})\n", .{ rep.vm, rep.vmid });
            try vm_new.renderChecks(ctx, rep.checks);
            failed += vm_new.failures(rep.checks);
        }
        return op.ledger.complete() and failed == 0;
    }

    pub fn done(op: *SetupOp) []const u8 {
        return std.fmt.allocPrint(op.c.ctx.arena, "Rex is set up on {s} — 'artoo rex status' to check", .{op.target}) catch "done";
    }
};

pub const setup = struct {
    pub const name = "setup";
    pub const summary = "Set up Rex, the coding agents, the agent profile and permissions on guests";
    pub const details =
        \\Installs Rex on ordinary artoo guests (not the edge, the router or the
        \\watchdog) through the guest agent and keeps it set up. One plan covers
        \\every guest named; each step is read first and only done when it is
        \\not right yet, so a rerun on a set-up guest changes nothing.
        \\
        \\Steps per guest:
        \\  apt key, source and pin: Rex from pkgs.superlogical.com, never
        \\    Ubuntu's unrelated rex; the suite is rex.channel, or the guest's
        \\    own with its Proxmox tag rex-preview, rex-snapshot or rex-stable;
        \\    a new source refreshes apt's lists (apt-get update)
        \\  install rex when it is missing or not Superlogical's (a guest on
        \\    Rex keeps its version; 'artoo vm upgrade' updates it)
        \\  linger for guests.user: sessions survive the last logout
        \\  terminfo: 'rex terminfo setup --system' when not Ready
        \\  Claude Code, pi and agy: each one missing from the user's PATH, by
        \\    its vendor's own installer over https, as the guest user (pi also
        \\    gets Node.js and npm from Ubuntu); you sign in to each yourself
        \\  agent skill: 'rex skill setup --session-naming' for each agent Rex
        \\    detects (Claude Code, Codex, OpenCode, pi)
        \\  agy bridge: Rex's skill, and hooks
        \\    that give agy Rex's session context and its status per terminal
        \\  agent profile (agents.profile) and the permission kind: a fenced
        \\    guest without private SSH keys runs agents without prompts, every
        \\    other guest keeps them with bypass mode disabled
        \\  tag rex
        \\
        \\A profile file changed on the guest is left alone and named;
        \\--force-profile puts the profile's back. Afterwards the checks of
        \\'artoo rex status' run for each guest.
        \\
        \\Refused, before anything is sent, for a template, a guest without
        \\the artoo tag, the edge, router or watchdog, a stopped guest or one
        \\whose agent does not answer, a guest whose rex- tags name two channels
        \\or a word that is not one, and for an agents.profile that is not a
        \\directory or holds a refused file (credentials, keys, .env, links).
        \\One refused guest refuses the whole run. No step starts a Rex server.
    ;
    pub const positionals = [_]cli.Positional{.{ .name = "VM", .help = "Guests to set up (VMID or name)", .complete = .vm, .variadic = true }};
    pub const flags = [_]cli.Flag{.{ .long = "force-profile", .help = "Overwrite agent profile files changed on the guest" }};
    pub const examples = [_][]const u8{ "artoo rex setup naboo -n", "artoo rex setup naboo hoth", "artoo rex setup naboo -y", "artoo rex setup naboo --force-profile" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const words = args.rest("VM");
        if (words.len == 0) return ctx.fail(error.Usage, "name the guests to set up", .{});
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: SetupOp = .{ .c = &c, .words = words, .force_profile = args.has("force-profile") };
        exec.run(ctx, &op, .{}) catch |err| switch (err) {
            // a set-up guest is "nothing to change", exit 0.
            error.NoChange => {
                ctx.diag = null;
                if (ctx.json()) return ui.json.envelope(ctx.out, .pve, .{ .result = "unchanged", .guests = op.target }, .{});
                try ctx.out.print("Nothing to change: Rex is set up on {s}.\n", .{op.target});
                // 'rex status's checks end every run.
                var failed: usize = 0;
                for (op.guests) |*g| {
                    const rep = try rex_status.report(ctx, &c, g.vm);
                    try ctx.out.print("\n{s} ({d})\n", .{ rep.vm, rep.vmid });
                    try vm_new.renderChecks(ctx, rep.checks);
                    failed += vm_new.failures(rep.checks);
                }
                if (failed > 0) return ctx.fail(error.Partial, "{f} failed after setup", .{ui.values.count(failed, "check")});
            },
            else => return err,
        };
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const testkit = @import("../testkit.zig");
const R = testkit.Gateway.FakeServer.Route;

fn r(match: []const u8, body: []const u8) R {
    return .{ .match = match, .behavior = .{ .respond = .{ .body = body } } };
}

fn agentOut(a: std.mem.Allocator, code: i64, out: []const u8, err: []const u8) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, .{ .data = .{ .exited = 1, .exitcode = code, .@"out-data" = out, .@"err-data" = err } }, .{});
}

const ok_ping = "{\"data\":{\"result\":{}}}";
const pid = "{\"data\":{\"pid\":42}}";
const naboo_list = "{\"data\":[{\"vmid\":201,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo\"}]}";
const naboo_rex_list = "{\"data\":[{\"vmid\":201,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex\"}]}";

/// The agent-profile read of step 10: no Claude, no profile.
fn profileRead(a: std.mem.Allocator, f: @import("../rex/profile.zig").ProbeFixture) ![2]R {
    return .{ r("agent/exec HTTP", pid), r("exec-status", try agentOut(a, 0, try @import("../rex/profile.zig").probeOut(a, f), "")) };
}

const no_agents: @import("../rex/profile.zig").ProbeFixture = .{ .agents = "" };

fn expectLines(out: []const u8, lines: []const []const u8) !void {
    for (lines) |line| if (std.mem.find(u8, out, line) == null) {
        std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ line, out });
        return error.TestUnexpectedResult;
    };
}

const root = cli.group("artoo", "t", &.{cli.group("rex", "t", &.{cli.leaf(setup)})});

test "rex setup -n: the hand-installed guest's pin differs from upstream's; done steps are reported" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const F = setup_mod.Fixture;
    // Holds a key but is not fenced: no "fenced, but holds" note.
    const pr = try profileRead(a, .{ .agents = "", .keys = "id_ed25519\n" });
    const probe = try (F{ .a = a, .pin_hash = try setup_mod.sha256Hex(a, "Package: rex\nPin: origin pkgs.superlogical.com\nPin-Priority: 1001\n\nPackage: rex\nPin: release o=Ubuntu\nPin-Priority: -1\n"), .linger = false }).out();
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, probe, "")),
        pr[0],
        pr[1],
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "rex setup naboo -n"));
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try expectLines(g.h.stdout(), &.{
        "Plan · Set up Rex on naboo (201)",
        "naboo apt pin  not upstream's → Rex 1001, every other origin -1 (/etc/apt/preferences.d/rex)",
        "naboo linger   off → on for artoo (sessions survive logout)",
        "naboo tag      artoo → artoo;rex",
        "naboo: already right: apt key, apt source, rex 0.1.0~alpha.23, terminfo, Claude Code, pi, agy, agent skill (claude), agy bridge, permissions (trusted-reach).",
        "Dry run: nothing was sent.",
    });
    try testing.expect(std.mem.find(u8, g.h.stdout(), "fenced, but holds") == null);
}

test "rex setup -n: the guest's tag rex-snapshot chooses its suite over rex.channel; two channel tags refuse" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const list = "{\"data\":[{\"vmid\":201,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex;rex-snapshot\"},{\"vmid\":202,\"name\":\"hoth\",\"status\":\"running\",\"tags\":\"artoo;rex-stable;rex-snapshot\"}]}";
    const pr = try profileRead(a, no_agents);
    const l = r("GET /api2/json/nodes/pve/qemu HTTP", list);
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        l,
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, try (setup_mod.Fixture{ .a = a }).out(), "")),
        pr[0],
        pr[1],
        l,
        r("agent/ping", ok_ping),
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "rex setup naboo -n"));
    try expectLines(g.h.stdout(), &.{
        "naboo apt source  suite stable, differs → suite snapshot (tag rex-snapshot), amd64 (/etc/apt/sources.list.d/rex.sources), then apt-get update",
        "Dry run: nothing was sent.",
    });
    try testing.expectEqual(testkit.Exit.refused, g.h.run(&root, "rex setup hoth -y"));
    try expectLines(g.h.stderr(), &.{"hoth: its tags name two Rex channels (rex-stable, rex-snapshot); keep one — nothing was sent"});
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
}

test "rex setup: another suite rewrites the source and refreshes apt's lists; the package waits for vm upgrade" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const list = "{\"data\":[{\"vmid\":201,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo;rex;rex-snapshot\"}]}";
    const ok = try agentOut(a, 0, "", "");
    const pr = try profileRead(a, no_agents);
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, try (setup_mod.Fixture{ .a = a }).out(), "")),
        pr[0],
        pr[1],
        // the source, then apt-get update
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        // verify
        r("GET /api2/json/nodes/pve/qemu HTTP", list),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, try (setup_mod.Fixture{ .a = a, .suite = "snapshot" }).out(), "")),
        pr[0],
        pr[1],
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "rex setup naboo -y"));
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try expectLines(g.h.stdout(), &.{ "naboo apt source  done  suite snapshot; apt's lists refreshed", "Rex is set up on naboo" });
}

test "rex setup: a set-up guest is nothing to change, exit 0" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pr = try profileRead(a, no_agents);
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, try (setup_mod.Fixture{ .a = a }).out(), "")),
        pr[0],
        pr[1],
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "rex setup naboo -y"));
    try expectLines(g.h.stdout(), &.{"Nothing to change: Rex is set up on naboo."});
}

test "rex setup: refusals before anything is sent, one refused guest refuses the run" {
    const list = "{\"data\":[{\"vmid\":201,\"name\":\"naboo\",\"status\":\"running\",\"tags\":\"artoo\"},{\"vmid\":202,\"name\":\"bespin\",\"status\":\"running\",\"tags\":\"artoo;role-edge\"},{\"vmid\":203,\"name\":\"hoth\",\"status\":\"stopped\",\"tags\":\"artoo\"},{\"vmid\":204,\"name\":\"pve-web\",\"status\":\"running\",\"tags\":\"\"},{\"vmid\":9000,\"name\":\"ubuntu\",\"status\":\"stopped\",\"tags\":\"artoo-template\",\"template\":1}]}";
    const l = r("GET /api2/json/nodes/pve/qemu HTTP", list);
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{ l, l, l, l });
    defer g.deinit();
    for ([_][2][]const u8{
        .{ "rex setup bespin -y", "bespin is the edge, the router or the watchdog" },
        .{ "rex setup hoth -y", "hoth is stopped; start it first" },
        .{ "rex setup pve-web -y", "pve-web is not an artoo guest" },
        .{ "rex setup ubuntu -y", "ubuntu is a template" },
    }) |case| {
        try testing.expectEqual(testkit.Exit.refused, g.h.run(&root, case[0]));
        try expectLines(g.h.stderr(), &.{case[1]});
    }
    for (g.srv.received) |req| if (req) |q| try testing.expect(std.mem.startsWith(u8, q, "GET "));
}

test "rex setup: the guest agent not answering refuses" {
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_list),
        .{ .match = "agent/ping", .behavior = .{ .respond = .{ .status = 500, .body = "{\"errors\":{\"agent\":\"not running\"}}" } } },
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.refused, g.h.run(&root, "rex setup naboo -y"));
    try expectLines(g.h.stderr(), &.{"the guest agent of naboo does not answer"});
}

test "rex setup: a fresh guest gets Rex, then the agents, then what needs them, the tag last" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const P = @import("../rex/profile.zig");
    const F = setup_mod.Fixture;
    const missing = "{\"harnesses\":[{\"id\":\"claude\",\"detected\":true,\"session_naming\":true,\"items\":[{\"kind\":\"skill\",\"state\":\"missing\"}]}]}";
    const fresh = try (F{ .a = a, .key = "-", .sources_hash = "-", .pin_hash = "-", .pkg = "", .linger = false, .terminfo = null, .skill = null, .claude = "", .pi = "", .agy = "", .bridge = false }).out();
    // After Rex: terminfo already Ready, no agent yet. After the agents:
    // Rex detects Claude.
    const with_rex = try (F{ .a = a, .linger = false, .skill = "{\"harnesses\":[]}", .claude = "", .pi = "", .agy = "", .bridge = false }).out();
    const with_agents = try (F{ .a = a, .skill = missing, .bridge = false }).out();
    const want = try P.plan(a, null, .{ .home = "/home/naboo", .claude = true, .agy = true }, .trusted_reach, false);
    try testing.expectEqual(@as(usize, 2), want.writes.len);
    const run = r("agent/exec HTTP", pid);
    const ok = r("exec-status", try agentOut(a, 0, "", ""));
    const pr = try profileRead(a, no_agents);
    const pr_agents = try profileRead(a, .{ .agents = "claude agy pi " });
    const pr_after = try profileRead(a, .{ .agents = "claude agy pi ", .claude_settings = want.writes[0].content, .fish = want.writes[1].content });
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_list),
        r("agent/ping", ok_ping),
        run,
        r("exec-status", try agentOut(a, 0, fresh, "")),
        pr[0],
        pr[1],
        // key, sources, pin, install
        run,
        ok,
        run,
        ok,
        run,
        ok,
        run,
        ok,
        // read again after the install
        run,
        r("exec-status", try agentOut(a, 0, with_rex, "")),
        // linger, Claude Code, Node.js, pi, agy
        run,
        ok,
        run,
        ok,
        run,
        ok,
        run,
        ok,
        run,
        ok,
        // read again after the last agent
        run,
        r("exec-status", try agentOut(a, 0, with_agents, "")),
        // agent skill, then agy's skill, hook and hooks
        run,
        ok,
        run,
        ok,
        run,
        ok,
        run,
        ok,
        // permissions: read again, Claude's settings and the fish file
        pr_agents[0],
        pr_agents[1],
        run,
        ok,
        run,
        ok,
        // tag
        r("GET /api2/json/nodes/pve/qemu/201/config", "{\"data\":{\"tags\":\"artoo\",\"digest\":\"d1\"}}"),
        r("PUT /api2/json/nodes/pve/qemu/201/config", "{\"data\":null}"),
        // verify
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        run,
        r("exec-status", try agentOut(a, 0, try (F{ .a = a }).out(), "")),
        pr_after[0],
        pr_after[1],
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "rex setup naboo -y"));
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try expectLines(g.h.stdout(), &.{
        "naboo package           (none) → rex from pkgs.superlogical.com (stable)",
        "naboo Claude Code       (none) → https://claude.ai/install.sh, run as artoo",
        "naboo apt key           done  /etc/apt/keyrings/rex-archive-keyring.gpg",
        "naboo package           done  rex 0.1.0~alpha.23",
        "naboo terminfo          skipped  terminfo",
        "naboo pi                done  installed; sign in on the guest",
        "naboo agent skill       done  claude",
        "naboo permission files  done  2 files written, trusted-reach",
        "naboo tag               done  rex",
        "Rex is set up on naboo",
    });
    var put: ?[]const u8 = null;
    var wrote_key = false;
    var node_at: ?usize = null;
    var pi_at: ?usize = null;
    for (g.srv.received, 0..) |req, i| if (req) |q| {
        if (std.mem.startsWith(u8, q, "PUT ")) put = q;
        // The keyring travels as base64 on the agent's stdin.
        if (std.mem.find(u8, q, "rex-archive-keyring.gpg") != null and std.mem.find(u8, q, "input-data=") != null) wrote_key = true;
        if (std.mem.find(u8, q, "nodejs") != null) node_at = i;
        if (std.mem.find(u8, q, "pi.dev") != null) {
            pi_at = i;
            try testing.expect(std.mem.find(u8, q, "runuser") != null);
        }
    };
    try testing.expect(std.mem.endsWith(u8, put.?, "tags=artoo%3Brex&digest=d1"));
    try testing.expect(wrote_key);
    try testing.expect(node_at.? < pi_at.?);
}

test "rex setup: an agent's failed installer stops the run, naming it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pr = try profileRead(a, no_agents);
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, try (setup_mod.Fixture{ .a = a, .claude = "" }).out(), "")),
        pr[0],
        pr[1],
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 1, "", "Checksum verification failed")),
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.partial, g.h.run(&root, "rex setup naboo -y"));
    try expectLines(g.h.stdout(), &.{ "naboo Claude Code       failed", "naboo agent skill       not run" });
    try expectLines(g.h.stderr(), &.{"installing Claude Code failed (exit 1): Checksum verification failed"});
}

test "rex setup: the skill step creates Claude's settings; the permission kind follows in the same run" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const P = @import("../rex/profile.zig");
    const F = setup_mod.Fixture;
    // Claude not on the restricted PATH, so the first read sees no agent
    // and no settings: step 10 has nothing to do then.
    const before = try (F{ .a = a, .skill = "{\"harnesses\":[{\"id\":\"claude\",\"detected\":true,\"session_naming\":true,\"items\":[{\"kind\":\"skill\",\"state\":\"missing\"},{\"kind\":\"hook\",\"state\":\"missing\"}]}]}" }).out();
    const hooks = "{\"hooks\":{\"SessionStart\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"rex __internal session-start\",\"timeout\":5}]}]}}";
    const want = try P.plan(a, null, .{ .home = "/home/naboo", .claude_settings = hooks }, .trusted_reach, false);
    try testing.expectEqual(@as(usize, 1), want.writes.len);
    const ok = try agentOut(a, 0, "", "");
    const pr = try profileRead(a, no_agents);
    const pr_hooks = try profileRead(a, .{ .agents = "", .claude_settings = hooks });
    const pr_after = try profileRead(a, .{ .agents = "", .claude_settings = want.writes[0].content });
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, before, "")),
        pr[0],
        pr[1],
        // rex skill setup
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        // step 10 read again, then the settings written
        pr_hooks[0],
        pr_hooks[1],
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        // verify
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, try (F{ .a = a }).out(), "")),
        pr_after[0],
        pr_after[1],
    });
    defer g.deinit();
    const code = g.h.run(&root, "rex setup naboo -y");
    if (code != .ok) std.debug.print("--- out:\n{s}\n--- err:\n{s}\n", .{ g.h.stdout(), g.h.stderr() });
    try testing.expectEqual(testkit.Exit.ok, code);
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try expectLines(g.h.stdout(), &.{
        "naboo agent skill  done  claude; then the permission kind trusted-reach (1 file)",
        "Rex is set up on naboo",
    });
}

test "rex setup: a failed install stops the run and shows the ledger" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const probe = try (setup_mod.Fixture{ .a = a, .pkg = "", .terminfo = null, .skill = null }).out();
    const pr = try profileRead(a, no_agents);
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, probe, "")),
        pr[0],
        pr[1],
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 100, "", "E: Unable to locate package rex")),
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.partial, g.h.run(&root, "rex setup naboo -y"));
    try expectLines(g.h.stdout(), &.{ "naboo package      failed", "naboo terminfo     not run", "naboo tag          not run" });
    try expectLines(g.h.stderr(), &.{"installing rex failed (exit 100): E: Unable to locate package rex"});
}

test "rex setup: the agy bridge is written as the user, other hooks kept" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const F = setup_mod.Fixture;
    const hooks = "{\"mine\":{\"Stop\":[]}}";
    const before = try (F{ .a = a, .bridge = false, .hooks = hooks }).out();
    const after = try (F{ .a = a, .bridge = false, .agy_files = true, .hooks = (try agy.mergeHooks(a, hooks)).? }).out();
    const ok = try agentOut(a, 0, "", "");
    const pr_before = try profileRead(a, .{ .agents = "agy " });
    const pr_after = try profileRead(a, .{ .agents = "agy ", .fish = @import("../rex/permissions.zig").fishFile(.trusted_reach) });
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        r("agent/ping", ok_ping),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, before, "")),
        pr_before[0],
        pr_before[1],
        // agy skill, hook, hooks
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        // permissions: read again, the fish file (as the user)
        pr_before[0],
        pr_before[1],
        r("agent/exec HTTP", pid),
        r("exec-status", ok),
        r("GET /api2/json/nodes/pve/qemu HTTP", naboo_rex_list),
        r("agent/exec HTTP", pid),
        r("exec-status", try agentOut(a, 0, after, "")),
        pr_after[0],
        pr_after[1],
    });
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "rex setup naboo -y"));
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try expectLines(g.h.stdout(), &.{
        "naboo agy hooks         other hooks kept → key artoo-rex in ~/.gemini/config/hooks.json (SessionStart, PreInvocation, Stop)",
        "naboo agy hook          done  ~/.config/artoo/agy-rex-hook",
        "naboo permission files  done  1 file written, trusted-reach",
    });
    var user_writes: usize = 0;
    for (g.srv.received) |req| if (req) |q| {
        if (std.mem.find(u8, q, "runuser") != null and std.mem.find(u8, q, "input-data=") != null) user_writes += 1;
        try testing.expect(std.mem.find(u8, q, "runuser%20-l") == null);
    };
    try testing.expectEqual(@as(usize, 4), user_writes);
}
