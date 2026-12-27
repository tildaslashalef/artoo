//! The guest user's SSH keys against the configuration: the "SSH keys"
//! row of `artoo vm verify`. `vm new` installs the configured keys once;
//! afterwards a guest's own file says who logs in, and cloud-init can put
//! a removed key back from Proxmox's copy.

const std = @import("std");
const app = @import("../app.zig");
const agent = @import("../pve/agent.zig");
const config = @import("../config.zig");
const keys = @import("../guest/keys.zig");
const vm_new = @import("vm_new.zig");
const k = @import("node.zig");

const Context = app.Context;
const Check = vm_new.Check;

/// A public key the configuration names.
pub const Listed = struct {
    key: keys.Key,
    /// `guests.ssh_public_key`: the key this machine logs in with.
    own: bool,
    path: []const u8,
};

/// `guests.ssh_public_key`, then `guests.extra_ssh_keys`.
pub fn configured(ctx: *Context) ![]const Listed {
    const a = ctx.arena;
    const cfg = try ctx.config();
    var out: std.ArrayList(Listed) = .empty;
    try out.append(a, try listed(ctx, cfg.guests.ssh_public_key, "guests.ssh_public_key", true));
    for (try config.pathList(a, cfg.guests.extra_ssh_keys)) |p| try out.append(a, try listed(ctx, p, "guests.extra_ssh_keys", false));
    return out.items;
}

fn listed(ctx: *Context, path: []const u8, what: []const u8, own: bool) !Listed {
    const line = try vm_new.keyLine(ctx, path, what);
    return .{ .key = keys.parseLine(line) orelse return ctx.fail(error.ConfigInvalid, "{s} ({s}) is not a valid public key", .{ what, path }), .own = own, .path = path };
}

/// `vm verify`'s row, from `keys.read_script`'s answer.
pub fn judge(ctx: *Context, r: agent.Result, _: []const u8, _: []const u8) !Check {
    const a = ctx.arena;
    if (!r.ok()) return row(.failed, try k.clean(ctx, if (r.err.len > 0) vm_new.firstLine(r.err) else "the keys could not be read"));
    const s = try keys.parseState(a, r.out) orelse return row(.failed, "the keys could not be read (unexpected answer)");
    // Without its file sshd refuses every key.
    if (s.revocations) |p| if (!s.present) return row(.failed, try std.fmt.allocPrint(a, "sshd takes revoked keys from {s}, which does not exist, so it refuses every key", .{try k.clean(ctx, p)}));
    const revoked: usize = if (s.revoked) |l| l.keys.len else 0;
    if (revoked > 0 and !s.inForce()) return row(.failed, try std.fmt.allocPrint(a, "{s} lists {d} revoked, but sshd does not read it, so {s} accepted again if put back", .{ keys.revoked_path, revoked, if (revoked == 1) "the key is" else "the keys are" }));

    const mine = configured(ctx) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {
            defer ctx.diag = null;
            return row(.warning, try std.fmt.allocPrint(a, "not compared with the config: {s}", .{try k.clean(ctx, ctx.diag orelse @errorName(err))}));
        },
    };
    var unlisted: std.ArrayList([]const u8) = .empty;
    var back: std.ArrayList([]const u8) = .empty;
    for (s.keys.keys) |x| {
        const known = for (mine) |m| {
            if (m.key.same(x)) break true;
        } else false;
        if (s.isRevoked(x)) try back.append(a, try x.label(a)) else if (!known) try unlisted.append(a, try x.label(a));
    }
    var found: std.ArrayList([]const u8) = .empty;
    if (unlisted.items.len > 0) try found.append(a, try std.fmt.allocPrint(a, "not in the config: {s}", .{try std.mem.join(a, ", ", unlisted.items)}));
    if (back.items.len > 0) try found.append(a, try std.fmt.allocPrint(a, "revoked but back in authorized_keys, refused by sshd: {s}", .{try std.mem.join(a, ", ", back.items)}));
    if (s.keys.bad > 0) try found.append(a, try std.fmt.allocPrint(a, "{d} line{s} in authorized_keys sshd does not accept", .{ s.keys.bad, if (s.keys.bad == 1) "" else "s" }));
    if (s.second) try found.append(a, "~/.ssh/authorized_keys2 has content, which sshd reads too and artoo does not");
    if (s.keys.keys.len == 0) try found.append(a, "authorized_keys has no key");
    if (found.items.len > 0) return row(.warning, try k.clean(ctx, try std.mem.join(a, "; ", found.items)));

    var lacks: std.ArrayList([]const u8) = .empty;
    for (mine) |m| if (!s.keys.has(m.key)) try lacks.append(a, if (m.key.comment.len > 0) m.key.comment else try m.key.fingerprint(a));
    return row(.ok, try k.clean(ctx, try std.fmt.allocPrint(a, "{d}, all in the config{s}{s}{s}", .{
        s.keys.keys.len,
        if (lacks.items.len > 0) "; not here: " else "",
        try std.mem.join(a, ", ", lacks.items),
        if (revoked > 0) try std.fmt.allocPrint(a, "; {d} revoked", .{revoked}) else "",
    })));
}

fn row(status: @FieldType(Check, "status"), detail: []const u8) Check {
    return .{ .name = "", .status = status, .detail = detail };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;
const testkit = @import("../testkit.zig");
const samples = keys.samples;

/// `keys.read_script`'s answer.
fn answer(a: std.mem.Allocator, sshd: []const u8, file: bool, list: ?[]const u8, held: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "sshd {s}\nfile {s}\nlist {s}\nsecond no\n==revoked==\n{s}\n==keys==\n{s}", .{ sshd, if (file) "yes" else "no", if (list != null) "yes" else "no", list orelse "", held });
}

const judge_probe = struct {
    pub const name = "probe";
    pub const summary = "SSH keys row probe";
    var result: agent.Result = undefined;
    pub fn run(ctx: *Context, _: @import("../cli.zig").Args(@This())) !void {
        const ch = try judge(ctx, result, "", "");
        try ctx.out.print("{s}|{s}\n", .{ ch.status.word(), ch.detail });
    }
};

test "the SSH keys row: unlisted, revoked and back, not in force, sshd's file gone" {
    const cli = @import("../cli.zig");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var g: testkit.Gateway = undefined;
    try g.init(&.{});
    defer g.deinit();
    try g.tmp.dir.createDirPath(testing.io, ".ssh");
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".ssh/id_ed25519.pub", .data = samples.one ++ "\n" });
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".ssh/tablet.pub", .data = samples.two ++ " tablet\n" });
    try g.tmp.dir.createDirPath(testing.io, ".artoo");
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".artoo/config.json", .data = "{\"schema_version\":1,\"guests\":{\"extra_ssh_keys\":\"~/.ssh/tablet.pub\"}}\n" });
    const root = cli.group("artoo", "t", &.{cli.leaf(judge_probe)});
    const old = try keys.parseLine(samples.three).?.fingerprint(a);
    const path = keys.revoked_path;
    for ([_]struct { r: agent.Result, want: []const u8 }{
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, "none", false, null, samples.one ++ " a\n" ++ samples.two ++ " b\n") }, .want = "ok|2, all in the config\n" },
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, path, true, samples.three ++ "\n", samples.one ++ "\n") }, .want = "ok|1, all in the config; not here: tablet; 1 revoked\n" },
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, "none", false, null, samples.one ++ "\n" ++ samples.three ++ " old\x1b[31m laptop\nnonsense\n") }, .want = try std.fmt.allocPrint(a, "warning|not in the config: old?[31m laptop ({s}); 1 line in authorized_keys sshd does not accept\n", .{old}) },
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, path, true, samples.three ++ "\n", samples.one ++ "\n" ++ samples.three ++ "\n") }, .want = try std.fmt.allocPrint(a, "warning|revoked but back in authorized_keys, refused by sshd: {s}\n", .{old}) },
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, "none", false, samples.three ++ "\n", samples.one ++ "\n") }, .want = "failed|" ++ path ++ " lists 1 revoked, but sshd does not read it, so the key is accepted again if put back\n" },
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, path, false, null, samples.one ++ "\n") }, .want = "failed|sshd takes revoked keys from " ++ path ++ ", which does not exist, so it refuses every key\n" },
        .{ .r = .{ .code = 1, .err = "no home for the guest user\n", .out = "" }, .want = "failed|no home for the guest user\n" },
        .{ .r = .{ .code = 0, .err = "", .out = "" }, .want = "failed|the keys could not be read (unexpected answer)\n" },
    }) |case| {
        judge_probe.result = case.r;
        try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "probe"));
        try testing.expectEqualStrings(case.want, g.h.stdout());
    }
    // A key file that cannot be read says so instead of naming every key.
    try g.tmp.dir.deleteFile(testing.io, ".ssh/tablet.pub");
    judge_probe.result = .{ .code = 0, .err = "", .out = try answer(a, "none", false, null, samples.one ++ "\n") };
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "probe"));
    try testing.expectEqualStrings("warning|not compared with the config: cannot read guests.extra_ssh_keys (~/.ssh/tablet.pub)\n", g.h.stdout());
}
