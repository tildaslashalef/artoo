//! Backups on Proxmox: the resource pool a `vzdump` job backs up, the
//! backup jobs, the guests no job covers, the backups on a storage, and
//! pool membership. Resource modules never print.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const pve = @import("client.zig");

/// A guest in a pool (VMs and containers; a pool's storages are left out).
pub const Member = struct {
    vmid: u32,
    name: []const u8,
    /// `qemu` or `lxc`.
    type: []const u8,
    template: bool,
};

pub const Pool = struct {
    id: []const u8,
    comment: ?[]const u8,
    members: []const Member,

    pub fn has(p: Pool, vmid: u32) bool {
        for (p.members) |m| if (m.vmid == vmid) return true;
        return false;
    }
};

/// `GET /pools?poolid=P` (`/pools/{poolid}` is deprecated); null when
/// Proxmox has no such pool ("pool 'P' does not exist").
pub fn pool(c: *pve.Client, id: []const u8) !?Pool {
    const ctx = c.ctx;
    const path = try std.fmt.allocPrint(ctx.arena, "/pools?{s}", .{try pve.form(ctx.arena, &.{.{ .name = "poolid", .value = id }})});
    const data = c.get(path) catch |err| switch (err) {
        error.NotFound => {
            ctx.diag = null;
            return null;
        },
        else => |e| return e,
    };
    for (pve.items(data)) |p| {
        if (!std.mem.eql(u8, pve.str(p, "poolid") orelse "", id)) continue;
        var members: std.ArrayList(Member) = .empty;
        for (pve.items(pve.obj(p, "members"))) |m| {
            const t = pve.str(m, "type") orelse continue;
            if (!std.mem.eql(u8, t, "qemu") and !std.mem.eql(u8, t, "lxc")) continue;
            const vmid = pve.uint(m, "vmid") orelse continue;
            if (vmid > std.math.maxInt(u32)) continue;
            try members.append(ctx.arena, .{ .vmid = @intCast(vmid), .name = pve.str(m, "name") orelse "", .type = t, .template = pve.flag(m, "template") });
        }
        std.mem.sort(Member, members.items, {}, struct {
            fn lt(_: void, a: Member, b: Member) bool {
                return a.vmid < b.vmid;
            }
        }.lt);
        return .{ .id = id, .comment = pve.str(p, "comment"), .members = members.items };
    }
    return null;
}

/// Add guests to the pool, or (`remove`) take them out: `PUT /pools`
/// with `vms` (and `delete=1`). Never `allow-move`: a guest in another
/// pool is refused by Proxmox, and by artoo before that.
pub fn setMembers(c: *pve.Client, id: []const u8, vmids: []const u32, remove: bool) !void {
    const a = c.ctx.arena;
    var list: std.ArrayList(u8) = .empty;
    for (vmids, 0..) |v, i| try list.print(a, "{s}{d}", .{ if (i > 0) "," else "", v });
    var params: std.ArrayList(pve.Param) = .empty;
    try params.appendSlice(a, &.{ .{ .name = "poolid", .value = id }, .{ .name = "vms", .value = list.items } });
    if (remove) try params.append(a, .{ .name = "delete", .value = "1" });
    _ = try c.send(.PUT, "/pools", params.items);
}

/// The pool each guest is in, from `/cluster/resources` (a guest is in
/// at most one pool).
pub fn poolOf(c: *pve.Client, vmid: u32) !?[]const u8 {
    for (pve.items(try c.get("/cluster/resources?type=vm"))) |v| {
        if (pve.uint(v, "vmid") != vmid) continue;
        const p = pve.str(v, "pool") orelse return null;
        return if (p.len == 0) null else p;
    }
    return null;
}

/// One scheduled backup job (`/cluster/backup`).
pub const Job = struct {
    id: []const u8,
    enabled: bool,
    /// systemd calendar event, e.g. `02:30` or `sat 03:00`.
    schedule: ?[]const u8,
    storage: ?[]const u8,
    pool: ?[]const u8,
    /// `--all` (minus `exclude`).
    all: bool,
    /// An explicit VMID list.
    vmid: ?[]const u8,
    mode: ?[]const u8,
    /// The job's own retention (`prune-backups`), as `keep-daily=3, …`;
    /// null: the storage's.
    retention: ?[]const u8,
    next_run: ?i64,
    comment: ?[]const u8,
};

pub fn jobs(c: *pve.Client) ![]Job {
    const a = c.ctx.arena;
    var out: std.ArrayList(Job) = .empty;
    for (pve.items(try c.get("/cluster/backup"))) |j| {
        try out.append(a, .{
            .id = pve.str(j, "id") orelse continue,
            .enabled = (pve.int(j, "enabled") orelse 1) != 0,
            .schedule = pve.str(j, "schedule"),
            .storage = pve.str(j, "storage"),
            .pool = pve.str(j, "pool"),
            .all = pve.flag(j, "all"),
            .vmid = pve.str(j, "vmid"),
            .mode = pve.str(j, "mode"),
            .retention = try retention(a, pve.obj(j, "prune-backups")),
            .next_run = pve.int(j, "next-run"),
            .comment = pve.str(j, "comment"),
        });
    }
    return out.items;
}

/// The jobs whose selection is `pool_id`.
pub fn jobsFor(a: Allocator, all: []const Job, pool_id: []const u8) ![]const Job {
    var out: std.ArrayList(Job) = .empty;
    for (all) |j| if (std.mem.eql(u8, j.pool orelse "", pool_id)) try out.append(a, j);
    return out.toOwnedSlice(a);
}

const keep_order = [_][]const u8{ "keep-all", "keep-last", "keep-hourly", "keep-daily", "keep-weekly", "keep-monthly", "keep-yearly" };

/// `prune-backups` as Proxmox returns it (an object; a property string
/// from older versions) → `keep-daily=3, keep-weekly=4`.
pub fn retention(a: Allocator, v: Value) !?[]const u8 {
    switch (v) {
        .string => |s| return if (s.len == 0) null else try std.mem.replaceOwned(u8, a, s, ",", ", "),
        .object => |o| {
            var out: std.ArrayList(u8) = .empty;
            for (keep_order) |key| {
                const x = o.get(key) orelse continue;
                const n = @trunc(pve.numberOf(x) orelse continue);
                // A count Proxmox would never send (NaN, out of range) is skipped.
                if (!(n >= 0 and n < 1e9)) continue;
                try out.print(a, "{s}{s}={d}", .{ if (out.items.len > 0) ", " else "", key, @as(i64, @intFromFloat(n)) });
            }
            return if (out.items.len == 0) null else out.items;
        },
        else => return null,
    }
}

/// A guest no backup job covers (`/cluster/backup-info/not-backed-up`).
pub const Uncovered = struct {
    vmid: u32,
    name: []const u8,
    type: []const u8,
};

pub fn notBackedUp(c: *pve.Client) ![]Uncovered {
    var out: std.ArrayList(Uncovered) = .empty;
    for (pve.items(try c.get("/cluster/backup-info/not-backed-up"))) |g| {
        const vmid = pve.uint(g, "vmid") orelse continue;
        if (vmid > std.math.maxInt(u32)) continue;
        try out.append(c.ctx.arena, .{ .vmid = @intCast(vmid), .name = pve.str(g, "name") orelse "", .type = pve.str(g, "type") orelse "" });
    }
    std.mem.sort(Uncovered, out.items, {}, struct {
        fn lt(_: void, a: Uncovered, b: Uncovered) bool {
            return a.vmid < b.vmid;
        }
    }.lt);
    return out.items;
}

/// One backup on a storage.
pub const Backup = struct {
    volid: []const u8,
    vmid: ?u32,
    /// Unix seconds.
    ctime: ?i64,
    /// Bytes (`size`, or `approximate-size` where the storage cannot tell).
    size: ?u64,
    notes: ?[]const u8,
    protected: bool,
};

/// The backups on `storage` (of `vmid`, when given), newest first.
pub fn backups(c: *pve.Client, storage: []const u8, vmid: ?u32) ![]Backup {
    const a = c.ctx.arena;
    const seg = try escapeSegment(a, storage);
    const path = if (vmid) |v|
        try c.nodePath("/storage/{s}/content?content=backup&vmid={d}", .{ seg, v })
    else
        try c.nodePath("/storage/{s}/content?content=backup", .{seg});
    var out: std.ArrayList(Backup) = .empty;
    for (pve.items(try c.get(path))) |b| {
        const id = pve.uint(b, "vmid");
        try out.append(a, .{
            .volid = pve.str(b, "volid") orelse continue,
            .vmid = if (id) |x| (if (x > std.math.maxInt(u32)) null else @intCast(x)) else null,
            .ctime = pve.int(b, "ctime"),
            .size = pve.uint(b, "size") orelse pve.uint(b, "approximate-size"),
            .notes = pve.str(b, "notes"),
            .protected = pve.flag(b, "protected"),
        });
    }
    std.mem.sort(Backup, out.items, {}, struct {
        fn lt(_: void, x: Backup, y: Backup) bool {
            const vx = x.vmid orelse 0;
            const vy = y.vmid orelse 0;
            if (vx != vy) return vx < vy;
            return (x.ctime orelse 0) > (y.ctime orelse 0);
        }
    }.lt);
    return out.items;
}

fn escapeSegment(a: Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (s) |ch| {
        if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.' or ch == '~') {
            try out.append(a, ch);
        } else try out.print(a, "%{X:0>2}", .{ch});
    }
    return out.items;
}

/// The token's privileges on `path` (`GET /access/permissions?path=…`):
/// true when `priv` is among them. Each maps to its propagate flag, so
/// a privilege held but not propagated is 0 or false: held all the same.
pub fn hasPrivilege(c: *pve.Client, path: []const u8, priv: []const u8) !bool {
    const a = c.ctx.arena;
    const data = try c.get(try std.fmt.allocPrint(a, "/access/permissions?{s}", .{try pve.form(a, &.{.{ .name = "path", .value = path }})}));
    if (data != .object) return false;
    const privs = data.object.get(path) orelse return false;
    if (privs != .object) return false;
    return privs.object.get(priv) != null;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "retention: object and property string" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const o = try std.json.parseFromSliceLeaky(Value, a, "{\"keep-weekly\":\"4\",\"keep-daily\":3}", .{});
    try testing.expectEqualStrings("keep-daily=3, keep-weekly=4", (try retention(a, o)).?);
    try testing.expectEqualStrings("keep-daily=3, keep-weekly=4", (try retention(a, .{ .string = "keep-daily=3,keep-weekly=4" })).?);
    try testing.expect(try retention(a, .null) == null);
}

test "jobsFor selects by pool" {
    const all = [_]Job{
        .{ .id = "a", .enabled = true, .schedule = null, .storage = null, .pool = "backup", .all = false, .vmid = null, .mode = null, .retention = null, .next_run = null, .comment = null },
        .{ .id = "b", .enabled = true, .schedule = null, .storage = null, .pool = null, .all = true, .vmid = null, .mode = null, .retention = null, .next_run = null, .comment = null },
    };
    const got = try jobsFor(testing.allocator, &all, "backup");
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqualStrings("a", got[0].id);
}
