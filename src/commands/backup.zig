//! `artoo backup status | ls [VM] | add VM… | rm VM…`: the guests a
//! pool-based `vzdump` job backs up. `backup.pool` names the Proxmox
//! resource pool; the jobs whose selection is that pool are found at run
//! time. artoo never creates or changes a job: it shows them, lists the
//! backups on their storages, and adds and removes pool members. Also the
//! shared reads behind the backup parts of `vm ls`, `vm show`,
//! `vm verify`, `status` and `doctor --connect`.

const std = @import("std");
const app = @import("../app.zig");
const cli = @import("../cli.zig");
const exec = @import("../exec.zig");
const ui = @import("../ui.zig");
const pve = @import("../pve/client.zig");
const vms = @import("../pve/vm.zig");
const bk = @import("../pve/backup.zig");
const k = @import("node.zig");
const task = @import("task.zig");
const template = @import("template.zig");

const Context = app.Context;

/// Marks a guest left out of the backup pool on purpose (`vm new
/// --no-backup`): nothing warns that it is not backed up.
pub const no_backup_tag = "no-backup";

/// The tag `vm new` gives every guest it makes.
const artoo_tag = "artoo";

/// A run spans at most a few hours: a member whose newest backup is older
/// than the pool's newest by more than this missed a run.
const behind_after_s: i64 = 12 * 3600;

/// `backup.pool`, or null when unset.
pub fn configured(ctx: *Context) !?[]const u8 {
    const p = (try ctx.config()).backup.pool;
    return if (p.len == 0) null else p;
}

/// `backup.pool`, or a usage error saying how to set it.
pub fn required(ctx: *Context) ![]const u8 {
    return (try configured(ctx)) orelse ctx.fail(error.Usage, "backup.pool is not set: 'artoo config set backup.pool POOL', with POOL the Proxmox pool your vzdump job backs up", .{});
}

/// The guest was left out on purpose (tag no-backup).
pub fn leftOut(tags: []const u8) bool {
    return template.taggedWith(tags, no_backup_tag);
}

/// The roles whose guests are rebuilt from their setup, never backed
/// up: the edge and the watchdog.
pub const rebuilt_roles = [_][]const u8{ "edge", "watch" };

/// `role` (as `vm new --role` takes it) is rebuilt, not backed up.
pub fn rebuiltRole(role: []const u8) bool {
    for (rebuilt_roles) |r| if (std.mem.eql(u8, r, role)) return true;
    return false;
}

/// The guest's role tag names a rebuilt role.
fn rebuilt(tags: []const u8) bool {
    inline for (rebuilt_roles) |r| if (template.taggedWith(tags, "role-" ++ r)) return true;
    return false;
}

/// A guest artoo expects in the pool: an artoo guest, not a template,
/// not a rebuilt role, not left out on purpose.
pub fn expected(v: vms.Vm) bool {
    return !v.template and template.taggedWith(v.tags, artoo_tag) and !leftOut(v.tags) and !rebuilt(v.tags);
}

/// Why a guest outside the pool is not expected there ("" when it is).
fn notExpectedWhy(v: vms.Vm) []const u8 {
    if (v.template) return "template";
    if (leftOut(v.tags)) return "tag " ++ no_backup_tag;
    if (template.taggedWith(v.tags, "role-edge")) return "role-edge: rebuilt, not backed up";
    if (template.taggedWith(v.tags, "role-watch")) return "role-watch: rebuilt, not backed up";
    if (!template.taggedWith(v.tags, artoo_tag)) return "not made by artoo";
    return "";
}

/// The pool, or a refusal naming it.
pub fn readPool(c: *pve.Client, id: []const u8) !bk.Pool {
    return (try bk.pool(c, id)) orelse c.ctx.fail(error.NotFound, "no pool '{s}' on Proxmox (backup.pool): create it ('pveum pool add {s}') or change backup.pool", .{ id, id });
}

fn label(ctx: *Context, name: []const u8, vmid: u32) ![]const u8 {
    return if (name.len > 0) k.clean(ctx, name) else std.fmt.allocPrint(ctx.arena, "{d}", .{vmid});
}

/// `nightly: 02:30 to nas-backup`.
fn jobLine(ctx: *Context, j: bk.Job) ![]const u8 {
    return std.fmt.allocPrint(ctx.arena, "{s}: {s} to {s}{s}", .{
        try k.clean(ctx, j.id),
        if (j.schedule) |s| try k.clean(ctx, s) else "no schedule",
        if (j.storage) |s| try k.clean(ctx, s) else "--",
        if (j.enabled) "" else " (disabled)",
    });
}

// ---------------------------------------------------------------- report

pub const State = enum {
    ok,
    /// No backup on the jobs' storages.
    none,
    /// Its newest backup is older than the pool's newest by over 12 h.
    behind,
    /// A storage could not be read.
    unknown,
};

pub const MemberRow = struct {
    vmid: u32,
    name: []const u8,
    template: bool,
    /// Backups on the jobs' storages; null when one could not be read
    /// and none was found on the others.
    backups: ?usize,
    /// The newest one: Unix seconds, bytes.
    newest: ?i64,
    size: ?u64,
    state: State,
};

/// A guest no backup job covers.
pub const Missing = struct {
    vmid: u32,
    name: []const u8,
    /// An artoo guest that should be backed up (a warning); else a
    /// template, a guest artoo did not make, or one tagged no-backup.
    expected: bool,
    reason: []const u8 = "",
};

pub const Report = struct {
    pool: []const u8,
    comment: ?[]const u8,
    /// The jobs whose selection is the pool.
    jobs: []const bk.Job,
    members: []const MemberRow,
    not_backed_up: []const Missing,
    /// The newest `vzdump` task on the node (any job or a run by hand).
    last_run: ?task.Task,
    /// Storages that could not be read, with why.
    unread: []const []const u8,
    /// The newest backup of any member.
    latest: ?i64,

    /// Things to look at: no job, a disabled job, a failed last run,
    /// members without a recent backup, guests nobody backs up.
    pub fn warnings(r: Report) usize {
        var n: usize = @intFromBool(r.jobs.len == 0) + r.unread.len;
        for (r.jobs) |j| n += @intFromBool(!j.enabled);
        if (r.last_run) |t| n += @intFromBool(t.state() == .failed);
        for (r.members) |m| n += @intFromBool(m.state == .none or m.state == .behind);
        for (r.not_backed_up) |g| n += @intFromBool(g.expected);
        return n;
    }
};

pub fn read(c: *pve.Client, pool_id: []const u8) !Report {
    const ctx = c.ctx;
    const a = ctx.arena;
    const p = try readPool(c, pool_id);
    const jobs = try bk.jobsFor(a, try bk.jobs(c), pool_id);
    const all = try vms.list(c);

    // The backups on each job's storage, once per storage.
    var found: std.ArrayList(bk.Backup) = .empty;
    var unread: std.ArrayList([]const u8) = .empty;
    var seen: std.ArrayList([]const u8) = .empty;
    for (jobs) |j| {
        const s = j.storage orelse continue;
        for (seen.items) |x| {
            if (std.mem.eql(u8, x, s)) break;
        } else {
            try seen.append(a, s);
            const list = bk.backups(c, s, null) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => {
                    try unread.append(a, try std.fmt.allocPrint(a, "storage {s}: {s}", .{ try k.clean(ctx, s), try k.clean(ctx, ctx.diag orelse @errorName(err)) }));
                    ctx.diag = null;
                    continue;
                },
            };
            try found.appendSlice(a, list);
        }
    }

    var rows: std.ArrayList(MemberRow) = .empty;
    var latest: ?i64 = null;
    for (p.members) |m| {
        var row: MemberRow = .{ .vmid = m.vmid, .name = m.name, .template = m.template, .backups = 0, .newest = null, .size = null, .state = .ok };
        if (row.name.len == 0) for (all) |v| if (v.vmid == m.vmid) {
            row.name = v.name;
        };
        for (found.items) |b| if (b.vmid == m.vmid) {
            row.backups.? += 1;
            if (row.newest == null or (b.ctime orelse 0) > row.newest.?) {
                row.newest = b.ctime;
                row.size = b.size;
            }
        };
        if (row.newest) |t| latest = if (latest) |l| @max(l, t) else t;
        try rows.append(a, row);
    }
    for (rows.items) |*row| {
        if (row.backups.? == 0) {
            row.state = if (unread.items.len > 0) .unknown else .none;
            if (unread.items.len > 0) row.backups = null;
        } else if (latest != null and row.newest != null and latest.? -| row.newest.? > behind_after_s) row.state = .behind;
    }

    var missing: std.ArrayList(Missing) = .empty;
    for (try bk.notBackedUp(c)) |g| {
        const v: ?vms.Vm = for (all) |x| {
            if (x.vmid == g.vmid) break x;
        } else null;
        var row: Missing = .{ .vmid = g.vmid, .name = if (g.name.len > 0) g.name else if (v) |x| x.name else "", .expected = false };
        if (v) |x| {
            row.expected = expected(x);
            row.reason = notExpectedWhy(x);
        } else row.reason = if (g.type.len > 0) try k.clean(ctx, g.type) else "";
        try missing.append(a, row);
    }

    const runs = try task.listType(c, 1, "vzdump");
    return .{
        .pool = pool_id,
        .comment = p.comment,
        .jobs = jobs,
        .members = rows.items,
        .not_backed_up = missing.items,
        .last_run = if (runs.len > 0) runs[0] else null,
        .unread = unread.items,
        .latest = latest,
    };
}

/// One guest's backups: what `vm show` and `vm verify` say about it.
pub const GuestBackup = struct {
    pool: []const u8,
    member: bool,
    /// Tagged no-backup.
    left_out: bool,
    /// The jobs whose selection is the pool, by ID.
    jobs: []const []const u8,
    /// The first job's schedule.
    schedule: ?[]const u8,
    backups: ?usize,
    newest: ?i64,
};

pub fn forGuest(c: *pve.Client, pool_id: []const u8, v: vms.Vm) !GuestBackup {
    const a = c.ctx.arena;
    const p = try readPool(c, pool_id);
    const jobs = try bk.jobsFor(a, try bk.jobs(c), pool_id);
    var ids: std.ArrayList([]const u8) = .empty;
    var out: GuestBackup = .{ .pool = pool_id, .member = p.has(v.vmid), .left_out = leftOut(v.tags), .jobs = &.{}, .schedule = null, .backups = null, .newest = null };
    var seen: std.ArrayList([]const u8) = .empty;
    for (jobs) |j| {
        try ids.append(a, j.id);
        if (out.schedule == null) out.schedule = j.schedule;
        const s = j.storage orelse continue;
        for (seen.items) |x| {
            if (std.mem.eql(u8, x, s)) break;
        } else {
            try seen.append(a, s);
            for (try bk.backups(c, s, v.vmid)) |b| {
                if (b.vmid != v.vmid) continue;
                out.backups = (out.backups orelse 0) + 1;
                if (out.newest == null or (b.ctime orelse 0) > out.newest.?) out.newest = b.ctime;
            }
            if (out.backups == null) out.backups = 0;
        }
    }
    out.jobs = ids.items;
    return out;
}

/// `vm show`'s Backup line.
pub fn showText(ctx: *Context, g: GuestBackup) !ui.blocks.Field {
    const a = ctx.arena;
    const pool_name = try k.clean(ctx, g.pool);
    if (!g.member) return if (g.left_out)
        .{ .key = "Backup", .value = try std.fmt.allocPrint(a, "not backed up: left out of pool {s} (tag {s})", .{ pool_name, no_backup_tag }), .role = .muted }
    else
        .{ .key = "Backup", .value = try std.fmt.allocPrint(a, "NOT backed up: not in pool {s}", .{pool_name}), .role = .warn };
    if (g.jobs.len == 0) return .{ .key = "Backup", .value = try std.fmt.allocPrint(a, "pool {s}, but no backup job selects it", .{pool_name}), .role = .warn };
    const last = if (g.newest) |t|
        try std.fmt.allocPrint(a, "last {f}, {d} kept", .{ ui.values.relative(ctx.ui.now, t), g.backups orelse 0 })
    else
        "no backup yet";
    return .{ .key = "Backup", .value = try std.fmt.allocPrint(a, "pool {s}, job {s} at {s}; {s}", .{
        pool_name, try k.clean(ctx, g.jobs[0]), if (g.schedule) |s| try k.clean(ctx, s) else "no schedule", last,
    }), .role = if (g.newest == null) .warn else .text };
}

pub const Verdict = struct { status: ui.style.Status, detail: []const u8 };

/// `vm verify`'s backup check; null when backup.pool is not set.
pub fn verifyCheck(ctx: *Context, c: *pve.Client, v: vms.Vm) !?Verdict {
    const pool_id = (try configured(ctx)) orelse return null;
    const a = ctx.arena;
    // An unreadable pool or backup storage is the backups' trouble, not
    // the guest's: a warning, never a failed check.
    const g = forGuest(c, pool_id, v) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |e| return e,
        else => {
            const why = try std.fmt.allocPrint(a, "not read: {s}", .{try k.clean(ctx, ctx.diag orelse @errorName(err))});
            ctx.diag = null;
            return .{ .status = .warning, .detail = why };
        },
    };
    const name = try label(ctx, v.name, v.vmid);
    if (!g.member) return if (!expected(v))
        .{ .status = .not_checked, .detail = notExpectedWhy(v) }
    else
        .{ .status = .warning, .detail = try std.fmt.allocPrint(a, "not in pool {s}, not backed up — 'artoo backup add {s}'", .{ try k.clean(ctx, pool_id), name }) };
    if (g.jobs.len == 0) return .{ .status = .warning, .detail = try std.fmt.allocPrint(a, "in pool {s}, but no backup job selects it", .{try k.clean(ctx, pool_id)}) };
    if (g.newest) |t| return .{ .status = .ok, .detail = try std.fmt.allocPrint(a, "pool {s}, last backup {f}", .{ try k.clean(ctx, pool_id), ui.values.relative(ctx.ui.now, t) }) };
    return .{ .status = .ok, .detail = try std.fmt.allocPrint(a, "pool {s}, no backup yet", .{try k.clean(ctx, pool_id)}) };
}

// ---------------------------------------------------------------- status

fn stateCell(ctx: *Context, m: MemberRow) !ui.table.Cell {
    return switch (m.state) {
        .ok => k.statusCell(ctx, .ok, "ok"),
        .none => k.statusCell(ctx, .warning, "no backup yet"),
        .behind => k.statusCell(ctx, .warning, "missed the last run"),
        .unknown => k.statusCell(ctx, .unknown, "not read"),
    };
}

fn lastRunText(ctx: *Context, t: task.Task) ![]const u8 {
    const a = ctx.arena;
    const st = t.state();
    const word: []const u8 = switch (st) {
        .running => "running",
        .ok => "ok",
        .warning => try k.clean(ctx, t.exitstatus.?),
        else => try std.fmt.allocPrint(a, "failed: {s}", .{try k.clean(ctx, t.exitstatus orelse "")}),
    };
    return std.fmt.allocPrint(a, "{s} {f}, {s} ({s})", .{ if (st == .running) "started" else "ran", ui.values.relative(ctx.ui.now, t.start), word, try k.clean(ctx, t.handle) });
}

fn warnLine(ctx: *Context, indent: []const u8, text: []const u8) !void {
    const u = &ctx.ui;
    try ctx.out.print("{s}{s}{s} {s}{s}\n", .{ indent, u.palette.on(.warn), u.glyphs.warn, text, u.palette.off(.warn) });
}

fn mutedLine(ctx: *Context, indent: []const u8, text: []const u8) !void {
    try ctx.out.print("{s}{s}{s}{s}\n", .{ indent, ctx.ui.palette.on(.muted), text, ctx.ui.palette.off(.muted) });
}

/// `naboo (210), hoth (211)`.
fn guestList(ctx: *Context, gs: []const Missing, want_expected: bool) ![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    for (gs) |g| if (g.expected == want_expected) {
        const why = if (g.reason.len > 0) try std.fmt.allocPrint(ctx.arena, ", {s}", .{g.reason}) else "";
        try parts.append(ctx.arena, try std.fmt.allocPrint(ctx.arena, "{s} ({d}{s})", .{ try label(ctx, g.name, g.vmid), g.vmid, why }));
    };
    return std.mem.join(ctx.arena, ", ", parts.items);
}

fn countExpected(gs: []const Missing, want: bool) usize {
    var n: usize = 0;
    for (gs) |g| n += @intFromBool(g.expected == want);
    return n;
}

/// `status`'s Backups section, under its title.
pub fn renderSummary(ctx: *Context, r: Report) !void {
    const a = ctx.arena;
    if (r.jobs.len == 0) try warnLine(ctx, "  ", try std.fmt.allocPrint(a, "no backup job selects pool {s}: its guests are not backed up", .{try k.clean(ctx, r.pool)}));
    for (r.jobs) |j| {
        const line = try std.fmt.allocPrint(a, "job {s}{s}", .{ try jobLine(ctx, j), if (j.next_run) |t| try std.fmt.allocPrint(a, ", next {f}", .{ui.values.relative(ctx.ui.now, t)}) else "" });
        if (j.enabled) try ctx.out.print("  {s}\n", .{line}) else try warnLine(ctx, "  ", line);
    }
    if (r.last_run) |t| {
        const text = try std.fmt.allocPrint(a, "last vzdump {s}", .{try lastRunText(ctx, t)});
        if (t.state() == .failed) try warnLine(ctx, "  ", text) else try ctx.out.print("  {s}\n", .{text});
    } else try mutedLine(ctx, "  ", "no vzdump run yet");
    var none: std.ArrayList([]const u8) = .empty;
    var behind: std.ArrayList([]const u8) = .empty;
    var ok: usize = 0;
    for (r.members) |m| switch (m.state) {
        .ok => ok += 1,
        .none => try none.append(a, try label(ctx, m.name, m.vmid)),
        .behind => try behind.append(a, try std.fmt.allocPrint(a, "{s} ({f})", .{ try label(ctx, m.name, m.vmid), ui.values.relative(ctx.ui.now, m.newest) })),
        .unknown => {},
    };
    try ctx.out.print("  {f} in the pool, {d} up to date{s}\n", .{
        ui.values.count(r.members.len, "guest"), ok, if (r.latest) |t| try std.fmt.allocPrint(a, ", newest {f}", .{ui.values.relative(ctx.ui.now, t)}) else "",
    });
    if (none.items.len > 0) try warnLine(ctx, "  ", try std.fmt.allocPrint(a, "no backup yet: {s}", .{try std.mem.join(a, ", ", none.items)}));
    if (behind.items.len > 0) try warnLine(ctx, "  ", try std.fmt.allocPrint(a, "missed the last run: {s}", .{try std.mem.join(a, ", ", behind.items)}));
    for (r.unread) |u| try warnLine(ctx, "  ", try std.fmt.allocPrint(a, "not read: {s}", .{u}));
    if (countExpected(r.not_backed_up, true) > 0)
        try warnLine(ctx, "  ", try std.fmt.allocPrint(a, "not backed up: {s} — 'artoo backup add VM'", .{try guestList(ctx, r.not_backed_up, true)}));
}

pub const status = struct {
    pub const name = "status";
    pub const summary = "Show the backup job, its last run and the guests it backs up";
    pub const details =
        \\Read-only. backup.pool names the Proxmox pool a vzdump job backs up;
        \\this shows the jobs whose selection is that pool (schedule, storage,
        \\retention, next run), the newest vzdump run on the node, and each
        \\guest in the pool with its newest backup on the jobs' storages.
        \\
        \\Warnings, which do not change the exit code:
        \\  - no job selects the pool, or one is disabled
        \\  - the last vzdump run failed
        \\  - a guest in the pool has no backup yet, or its newest is over
        \\    12 hours older than the pool's newest (it missed a run)
        \\  - an artoo guest no job backs up ('artoo backup add VM'); a guest
        \\    tagged no-backup ('vm new --no-backup'), a template or a guest
        \\    artoo did not make is listed, not warned about
    ;
    pub const examples = [_][]const u8{ "artoo backup status", "artoo backup status -o json" };

    pub fn run(ctx: *Context, _: cli.Args(@This())) !void {
        const pool_id = try required(ctx);
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const r = try read(&c, pool_id);
        if (ctx.json()) return ui.json.envelope(ctx.out, .pve, r, .{ .collected_at = ctx.ui.now, .node = c.node, .warnings = r.warnings() });
        try k.header(ctx, &c);
        const a = ctx.arena;
        var sections: std.ArrayList(ui.blocks.Section) = .empty;
        var pool_fields: std.ArrayList(ui.blocks.Field) = .empty;
        if (r.comment) |cm| try pool_fields.append(a, .{ .key = "Comment", .value = try k.clean(ctx, cm), .role = .muted });
        try pool_fields.append(a, .{ .key = "Guests", .value = try std.fmt.allocPrint(a, "{d}", .{r.members.len}) });
        try pool_fields.append(a, if (r.last_run) |t| .{ .key = "Last vzdump", .value = try lastRunText(ctx, t), .role = if (t.state() == .failed) .fail else .text } else .{ .key = "Last vzdump", .value = "none yet", .role = .muted });
        try sections.append(a, .{ .title = try std.fmt.allocPrint(a, "Pool {s}", .{try k.clean(ctx, pool_id)}), .fields = pool_fields.items });
        for (r.jobs) |j| {
            var f: std.ArrayList(ui.blocks.Field) = .empty;
            try f.appendSlice(a, &.{
                .{ .key = "Schedule", .value = if (j.schedule) |s| try k.clean(ctx, s) else "--" },
                .{ .key = "Storage", .value = if (j.storage) |s| try k.clean(ctx, s) else "--" },
                .{ .key = "Retention", .value = if (j.retention) |s| try k.clean(ctx, s) else "the storage's" },
            });
            if (j.mode) |m| try f.append(a, .{ .key = "Mode", .value = try k.clean(ctx, m) });
            try f.append(a, .{ .key = "Next run", .value = if (j.next_run) |t| try std.fmt.allocPrint(a, "{f} ({f})", .{ ui.values.relative(ctx.ui.now, t), ui.values.absolute(t, &ctx.ui.zone) }) else "--" });
            if (!j.enabled) try f.append(a, .{ .key = "Enabled", .value = "no: the job does not run", .role = .warn });
            if (j.comment) |cm| try f.append(a, .{ .key = "Comment", .value = try k.clean(ctx, cm), .role = .muted });
            try sections.append(a, .{ .title = try std.fmt.allocPrint(a, "Job {s}", .{try k.clean(ctx, j.id)}), .fields = f.items });
        }
        try ui.blocks.detail(ctx.out, &ctx.ui, sections.items);
        if (r.jobs.len == 0) {
            try ctx.out.writeAll("\n");
            try warnLine(ctx, "", try std.fmt.allocPrint(a, "No backup job selects pool {s}: its guests are not backed up.", .{try k.clean(ctx, pool_id)}));
        }
        try ctx.out.writeAll("\n");
        if (r.members.len == 0) {
            try mutedLine(ctx, "", "No guest is in the pool.");
        } else {
            const rows = try a.alloc([]const ui.table.Cell, r.members.len);
            for (r.members, rows) |m, *row| {
                const cells = try a.alloc(ui.table.Cell, 6);
                cells[0] = .{ .text = try label(ctx, m.name, m.vmid) };
                cells[1] = .{ .text = try std.fmt.allocPrint(a, "{d}", .{m.vmid}) };
                cells[2] = .{ .text = if (m.newest) |t| try k.fmt(ctx, ui.values.relative(ctx.ui.now, t)) else "--" };
                cells[3] = .{ .text = try k.fmt(ctx, ui.values.bytes(m.size)) };
                cells[4] = .{ .text = if (m.backups) |n| try std.fmt.allocPrint(a, "{d}", .{n}) else "--" };
                cells[5] = try stateCell(ctx, m);
                row.* = cells;
            }
            try ui.table.render(ctx.out, &ctx.ui, a, &.{
                .{ .title = "GUEST", .truncate = false },
                .{ .title = "VMID", .alignment = .right, .truncate = false },
                .{ .title = "LAST BACKUP", .alignment = .right },
                .{ .title = "SIZE", .alignment = .right, .drop = 1 },
                .{ .title = "KEPT", .alignment = .right, .drop = 2 },
                .{ .title = "STATUS" },
            }, rows);
        }
        for (r.unread) |u| try warnLine(ctx, "", try std.fmt.allocPrint(a, "Not read: {s}", .{u}));
        if (countExpected(r.not_backed_up, true) > 0)
            try warnLine(ctx, "", try std.fmt.allocPrint(a, "Not backed up by any job: {s} — 'artoo backup add VM'", .{try guestList(ctx, r.not_backed_up, true)}));
        if (countExpected(r.not_backed_up, false) > 0)
            try mutedLine(ctx, "", try std.fmt.allocPrint(a, "Also outside every job: {s}", .{try guestList(ctx, r.not_backed_up, false)}));
    }
};

// ---------------------------------------------------------------- ls

pub const ls = struct {
    pub const name = "ls";
    pub const summary = "List the backups on the backup job's storage";
    pub const details =
        \\Read-only. Lists the backups on the storages of the jobs that back up
        \\backup.pool, newest first per guest: guest, VMID, when it was made,
        \\its size and its notes. VM narrows the list to one guest; a VMID is
        \\accepted for a guest that no longer exists.
        \\
        \\Restoring stays in Proxmox (the UI, or qmrestore on the host).
    ;
    pub const positionals = [_]cli.Positional{.{ .name = "VM", .complete = .vm, .help = "Only this guest (VMID or name)", .required = false }};
    pub const examples = [_][]const u8{ "artoo backup ls", "artoo backup ls naboo", "artoo backup ls 207 -o json" };

    pub const Row = struct {
        storage: []const u8,
        vmid: ?u32,
        guest: []const u8,
        volid: []const u8,
        ctime: ?i64,
        size: ?u64,
        notes: ?[]const u8,
        protected: bool,
    };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const pool_id = try required(ctx);
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const a = ctx.arena;
        _ = try readPool(&c, pool_id);
        const all = try vms.list(&c);
        const want: ?u32 = if (args.optPos("VM")) |w| blk: {
            switch (try vms.find(all, a, w)) {
                .vm => |v| break :blk v.vmid,
                else => {},
            }
            // A guest that is gone may still have backups.
            if (std.fmt.parseInt(u32, w, 10)) |id| break :blk id else |_| {}
            break :blk (try vms.resolve(&c, w)).vmid;
        } else null;
        const jobs = try bk.jobsFor(a, try bk.jobs(&c), pool_id);
        if (jobs.len == 0) return ctx.fail(error.NotFound, "no backup job selects pool {s}; nothing to list", .{pool_id});
        var rows: std.ArrayList(Row) = .empty;
        var storages: std.ArrayList([]const u8) = .empty;
        for (jobs) |j| {
            const s = j.storage orelse continue;
            for (storages.items) |x| {
                if (std.mem.eql(u8, x, s)) break;
            } else {
                try storages.append(a, s);
                for (try bk.backups(&c, s, want)) |b| {
                    if (want != null and b.vmid != want) continue;
                    const guest = if (b.vmid) |id| for (all) |v| {
                        if (v.vmid == id) break v.name;
                    } else "" else "";
                    try rows.append(a, .{ .storage = s, .vmid = b.vmid, .guest = guest, .volid = b.volid, .ctime = b.ctime, .size = b.size, .notes = b.notes, .protected = b.protected });
                }
            }
        }
        if (ctx.json()) return ui.json.envelope(ctx.out, .pve, rows.items, .{ .collected_at = ctx.ui.now, .node = c.node, .pool = pool_id, .storages = storages.items });
        try k.header(ctx, &c);
        if (rows.items.len == 0) {
            try mutedLine(ctx, "", try std.fmt.allocPrint(a, "No backups on {s}.", .{try k.clean(ctx, try std.mem.join(a, ", ", storages.items))}));
            return;
        }
        const cells_all = try a.alloc([]const ui.table.Cell, rows.items.len);
        for (rows.items, cells_all) |r, *row| {
            const cells = try a.alloc(ui.table.Cell, 7);
            cells[0] = if (r.guest.len > 0) .{ .text = try k.clean(ctx, r.guest) } else .{ .text = "--", .role = .muted };
            cells[1] = .{ .text = if (r.vmid) |v| try std.fmt.allocPrint(a, "{d}", .{v}) else "--" };
            cells[2] = .{ .text = try k.fmt(ctx, ui.values.absolute(r.ctime, &ctx.ui.zone)) };
            cells[3] = .{ .text = try k.fmt(ctx, ui.values.relative(ctx.ui.now, r.ctime)) };
            cells[4] = .{ .text = try k.fmt(ctx, ui.values.bytes(r.size)) };
            const notes = if (r.notes) |n| try k.clean(ctx, n) else "";
            cells[5] = .{ .text = if (r.protected) (if (notes.len > 0) try std.fmt.allocPrint(a, "{s} (protected)", .{notes}) else "(protected)") else if (notes.len > 0) notes else "--", .role = if (notes.len == 0 and !r.protected) .muted else .text };
            cells[6] = .{ .text = try k.clean(ctx, r.storage) };
            row.* = cells;
        }
        try ui.table.render(ctx.out, &ctx.ui, a, &.{
            .{ .title = "GUEST", .truncate = false },
            .{ .title = "VMID", .alignment = .right, .truncate = false },
            .{ .title = "CREATED", .drop = 2 },
            .{ .title = "AGE", .alignment = .right },
            .{ .title = "SIZE", .alignment = .right },
            .{ .title = "NOTES", .drop = 1 },
            .{ .title = "STORAGE", .drop = 3 },
        }, cells_all);
    }
};

// ---------------------------------------------------------------- add, rm

const Pick = struct { vmid: u32, label: []const u8 };

const MemberOp = struct {
    c: *pve.Client,
    words: []const []const u8,
    remove: bool,
    risk: ui.blocks.Risk = .normal,
    api: ui.json.Target = .pve,
    target: []const u8 = "",
    pool_id: []const u8 = "",
    pool: bk.Pool = undefined,
    jobs: []const bk.Job = &.{},
    picks: []const Pick = &.{},
    /// The picks whose membership changes.
    change: []const Pick = &.{},
    state: []const u8 = "",

    pub fn read(op: *MemberOp, ctx: *Context) !void {
        const c = op.c;
        const a = ctx.arena;
        op.pool_id = try required(ctx);
        op.pool = try readPool(c, op.pool_id);
        op.jobs = try bk.jobsFor(a, try bk.jobs(c), op.pool_id);
        const all = try vms.list(c);
        var picks: std.ArrayList(Pick) = .empty;
        for (op.words) |w| {
            const p: Pick = switch (try vms.find(all, a, w)) {
                .vm => |v| .{ .vmid = v.vmid, .label = try label(ctx, v.name, v.vmid) },
                else => try op.orphan(ctx, w) orelse blk: {
                    const v = try vms.resolve(c, w);
                    break :blk .{ .vmid = v.vmid, .label = try label(ctx, v.name, v.vmid) };
                },
            };
            for (picks.items) |x| {
                if (x.vmid == p.vmid) break;
            } else try picks.append(a, p);
        }
        op.picks = picks.items;
        var change: std.ArrayList(Pick) = .empty;
        for (op.picks) |p| if (op.pool.has(p.vmid) == op.remove) try change.append(a, p);
        op.change = change.items;
        if (!op.remove) {
            // Proxmox keeps a guest in one pool; artoo never moves one.
            for (pve.items(try c.get("/cluster/resources?type=vm"))) |r| {
                const other = pve.str(r, "pool") orelse continue;
                if (other.len == 0 or std.mem.eql(u8, other, op.pool_id)) continue;
                const id = pve.uint(r, "vmid") orelse continue;
                for (op.change) |p| if (p.vmid == id)
                    return ctx.fail(error.Refused, "{s} is in pool {s}; Proxmox keeps a guest in one pool: take it out of {s} first (Proxmox UI)", .{ p.label, try k.clean(ctx, other), try k.clean(ctx, other) });
            }
        }
        var labels: std.ArrayList([]const u8) = .empty;
        for (op.picks) |p| try labels.append(a, p.label);
        op.target = try std.mem.join(a, ",", labels.items);
        var st: std.ArrayList(u8) = .empty;
        for (op.pool.members) |m| try st.print(a, "{d},", .{m.vmid});
        op.state = st.items;
    }

    /// `rm` of a VMID still in the pool after its guest was destroyed.
    fn orphan(op: *MemberOp, ctx: *Context, word: []const u8) !?Pick {
        if (!op.remove) return null;
        const id = std.fmt.parseInt(u32, word, 10) catch return null;
        if (!op.pool.has(id)) return null;
        return .{ .vmid = id, .label = try std.fmt.allocPrint(ctx.arena, "{d}", .{id}) };
    }

    pub fn plan(op: *MemberOp, ctx: *Context) !?exec.Plan {
        if (op.change.len == 0) return null;
        const a = ctx.arena;
        const pool_name = try k.clean(ctx, op.pool_id);
        const member = try std.fmt.allocPrint(a, "in pool {s}", .{pool_name});
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        for (op.change) |p| try changes.append(a, .{
            .field = try std.fmt.allocPrint(a, "{s} ({d})", .{ p.label, p.vmid }),
            .from = if (op.remove) member else null,
            .to = if (op.remove) null else member,
        });
        var notes: std.ArrayList([]const u8) = .empty;
        for (op.picks) |p| if (op.pool.has(p.vmid) != op.remove) {
            try notes.append(a, try std.fmt.allocPrint(a, "{s} is {s} in pool {s}; left as it is.", .{ p.label, if (op.remove) "not" else "already", pool_name }));
        };
        var jobs_text: std.ArrayList([]const u8) = .empty;
        for (op.jobs) |j| try jobs_text.append(a, try jobLine(ctx, j));
        const jobs_joined = try std.mem.join(a, "; ", jobs_text.items);
        if (op.jobs.len == 0) try notes.append(a, try std.fmt.allocPrint(a, "No backup job selects pool {s}: its guests are not backed up until one does.", .{pool_name}));
        var words: std.ArrayList([]const u8) = .empty;
        for (op.change) |p| try words.append(a, p.label);
        const names = try std.mem.join(a, " ", words.items);
        const impact: []const u8 = if (op.remove)
            (if (op.jobs.len > 0)
                try std.fmt.allocPrint(a, "No longer backed up (job {s}); existing backups stay on the storage until its retention prunes them", .{jobs_joined})
            else
                "Taken out of the pool; existing backups stay on the storage until its retention prunes them")
        else if (op.jobs.len > 0)
            try std.fmt.allocPrint(a, "Backed up from the next run of job {s}", .{jobs_joined})
        else
            "Members of the pool; no job backs them up yet";
        return .{
            .action = try std.fmt.allocPrint(a, "{s} {s} {s} backup pool {s}", .{ if (op.remove) "Take" else "Add", names, if (op.remove) "out of" else "to", pool_name }),
            .risk = op.risk,
            .target = try k.nodeTarget(ctx, op.c),
            .changes = changes.items,
            .impact = try a.dupe([]const u8, &.{impact}),
            .notes = notes.items,
            .recovery = try std.fmt.allocPrint(a, "artoo backup {s} {s}", .{ if (op.remove) "add" else "rm", names }),
        };
    }

    pub fn fingerprint(op: *MemberOp) []const u8 {
        return op.state;
    }

    pub fn send(op: *MemberOp, ctx: *Context) !void {
        const ids = try ctx.arena.alloc(u32, op.change.len);
        for (op.change, ids) |p, *id| id.* = p.vmid;
        bk.setMembers(op.c, op.pool_id, ids, op.remove) catch |err| switch (err) {
            error.PermissionDenied => return ctx.fail(err, "{s}; the token needs Pool.Allocate on /pool/{s} ('artoo doctor --connect' checks it)", .{ ctx.diag orelse "Proxmox denied the change", op.pool_id }),
            else => |e| return e,
        };
    }

    pub fn verify(op: *MemberOp, _: *Context) !bool {
        const p = try readPool(op.c, op.pool_id);
        for (op.change) |x| if (p.has(x.vmid) == op.remove) return false;
        return true;
    }

    pub fn done(op: *MemberOp) []const u8 {
        const a = op.c.ctx.arena;
        var words: std.ArrayList([]const u8) = .empty;
        for (op.change) |p| words.append(a, p.label) catch return "done";
        return std.fmt.allocPrint(a, "{s} {s} backup pool {s}", .{ std.mem.join(a, ", ", words.items) catch "", if (op.remove) "taken out of" else "added to", op.pool_id }) catch "done";
    }
};

const vms_arg = [_]cli.Positional{.{ .name = "VM", .complete = .vm, .help = "Guests (VMID or name)", .variadic = true }};

pub const add = struct {
    pub const name = "add";
    pub const summary = "Add guests to the backup pool";
    pub const details =
        \\Adds guests to backup.pool, the Proxmox pool a vzdump job backs up:
        \\they are backed up from the job's next run. Guests already in the
        \\pool are left as they are; a guest in another pool is refused
        \\(Proxmox keeps a guest in one pool, and artoo never moves one).
        \\
        \\The API token needs Pool.Allocate on the pool ('artoo doctor
        \\--connect' checks it).
    ;
    pub const positionals = vms_arg;
    pub const examples = [_][]const u8{ "artoo backup add naboo -n", "artoo backup add naboo hoth" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const words = args.rest("VM");
        if (words.len == 0) return ctx.fail(error.Usage, "name at least one guest", .{});
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: MemberOp = .{ .c = &c, .words = words, .remove = false };
        try exec.run(ctx, &op, .{});
    }
};

pub const rm = struct {
    pub const name = "rm";
    pub const summary = "Take guests out of the backup pool: no longer backed up";
    pub const details =
        \\Takes guests out of backup.pool: the job no longer backs them up.
        \\Their existing backups stay on the storage until the retention
        \\prunes them. A VMID that is still in the pool after its guest was
        \\destroyed is accepted.
        \\
        \\Type the guests' names, comma-separated as the prompt asks, to
        \\confirm, or pass --yes --confirm NAMES. The API token needs
        \\Pool.Allocate on the pool.
    ;
    pub const positionals = vms_arg;
    pub const flags = [_]cli.Flag{.{ .long = "confirm", .kind = .string, .metavar = "NAMES", .help = "The guests' names, comma-separated, to confirm with --yes" }};
    pub const examples = [_][]const u8{ "artoo backup rm hoth -n", "artoo backup rm hoth --yes --confirm hoth", "artoo backup rm naboo hoth" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const words = args.rest("VM");
        if (words.len == 0) return ctx.fail(error.Usage, "name at least one guest", .{});
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: MemberOp = .{ .c = &c, .words = words, .remove = true, .risk = .destructive };
        try exec.run(ctx, &op, .{ .confirm = args.string("confirm") });
    }
};

pub const group = cli.group("backup", "The guests a pool-based vzdump job backs up", &.{ cli.leaf(status), cli.leaf(ls), cli.leaf(add), cli.leaf(rm) });

// ---------------------------------------------------------------- tests

const testing = std.testing;
const testkit = @import("../testkit.zig");

pub const pool_body =
    \\{"data":[{"poolid":"backup","comment":"lasting guests","members":[
    \\ {"id":"qemu/200","node":"pve","type":"qemu","vmid":200,"name":"naboo","status":"running"},
    \\ {"id":"qemu/201","node":"pve","type":"qemu","vmid":201,"name":"hoth","status":"running"},
    \\ {"id":"qemu/9000","node":"pve","type":"qemu","vmid":9000,"name":"ubuntu-2604","template":1},
    \\ {"id":"storage/pve/local","node":"pve","type":"storage","storage":"local"}]}]}
;
pub const jobs_body =
    \\{"data":[{"id":"nightly","enabled":1,"schedule":"02:30","storage":"nas","pool":"backup","mode":"snapshot",
    \\ "prune-backups":{"keep-daily":"3","keep-weekly":"4"},"next-run":1765596600,"type":"vzdump"},
    \\ {"id":"other","schedule":"sun 04:00","storage":"local","all":1,"type":"vzdump"}]}
;
pub const qemu_body =
    \\{"data":[{"vmid":200,"name":"naboo","status":"running","tags":"artoo"},
    \\ {"vmid":201,"name":"hoth","status":"running","tags":"artoo"},
    \\ {"vmid":202,"name":"scarif","status":"running","tags":"artoo"},
    \\ {"vmid":203,"name":"dagobah","status":"running","tags":"artoo;no-backup"},
    \\ {"vmid":9000,"name":"ubuntu-2604","status":"stopped","template":1,"tags":"artoo-template"}]}
;
/// naboo: two backups, the newest a day after hoth's one.
pub const content_body =
    \\{"data":[{"volid":"nas:backup/vzdump-qemu-200-a.vma.zst","vmid":200,"ctime":1765420000,"size":2147483648,"notes":"naboo","content":"backup","format":"vma.zst"},
    \\ {"volid":"nas:backup/vzdump-qemu-200-b.vma.zst","vmid":200,"ctime":1765506600,"size":2254857830,"notes":"naboo","content":"backup","format":"vma.zst"},
    \\ {"volid":"nas:backup/vzdump-qemu-201-a.vma.zst","vmid":201,"ctime":1765420000,"size":1073741824,"content":"backup","format":"vma.zst","protected":1}]}
;
const uncovered_body =
    \\{"data":[{"vmid":202,"name":"scarif","type":"qemu"},{"vmid":203,"name":"dagobah","type":"qemu"}]}
;
const tasks_body =
    \\{"data":[{"upid":"UPID:pve:0001:0002:6939E0E8:vzdump::root@pam:","type":"vzdump","id":"","user":"root@pam","starttime":1765506600,"endtime":1765506800,"status":"OK"}]}
;

/// Every read of `backup status` (and of `status`'s Backups section).
pub const status_routes = [_]testkit.Gateway.FakeServer.Route{
    .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
    .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
    .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
    .{ .match = "storage/nas/content?content=backup ", .behavior = .{ .respond = .{ .body = content_body } } },
    .{ .match = "not-backed-up", .behavior = .{ .respond = .{ .body = uncovered_body } } },
    .{ .match = "typefilter=vzdump", .behavior = .{ .respond = .{ .body = tasks_body } } },
};

pub fn backupConfig(g: *testkit.Gateway) !void {
    // The fixtures' dates are fixed; read them from the day they were written.
    g.h.hooks.clock = 1797077470;
    try g.tmp.dir.createDirPath(testing.io, ".artoo");
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".artoo/config.json", .data = "{\"schema_version\":1,\"backup\":{\"pool\":\"backup\"}}\n" });
}

const root = cli.group("artoo", "t", &.{group});

test "backup: refused without backup.pool" {
    var g: testkit.Gateway = undefined;
    try g.init(&.{});
    defer g.deinit();
    try testing.expectEqual(testkit.Exit.usage, g.h.run(&root, "backup status"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "backup.pool is not set") != null);
    try testing.expectEqual(@as(usize, 0), g.sent());
}

test "backup status: job, members, missed runs and uncovered guests" {
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&(status_routes ++ status_routes));
    defer g.deinit();
    try backupConfig(&g);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "backup status"));
    const out = g.h.stdout();
    try expectHas(out, &.{
        "Pool backup\n",
        "  Comment      lasting guests\n",
        "  Guests       3\n",
        "Job nightly\n",
        "  Schedule     02:30\n",
        "  Storage      nas\n",
        "  Retention    keep-daily=3, keep-weekly=4\n",
        "  Mode         snapshot\n",
        "naboo         200       1y ago  2.1 GiB     2  ✓ ok\n",
        "hoth          201       1y ago  1.0 GiB     1  ▲ missed the last run\n",
        "ubuntu-2604  9000           --       --     0  ▲ no backup yet\n",
        "Not backed up by any job: scarif (202) — 'artoo backup add VM'",
        "Also outside every job: dagobah (203, tag no-backup)",
    });

    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "backup status -o json"));
    try expectHas(g.h.stdout(), &.{ "\"pool\": \"backup\"", "\"state\": \"behind\"", "\"warnings\": 3" });
}

test "backup ls: one guest, newest first" {
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "storage/nas/content?content=backup&vmid=200 ", .behavior = .{ .respond = .{ .body = content_body } } },
    });
    defer g.deinit();
    try backupConfig(&g);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "backup ls naboo"));
    const out = g.h.stdout();
    const b = std.mem.find(u8, out, "2.1 GiB") orelse return error.TestUnexpectedResult;
    const a = std.mem.find(u8, out, "2.0 GiB") orelse return error.TestUnexpectedResult;
    try testing.expect(b < a);
    try testing.expect(std.mem.find(u8, out, "hoth") == null);
}

test "backup add: plan, one PUT, verified; refusals" {
    var g: testkit.Gateway = undefined;
    const after =
        \\{"data":[{"poolid":"backup","members":[{"type":"qemu","vmid":200},{"type":"qemu","vmid":201},{"type":"qemu","vmid":202},{"type":"qemu","vmid":9000}]}]}
    ;
    try g.initRoutes(&.{
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/cluster/resources?type=vm", .behavior = .{ .respond = .{ .body = "{\"data\":[{\"vmid\":202,\"pool\":\"\"},{\"vmid\":200,\"pool\":\"backup\"}]}" } } },
        .{ .match = "PUT /api2/json/pools ", .behavior = .{ .respond = .{ .body = "{\"data\":null}" } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = after } } },
    });
    defer g.deinit();
    try backupConfig(&g);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "backup add scarif naboo -y"));
    const out = g.h.stdout();
    try expectHas(out, &.{ "Add scarif to backup pool backup", "naboo is already in pool backup; left as it is.", "Backed up from the next run of job nightly: 02:30 to nas", "scarif added to backup pool backup" });
    try testing.expectEqualStrings("poolid=backup&vms=202", g.body(4));
}

test "backup add: a guest in another pool is refused; nothing sent" {
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/cluster/resources?type=vm", .behavior = .{ .respond = .{ .body = "{\"data\":[{\"vmid\":202,\"pool\":\"scratch\"}]}" } } },
    });
    defer g.deinit();
    try backupConfig(&g);
    try testing.expectEqual(testkit.Exit.refused, g.h.run(&root, "backup add scarif -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "scarif is in pool scratch") != null);
    try testing.expectEqual(@as(usize, 4), g.sent());
}

test "backup rm: destructive confirmation; a no-op exits 5" {
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "PUT /api2/json/pools ", .behavior = .{ .respond = .{ .body = "{\"data\":null}" } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = "{\"data\":[{\"poolid\":\"backup\",\"members\":[{\"type\":\"qemu\",\"vmid\":200}]}]}" } } },
    });
    defer g.deinit();
    try backupConfig(&g);
    // Not a member: nothing to change.
    try testing.expectEqual(testkit.Exit.refused, g.h.run(&root, "backup rm scarif -y --confirm scarif"));
    // --yes without --confirm is refused before anything is sent.
    try testing.expectEqual(testkit.Exit.refused, g.h.run(&root, "backup rm hoth -y"));
    try testing.expect(std.mem.find(u8, g.h.stderr(), "--confirm hoth") != null);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&root, "backup rm hoth ubuntu-2604 -y --confirm hoth,ubuntu-2604"));
    try expectHas(g.h.stdout(), &.{ "Take hoth ubuntu-2604 out of backup pool backup", "existing backups stay on the storage until its retention prunes them" });
    try testing.expectEqualStrings("poolid=backup&vms=201%2C9000&delete=1", g.body(9));
}

fn expectHas(out: []const u8, wants: []const []const u8) !void {
    for (wants) |w| if (std.mem.find(u8, out, w) == null) {
        std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ w, out });
        return error.TestUnexpectedResult;
    };
}

test "vm ls with backup.pool: yes, no (a warning for an artoo guest), off for no-backup" {
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
    });
    defer g.deinit();
    try backupConfig(&g);
    const vm_root = cli.group("artoo", "t", &.{@import("vm.zig").group});
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&vm_root, "vm ls"));
    const out = g.h.stdout();
    try expectHas(out, &.{ "BACKUP", "yes", "off" });
    // naboo (200) and hoth (201) are in the pool; scarif (202) is not.
    var lines = std.mem.splitScalar(u8, out, '\n');
    var seen: usize = 0;
    while (lines.next()) |line| {
        if (std.mem.find(u8, line, " naboo ") != null or std.mem.find(u8, line, " hoth ") != null) {
            try testing.expect(std.mem.find(u8, line, "yes") != null);
            seen += 1;
        }
        if (std.mem.find(u8, line, " scarif ") != null) {
            try testing.expect(std.mem.find(u8, line, " no ") != null);
            seen += 1;
        }
        if (std.mem.find(u8, line, " dagobah ") != null) {
            try testing.expect(std.mem.find(u8, line, "off") != null);
            seen += 1;
        }
    }
    try testing.expectEqual(@as(usize, 4), seen);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&vm_root, "vm ls -o json"));
    try expectHas(g.h.stdout(), &.{ "\"backup_pool\": \"backup\"", "\"backup_members\": [\n      200,\n      201,\n      9000\n    ]" });
}

/// Test-only: `vm verify`'s backup check of one guest, then `status`'s
/// Backups section.
const probe = struct {
    pub const name = "probe";
    pub const summary = "t";
    pub const positionals = [_]cli.Positional{.{ .name = "VM" }};
    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        const v = try vms.resolve(&c, args.pos("VM"));
        const verdict = (try verifyCheck(ctx, &c, v)).?;
        try ctx.out.print("{t}: {s}\n", .{ verdict.status, verdict.detail });
        try renderSummary(ctx, try read(&c, "backup"));
    }
};

test "vm verify's backup check and status's Backups section" {
    var g: testkit.Gateway = undefined;
    const content_naboo = "{\"data\":[{\"volid\":\"nas:backup/vzdump-qemu-200-b.vma.zst\",\"vmid\":200,\"ctime\":1765506600,\"size\":2254857830}]}";
    try g.initRoutes(&([_]testkit.Gateway.FakeServer.Route{
        // scarif: not in the pool, an artoo guest.
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "storage/nas/content?content=backup&vmid=202", .behavior = .{ .respond = .{ .body = "{\"data\":[]}" } } },
    } ++ status_routes ++ [_]testkit.Gateway.FakeServer.Route{
        // naboo: in the pool, backed up.
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "storage/nas/content?content=backup&vmid=200", .behavior = .{ .respond = .{ .body = content_naboo } } },
    } ++ status_routes ++ [_]testkit.Gateway.FakeServer.Route{
        // dagobah: tagged no-backup.
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = qemu_body } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "storage/nas/content?content=backup&vmid=203", .behavior = .{ .respond = .{ .body = "{\"data\":[]}" } } },
    } ++ status_routes));
    defer g.deinit();
    try backupConfig(&g);
    const probe_root = cli.group("artoo", "t", &.{cli.leaf(probe)});
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&probe_root, "probe scarif"));
    try expectHas(g.h.stdout(), &.{
        "warning: not in pool backup, not backed up — 'artoo backup add scarif'\n",
        "  job nightly: 02:30 to nas, next 364d ago\n",
        "  last vzdump ran 1y ago, ok (vzdump@",
        "  3 guests in the pool, 1 up to date, newest 1y ago\n",
        "no backup yet: ubuntu-2604",
        "missed the last run: hoth (1y ago)",
        "not backed up: scarif (202) — 'artoo backup add VM'",
    });
    // A guest tagged no-backup is listed nowhere as a warning.
    try testing.expect(std.mem.find(u8, g.h.stdout(), "dagobah") == null);
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&probe_root, "probe naboo"));
    try expectHas(g.h.stdout(), &.{"ok: pool backup, last backup 1y ago\n"});
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&probe_root, "probe dagobah"));
    try expectHas(g.h.stdout(), &.{"not_checked: tag no-backup\n"});
}

test "vm verify's backup check: rebuilt roles and foreign VMs are not checked; an unread pool warns" {
    const roles = "{\"data\":[{\"vmid\":205,\"name\":\"bespin\",\"status\":\"running\",\"tags\":\"artoo;role-edge\"},{\"vmid\":206,\"name\":\"pve-web\",\"status\":\"running\",\"tags\":\"\"}]}";
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = roles } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "content?content=backup&vmid=205", .behavior = .{ .respond = .{ .body = "{\"data\":[]}" } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = roles } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .body = pool_body } } },
        .{ .match = "GET /api2/json/cluster/backup ", .behavior = .{ .respond = .{ .body = jobs_body } } },
        .{ .match = "content?content=backup&vmid=206", .behavior = .{ .respond = .{ .body = "{\"data\":[]}" } } },
        .{ .match = "GET /api2/json/nodes/pve/qemu ", .behavior = .{ .respond = .{ .body = roles } } },
        .{ .match = "GET /api2/json/pools?poolid=backup", .behavior = .{ .respond = .{ .status = 503, .body = "{\"data\":null}", .reason = "busy" } } },
    });
    defer g.deinit();
    try backupConfig(&g);
    const check = struct {
        pub const name = "check";
        pub const summary = "t";
        pub const positionals = [_]cli.Positional{.{ .name = "VM" }};
        pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
            var c = try pve.Client.open(ctx);
            defer c.deinit();
            const v = try vms.resolve(&c, args.pos("VM"));
            const verdict = (try verifyCheck(ctx, &c, v)).?;
            try ctx.out.print("{t}: {s}\n", .{ verdict.status, verdict.detail });
        }
    };
    const check_root = cli.group("artoo", "t", &.{cli.leaf(check)});
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&check_root, "check bespin"));
    try testing.expectEqualStrings("not_checked: role-edge: rebuilt, not backed up\n", g.h.stdout());
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&check_root, "check pve-web"));
    try testing.expectEqualStrings("not_checked: not made by artoo\n", g.h.stdout());
    try testing.expectEqual(testkit.Exit.ok, g.h.run(&check_root, "check bespin"));
    try expectHas(g.h.stdout(), &.{"warning: not read: "});
}
