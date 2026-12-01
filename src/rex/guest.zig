//! Shared facts of Rex on guests: the tag, which
//! guests may have Rex, and how a command runs as the guest user.

const std = @import("std");
const vms = @import("../pve/vm.zig");
const template = @import("../commands/template.zig");
const vm_cmd = @import("../commands/vm.zig");
const vm_new = @import("../commands/vm_new.zig");
const config = @import("../config.zig");

/// The Proxmox tag of a guest with Rex.
pub const tag = "rex";

/// Roles that never get Rex.
pub const refused_roles = [_][]const u8{ "edge", "router", "watch" };

/// Why `v` may not have Rex, or null (state checks — running, agent —
/// are the caller's).
pub fn refusal(v: vms.Vm) ?[]const u8 {
    if (v.template) return "a template";
    if (!template.taggedWith(v.tags, vm_new.tag)) return "not an artoo guest (no tag artoo)";
    if (vm_cmd.roleOf(v.tags)) |r| for (refused_roles) |x| {
        if (std.mem.eql(u8, r, x)) return "the edge, the router or the watchdog (they run nothing interactive)";
    };
    return null;
}

pub fn tagged(v: vms.Vm) bool {
    return template.taggedWith(v.tags, tag);
}

/// The prefix of a guest's own channel tag (`rex-snapshot`).
pub const channel_tag_prefix = tag ++ "-";

/// The apt suite a guest follows, and whether its tag chose it.
pub const Channel = struct {
    name: config.RexChannel,
    from_tag: bool = false,

    /// "snapshot (tag rex-snapshot)" or "preview".
    pub fn format(ch: Channel, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll(@tagName(ch.name));
        if (ch.from_tag) try w.print(" (tag {s}{t})", .{ channel_tag_prefix, ch.name });
    }
};

/// The channel of a guest with `tags`: its tag `rex-<channel>`, else
/// `default` (`rex.channel`). Null, with `why` set, when its `rex-` tags
/// name two channels or one that is not a channel.
pub fn channelOf(a: std.mem.Allocator, tags: []const u8, default: config.RexChannel, why: *[]const u8) !?Channel {
    var found: ?config.RexChannel = null;
    var it = std.mem.tokenizeAny(u8, tags, ";, ");
    while (it.next()) |t| {
        if (!std.mem.startsWith(u8, t, channel_tag_prefix)) continue;
        const word = t[channel_tag_prefix.len..];
        const ch = std.meta.stringToEnum(config.RexChannel, word) orelse {
            why.* = try std.fmt.allocPrint(a, "its tag {s} names no Rex channel (rex-preview, rex-snapshot or rex-stable)", .{t});
            return null;
        };
        if (found) |f| if (f != ch) {
            why.* = try std.fmt.allocPrint(a, "its tags name two Rex channels ({s}{t}, {s}{t}); keep one", .{ channel_tag_prefix, f, channel_tag_prefix, ch });
            return null;
        };
        found = ch;
    }
    return if (found) |f| .{ .name = f, .from_tag = true } else .{ .name = default };
}

/// A shell script that runs `script` as `user` with Rex's environment
/// and no Rex server started: never a login shell (the
/// user's shell is fish). `user` is a validated Linux name;
/// `script` is passed as one single-quoted word.
pub fn asUser(a: std.mem.Allocator, user: []const u8, script: []const u8) ![]const u8 {
    var q: std.ArrayList(u8) = .empty;
    try q.append(a, '\'');
    for (script) |ch| {
        if (ch == '\'') try q.appendSlice(a, "'\\''") else try q.append(a, ch);
    }
    try q.append(a, '\'');
    return std.fmt.allocPrint(a,
        \\u={s}; uid=$(id -u "$u") || exit 1; h=$(getent passwd "$u" | cut -d: -f6)
        \\runuser -u "$u" -- env HOME="$h" USER="$u" XDG_RUNTIME_DIR=/run/user/$uid REX_AUTOSTART=0 PATH="$h/.local/bin:/usr/local/bin:/usr/bin:/bin" sh -c {s}
    , .{ user, q.items });
}

test "asUser quotes the script as one word" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const s = try asUser(arena.allocator(), "artoo", "echo 'hi'");
    try std.testing.expect(std.mem.endsWith(u8, s, "sh -c 'echo '\\''hi'\\'''"));
}

test "refusal" {
    const base: vms.Vm = .{ .vmid = 200, .name = "naboo", .status = "running", .tags = "artoo", .template = false, .cpus = null, .cpu = null, .mem = null, .maxmem = null, .maxdisk = null, .uptime = null, .lock = null };
    try std.testing.expect(refusal(base) == null);
    var e = base;
    e.tags = "artoo;role-edge";
    try std.testing.expect(refusal(e) != null);
    e.tags = "";
    try std.testing.expect(refusal(e) != null);
}

test "channelOf: the guest's tag wins over rex.channel" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const plain = (try channelOf(a, "artoo;rex", .preview, &why)).?;
    try std.testing.expectEqual(config.RexChannel.preview, plain.name);
    try std.testing.expect(!plain.from_tag);
    try std.testing.expectEqualStrings("preview", try std.fmt.allocPrint(a, "{f}", .{plain}));
    const own = (try channelOf(a, "artoo;rex-snapshot;rex", .preview, &why)).?;
    try std.testing.expectEqual(config.RexChannel.snapshot, own.name);
    try std.testing.expectEqualStrings("snapshot (tag rex-snapshot)", try std.fmt.allocPrint(a, "{f}", .{own}));
    // The same tag twice is one channel.
    try std.testing.expect((try channelOf(a, "rex-stable;rex-stable", .snapshot, &why)).?.name == .stable);
    try std.testing.expect(try channelOf(a, "artoo;rex-preview;rex-snapshot", .preview, &why) == null);
    try std.testing.expect(std.mem.find(u8, why, "two Rex channels (rex-preview, rex-snapshot)") != null);
    try std.testing.expect(try channelOf(a, "artoo;rex-snapshots", .preview, &why) == null);
    try std.testing.expect(std.mem.find(u8, why, "rex-snapshots names no Rex channel") != null);
}
