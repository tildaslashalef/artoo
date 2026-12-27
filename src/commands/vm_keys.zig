//! The guest user's SSH keys after `vm new` installed them: the "SSH
//! keys" row of `artoo vm verify`, and `artoo vm keys rm`, which takes one
//! key off guests. Cloud-init can put a removed key back from Proxmox's
//! copy, so the key also goes into sshd's `RevokedKeys`, which refuses it
//! wherever it is listed.

const std = @import("std");
const app = @import("../app.zig");
const cli = @import("../cli.zig");
const exec = @import("../exec.zig");
const ui = @import("../ui.zig");
const pve = @import("../pve/client.zig");
const vms = @import("../pve/vm.zig");
const agent = @import("../pve/agent.zig");
const config = @import("../config.zig");
const keys = @import("../guest/keys.zig");
const vm_new = @import("vm_new.zig");
const life = @import("vm_life.zig");
const template = @import("template.zig");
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
    if (s.inForce()) if (s.revoked) |l| if (l.bad > 0) return row(.failed, try std.fmt.allocPrint(a, "{s} has {d} line{s} sshd cannot read, so it refuses every key", .{ keys.revoked_path, l.bad, if (l.bad == 1) "" else "s" }));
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

/// The keys in Proxmox's cloud-init copy (URL-encoded `sshkeys`).
pub fn proxmoxKeys(ctx: *Context, cfg: std.json.Value) !keys.Parsed {
    const raw = pve.str(cfg, "sshkeys") orelse return .{};
    return keys.parse(ctx.arena, std.Uri.percentDecodeInPlace(try ctx.arena.dupe(u8, raw)));
}

/// Run as root with the guest user, the key's type, the key and
/// `forget_script`. The list exists before sshd is told to read it, since
/// sshd refuses every key without it; the key leaves `authorized_keys`
/// last. A line sshd cannot read would make it refuse every key too, and
/// `sshd -t` passes both, so every line goes through `ssh-keygen` first.
/// Exit 3: nothing is in force that was not before. Exit 5: the key is
/// revoked, but its line is still in `authorized_keys`.
const revoke_script =
    \\set -eu
    \\list=
++ keys.revoked_path ++ "\n" ++
    \\conf=
++ keys.dropin_path ++ "\n" ++
    \\umask 022
    \\h=$(getent passwd "$1" | cut -d: -f6)
    \\[ -d "$h" ] || { echo 'no home for the guest user' >&2; exit 1; }
    \\had=yes
    \\[ -f "$list" ] || had=no
    \\tmp=$(mktemp /etc/ssh/.artoo-revoked.XXXXXX)
    \\trap 'rm -f "$tmp"' EXIT
    \\if [ $had = yes ]; then awk 1 "$list" > "$tmp"; fi
    \\awk -v b="$3" '$2 == b { f = 1 } END { exit !f }' "$tmp" || printf '%s %s\n' "$2" "$3" >> "$tmp"
    \\while IFS= read -r line; do
    \\  case $line in '' | '#'*) continue ;; esac
    \\  printf '%s\n' "$line" | ssh-keygen -l -f - >/dev/null 2>&1 || { echo "a line in $list would not be a key to sshd, which would then refuse every key; nothing was changed" >&2; exit 3; }
    \\done < "$tmp"
    \\chmod 0644 "$tmp"
    \\mv -f "$tmp" "$list"
    \\new=no
    \\if [ ! -e "$conf" ]; then
    \\  new=yes
    \\  printf '# Written by artoo vm keys rm\nRevokedKeys %s\n' "$list" > "$conf.new"
    \\  mv -f "$conf.new" "$conf"
    \\fi
    \\good=yes
    \\[ "$(sshd -G -T -C "user=$1,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22" 2>/dev/null | sed -n 's/^[Rr]evoked[Kk]eys //p' | head -n 1)" = "$list" ] || good=no
    \\if [ $good = yes ] && [ -d /run/sshd ]; then sshd -t || good=no; fi
    \\if [ $good = yes ] && systemctl is-active --quiet ssh.service; then systemctl reload ssh.service || good=no; fi
    \\if [ $good = no ]; then
    \\  if [ $new = yes ]; then rm -f "$conf"; fi
    \\  if [ $new = yes ] && [ $had = no ]; then rm -f "$list"; fi
    \\  echo 'sshd does not take the list of revoked keys, or did not reload; authorized_keys is unchanged' >&2
    \\  exit 3
    \\fi
    \\timeout 20 runuser -u "$1" -- sh -c "$4" sh "$h/.ssh/authorized_keys" "$3" || exit 5
    \\
;

/// Run as the guest user with the file and the key: the file without the
/// key's lines, the old one kept beside it. Never leaves the file without
/// a line.
const forget_script =
    \\set -eu
    \\[ -f "$1" ] || exit 0
    \\held='function held(  i) { if ($0 ~ /^[[:space:]]*#/) return 0; for (i = 1; i <= NF; i++) if ($i == b || $i == b "\r") return 1; return 0 }'
    \\awk -v b="$2" "$held"' held() { f = 1 } END { exit !f }' "$1" || exit 0
    \\t=$(mktemp "${1%/*}/.artoo-keys.XXXXXX")
    \\trap 'rm -f "$t"' EXIT
    \\awk -v b="$2" "$held"' !held()' "$1" > "$t"
    \\grep -q '^[[:space:]]*[^#[:space:]]' "$t" || { echo 'no other key would be left in authorized_keys' >&2; exit 4; }
    \\cp -p "$1" "$1.bak-$(date -u +%Y%m%dT%H%M%SZ)"
    \\chmod 0600 "$t"
    \\mv -f "$t" "$1"
    \\
;

/// One guest as read.
const Guest = struct {
    vm: vms.Vm,
    name: []const u8,
    address: []const u8,
    tags: []const u8,
    state: keys.State,
    /// Proxmox's cloud-init copy of the keys.
    copy: keys.Parsed,
    step: usize = 0,

    fn holds(g: Guest, x: keys.Key) bool {
        return g.state.keys.has(x);
    }

    fn done(g: Guest, x: keys.Key) bool {
        return !g.holds(x) and g.state.inForce() and g.state.isRevoked(x);
    }
};

/// The typed confirmation of `--all`.
pub const every_target = "every-guest";

const RmOp = struct {
    c: *pve.Client,
    /// The key as given: a fingerprint, a `.pub` file or a comment.
    word: []const u8,
    /// Null: every artoo guest.
    vm: ?[]const u8,
    risk: ui.blocks.Risk = .destructive,
    api: ui.json.Target = .pve,
    target: []const u8 = every_target,
    user: []const u8 = "",
    key: keys.Key = undefined,
    label: []const u8 = "",
    todo: []Guest = &.{},
    current: []const []const u8 = &.{},
    skipped: []const []const u8 = &.{},
    /// Guests whose Proxmox copy holds the key.
    copies: []const []const u8 = &.{},
    /// The `guests.extra_ssh_keys` file that lists it.
    listed_in: ?[]const u8 = null,
    fp: []const u8 = "",
    ledger: exec.Ledger = .{},

    pub fn read(op: *RmOp, ctx: *Context) !void {
        const a = ctx.arena;
        op.user = (try ctx.config()).guests.user;
        var found: std.ArrayList(Guest) = .empty;
        var skipped: std.ArrayList([]const u8) = .empty;
        if (op.vm) |word| {
            const v = try vms.resolve(op.c, word);
            op.target = try k.clean(ctx, v.name);
            if (v.template) return ctx.fail(error.Refused, "{s} is a template; it has no guest user", .{op.target});
            if (!template.taggedWith(v.tags, vm_new.tag)) return ctx.fail(error.Refused, "{s} is not an artoo guest (no '{s}' tag)", .{ op.target, vm_new.tag });
            switch (try op.readGuest(ctx, v)) {
                .guest => |g| try found.append(a, g),
                .skip => |why| return ctx.fail(error.Refused, "{s}: {s}", .{ op.target, why }),
            }
        } else for (try vms.list(op.c)) |v| {
            if (v.template or !template.taggedWith(v.tags, vm_new.tag)) continue;
            switch (try op.readGuest(ctx, v)) {
                .guest => |g| try found.append(a, g),
                .skip => |why| try skipped.append(a, try std.fmt.allocPrint(a, "{s} ({s})", .{ try k.clean(ctx, v.name), why })),
            }
        }
        const mine = try configured(ctx);
        op.key = try op.find(ctx, found.items, mine);
        op.label = try k.clean(ctx, try op.key.label(a));
        op.listed_in = null;
        const own = mine[0].key;
        for (mine) |m| if (m.key.same(op.key)) {
            if (m.own) return ctx.fail(error.Refused, "{s} is the key this machine logs in to guests with (guests.ssh_public_key); remove it from a machine that uses another", .{op.label});
            op.listed_in = m.path;
        };

        var todo: std.ArrayList(Guest) = .empty;
        var current: std.ArrayList([]const u8) = .empty;
        var copies: std.ArrayList([]const u8) = .empty;
        var fp: std.ArrayList(u8) = .empty;
        try fp.appendSlice(a, op.key.blob);
        for (found.items) |g| {
            if (g.copy.has(op.key)) try copies.append(a, g.name);
            if (g.done(op.key)) {
                try current.append(a, g.name);
                continue;
            }
            if (try blocker(ctx, g, op.key, own)) |why| {
                if (op.vm != null) return ctx.fail(error.Refused, "{s}: {s}; nothing was changed", .{ g.name, why });
                try skipped.append(a, try std.fmt.allocPrint(a, "{s} ({s})", .{ g.name, why }));
                continue;
            }
            try fp.print(a, "|{d}:{}:{}", .{ g.vm.vmid, g.holds(op.key), g.state.inForce() });
            try todo.append(a, g);
        }
        op.todo = todo.items;
        op.current = current.items;
        op.skipped = skipped.items;
        op.copies = copies.items;
        op.fp = fp.items;
    }

    /// Why the key cannot be taken off a guest safely, or null. One guest's
    /// reason never holds the others back.
    fn blocker(ctx: *Context, g: Guest, key: keys.Key, own: keys.Key) !?[]const u8 {
        const a = ctx.arena;
        if (g.holds(key) and g.state.working(key) == 0) return "it is the only key that logs in there; install another first";
        // ssh may offer other keys the user's own config names, the one
        // being removed among them: only the file shows that ours works.
        if (!g.holds(own) or g.state.isRevoked(own)) return "this machine's own key (guests.ssh_public_key) does not log in there";
        // A login that already fails could not show afterwards that the
        // guest still accepts this machine.
        const why = try vm_new.loginRefusal(ctx, g.vm.name, g.address, g.tags) orelse return null;
        return try std.fmt.allocPrint(a, "this machine cannot log in now, so the change could not be checked: {s}", .{why});
    }

    const Read = union(enum) { guest: Guest, skip: []const u8 };

    fn readGuest(op: *RmOp, ctx: *Context, v: vms.Vm) !Read {
        const a = ctx.arena;
        if (!v.running()) return .{ .skip = try k.clean(ctx, v.status) };
        if (!try agent.ping(op.c, v.vmid)) return .{ .skip = "the guest agent does not answer" };
        const cfg = try vms.config(op.c, v.vmid);
        const address = life.staticAddress(cfg) orelse return .{ .skip = "no static address to check the login at" };
        const s = readState(ctx, op.c, v.vmid, op.user) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => {
                defer ctx.diag = null;
                return .{ .skip = try k.clean(ctx, ctx.diag orelse @errorName(err)) };
            },
        };
        if (s.revocations) |p| if (!std.mem.eql(u8, p, keys.revoked_path))
            return .{ .skip = try std.fmt.allocPrint(a, "its sshd takes revoked keys from {s}, not artoo's list; add the key there", .{try k.clean(ctx, p)}) };
        return .{ .guest = .{ .vm = v, .name = try k.clean(ctx, v.name), .address = address, .tags = v.tags, .state = s, .copy = try proxmoxKeys(ctx, cfg) } };
    }

    /// The one key `word` names, among those the guests read hold or
    /// revoked, Proxmox's copies and the configuration.
    fn find(op: *RmOp, ctx: *Context, guests: []const Guest, mine: []const Listed) !keys.Key {
        const a = ctx.arena;
        if (std.mem.endsWith(u8, op.word, ".pub")) {
            const line = try vm_new.keyLine(ctx, op.word, "KEY");
            return keys.parseLine(line) orelse ctx.fail(error.Usage, "{s} is not a valid public key", .{op.word});
        }
        var pool: std.ArrayList(keys.Key) = .empty;
        for (guests) |g| {
            try pool.appendSlice(a, g.state.keys.keys);
            try pool.appendSlice(a, g.copy.keys);
            if (g.state.revoked) |l| try pool.appendSlice(a, l.keys);
        }
        for (mine) |m| try pool.append(a, m.key);
        const by_print = std.mem.startsWith(u8, op.word, "SHA256:");
        var hit: ?keys.Key = null;
        for (pool.items) |x| {
            if (!std.mem.eql(u8, op.word, if (by_print) try x.fingerprint(a) else x.comment)) continue;
            if (hit) |h| if (!h.same(x)) return ctx.fail(error.Refused, "more than one key has the comment '{s}' ({s}, {s}); give the fingerprint", .{ try k.clean(ctx, op.word), try h.fingerprint(a), try x.fingerprint(a) });
            hit = x;
        }
        return hit orelse ctx.fail(error.NotFound, "no key '{s}' on {s}, in Proxmox's copy or in the config; give its .pub file", .{ try k.clean(ctx, op.word), if (op.vm != null) op.target else "any guest read" });
    }

    pub fn plan(op: *RmOp, ctx: *Context) !?exec.Plan {
        const a = ctx.arena;
        const skipped = try std.mem.join(a, "; ", op.skipped);
        if (op.todo.len == 0) return ctx.fail(error.NoChange, "nothing to remove: {s}{s}{s}", .{
            if (op.current.len > 0) try std.fmt.allocPrint(a, "{s} is already revoked on {s}", .{ op.label, try std.mem.join(a, ", ", op.current) }) else "no guest to change",
            if (skipped.len > 0) "; skipped: " else "",
            skipped,
        });
        var changes: std.ArrayList(ui.blocks.Change) = .empty;
        for (op.todo) |g| try changes.append(a, .{
            .field = g.name,
            .from = if (g.holds(op.key)) "in authorized_keys" else "not in authorized_keys",
            .to = if (g.holds(op.key)) "removed, and revoked in sshd" else "revoked in sshd",
        });
        var notes: std.ArrayList([]const u8) = .empty;
        if (op.listed_in) |p| try notes.append(a, try std.fmt.allocPrint(a, "guests.extra_ssh_keys still lists it ({s}): take it out there, or 'vm new' installs it on the next guest.", .{p}));
        if (op.copies.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "Proxmox's cloud-init copy still holds it for {s}: cloud-init may write it back into authorized_keys, and sshd refuses it all the same.", .{try std.mem.join(a, ", ", op.copies)}));
        if (op.current.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "Already revoked on {s}.", .{try std.mem.join(a, ", ", op.current)}));
        if (skipped.len > 0) try notes.append(a, try std.fmt.allocPrint(a, "Skipped, so the key may still log in there: {s}.", .{skipped}));
        const one = op.todo.len == 1;
        return .{
            .action = try std.fmt.allocPrint(a, "Remove the SSH key {s} from {s}", .{ op.label, if (one) op.todo[0].name else try std.fmt.allocPrint(a, "{d} guests", .{op.todo.len}) }),
            .risk = .destructive,
            .target = try std.fmt.allocPrint(a, "the guest agent{s} on {s}", .{ if (one) "" else "s", try k.nodeTarget(ctx, op.c) }),
            .changes = changes.items,
            .impact = try a.dupe([]const u8, &.{
                "sshd refuses the key for every user of the guest (Git over SSH too), wherever it is still listed",
                "Sessions already open with the key stay open",
                try std.fmt.allocPrint(a, "From now on sshd needs {s}: if that file is lost it refuses every key, and only the guest agent gets in", .{keys.revoked_path}),
            }),
            .recovery = try std.fmt.allocPrint(a, "by hand on the guest: take the key's line out of {s} and add it to ~/.ssh/authorized_keys again (the old file is kept as authorized_keys.bak-TIME)", .{keys.revoked_path}),
            .notes = notes.items,
        };
    }

    pub fn fingerprint(op: *RmOp) []const u8 {
        return op.fp;
    }

    /// One guest after another; the first that fails, or that stops
    /// accepting this machine, ends the run. A line that stays in
    /// `authorized_keys` does not: the key is refused there already, and
    /// that file is the guest user's to block.
    pub fn send(op: *RmOp, ctx: *Context) !void {
        const a = ctx.arena;
        const l = &op.ledger;
        for (op.todo) |*g| g.step = try l.add(a, g.name);
        var stayed: std.ArrayList([]const u8) = .empty;
        for (op.todo, 0..) |g, i| {
            const left = op.revoke(ctx, g) catch |err| {
                if (err == error.OutOfMemory or err == error.Canceled) return err;
                const why = ctx.diag orelse @errorName(err);
                const rest = op.todo.len - i - 1;
                const tail = if (rest > 0) try std.fmt.allocPrint(a, "; stopped, {d} more not touched", .{rest}) else "";
                if (err == error.OutcomeUnknown) {
                    l.set(g.step, .unknown, "");
                    return ctx.fail(error.OutcomeUnknown, "the outcome on {s} is unknown ({s}){s}; 'artoo vm verify {s}' shows it, and running this again is safe", .{ g.name, why, tail, g.name });
                }
                l.set(g.step, .failed, "");
                return ctx.fail(error.Partial, "{s}: {s}{s}", .{ g.name, why, tail });
            };
            if (left) |why| {
                l.set(g.step, .failed, "revoked, but still in authorized_keys");
                try stayed.append(a, try std.fmt.allocPrint(a, "{s} ({s})", .{ g.name, why }));
            } else l.set(g.step, .done, if (g.holds(op.key)) "removed and revoked" else "revoked");
        }
        if (stayed.items.len > 0) return ctx.fail(error.Partial, "sshd refuses the key on every guest of the plan, but its line stays in authorized_keys on {s}", .{try std.mem.join(a, "; ", stayed.items)});
    }

    /// Null when the key is gone and revoked; else why its line stays.
    fn revoke(op: *RmOp, ctx: *Context, g: Guest) !?[]const u8 {
        const r = try op.runRevoke(ctx, g);
        const why = try k.clean(ctx, vm_new.firstLine(r.err));
        if (r.code == 3) return ctx.fail(error.TaskFailed, "{s}", .{why});
        // Whatever else happened, sshd may have changed.
        var tries: usize = 0;
        while (try vm_new.loginRefusal(ctx, g.vm.name, g.address, g.tags)) |said| : (tries += 1) {
            // sshd starts itself again on a reload: allow it a moment.
            if (tries >= login_retries) return ctx.fail(error.TaskFailed, "it no longer accepts this machine's login ({s}); to undo, on the Proxmox host: 'qm guest exec {d} -- rm {s}', then 'qm guest exec {d} -- systemctl reload ssh'", .{ said, g.vm.vmid, keys.dropin_path, g.vm.vmid });
            try ctx.io.sleep(.fromMilliseconds(@intCast(ctx.test_hooks.poll_ms orelse 1000)), .awake);
        }
        if (r.ok()) return null;
        if (r.code == 5) return if (why.len > 0) why else "the guest user's file could not be changed";
        return ctx.fail(error.TaskFailed, "the key was not fully removed (exit {?d}): {s}", .{ r.code, why });
    }

    /// The one write. Once it may have reached the guest, an error says
    /// nothing about what the script did.
    fn runRevoke(op: *RmOp, ctx: *Context, g: Guest) !agent.Result {
        const argv = [_][]const u8{ "sh", "-c", revoke_script, "sh", op.user, op.key.kind, op.key.blob, forget_script };
        const pid = agent.start(op.c, g.vm.vmid, &argv, null) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled, error.Usage, error.AuthFailed, error.PermissionDenied, error.NotFound, error.Refused => |e| return e,
            else => return unknown(ctx, err),
        };
        return agent.wait(op.c, g.vm.vmid, pid, "vm keys rm", 60_000, null) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |e| return e,
            else => return unknown(ctx, err),
        };
    }

    fn unknown(ctx: *Context, err: anyerror) error{OutcomeUnknown} {
        if (ctx.diag == null) ctx.diag = @errorName(err);
        return error.OutcomeUnknown;
    }

    pub fn verify(op: *RmOp, ctx: *Context) !bool {
        try ctx.out.writeAll("\n");
        try op.ledger.render(ctx.out, &ctx.ui);
        for (op.todo) |g| {
            const s = readState(ctx, op.c, g.vm.vmid, op.user) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                else => return ctx.fail(error.Partial, "the key was removed on {s}, but its keys could not be read back ({s})", .{ g.name, try k.clean(ctx, ctx.diag orelse @errorName(err)) }),
            };
            var after = g;
            after.state = s;
            if (!after.done(op.key)) return ctx.fail(error.Partial, "a fresh read of {s} does not show the key removed and revoked; 'artoo vm verify {s}'", .{ g.name, g.name });
        }
        return true;
    }

    pub fn done(op: *RmOp) []const u8 {
        const a = op.c.ctx.arena;
        return std.fmt.allocPrint(a, "{s} no longer logs in to {s}{s}", .{
            op.label,
            if (op.todo.len == 1) op.todo[0].name else std.fmt.allocPrint(a, "{d} guests", .{op.todo.len}) catch "the guests",
            if (op.skipped.len > 0) std.fmt.allocPrint(a, "; not done: {s}", .{std.mem.join(a, "; ", op.skipped) catch "some guests"}) catch "" else "",
        }) catch "key removed";
    }
};

const login_retries = 3;

/// The guest's keys and revocations through its agent.
pub fn readState(ctx: *Context, c: *pve.Client, vmid: u32, user: []const u8) !keys.State {
    const r = try agent.exec(c, vmid, &.{ "sh", "-c", keys.read_script, "sh", user }, null, 60_000);
    if (!r.ok()) return ctx.fail(error.TaskFailed, "its SSH keys could not be read: {s}", .{try k.clean(ctx, vm_new.firstLine(r.err))});
    return try keys.parseState(ctx.arena, r.out) orelse ctx.fail(error.Protocol, "its SSH keys could not be read (unexpected answer)", .{});
}

pub const rm = struct {
    pub const name = "rm";
    pub const summary = "Take one SSH key off guests for good (destructive)";
    pub const details =
        \\Removes KEY from the guest user's authorized_keys and adds it to
        \\sshd's list of revoked keys on the guest, so sshd refuses it even if
        \\cloud-init or someone writes it back. For a lost device or a retired
        \\key. A guest that never held the key gets it revoked too.
        \\
        \\KEY is a fingerprint (SHA256:..., as 'artoo vm verify' shows it), a
        \\.pub file, or a comment that only one key has.
        \\
        \\Works through the guest agent, one guest after another. After each
        \\one artoo checks that this machine still logs in, and stops at the
        \\first guest where it does not. The old authorized_keys is kept
        \\beside the new one. Open sessions are not closed.
        \\
        \\Refused: the key this machine logs in with, and a guest where no
        \\other key would be left or that does not accept this machine's own
        \\key now. --all covers every artoo guest, the edge, the router and
        \\the watchdog too, and names and skips such guests and those that
        \\are stopped or do not answer.
        \\The configuration, Proxmox and the gateway are not changed.
    ;
    pub const positionals = [_]cli.Positional{
        .{ .name = "KEY", .help = "Fingerprint (SHA256:...), .pub file or exact comment" },
        .{ .name = "VM", .complete = .vm, .help = "VMID or exact VM name", .required = false },
    };
    pub const flags = [_]cli.Flag{
        .{ .long = "all", .short = 'a', .help = "Every artoo guest" },
        .{ .long = "confirm", .kind = .string, .metavar = "TARGET", .help = "The VM's name, or " ++ every_target ++ " with --all, to confirm with --yes" },
    };
    pub const examples = [_][]const u8{ "artoo vm keys rm old-laptop naboo -n", "artoo vm keys rm ~/keys/phone.pub --all", "artoo vm keys rm old-laptop --all --yes --confirm every-guest" };

    pub fn run(ctx: *Context, args: cli.Args(@This())) !void {
        const vm = args.optPos("VM");
        if (args.has("all") and vm != null) return ctx.fail(error.Usage, "give a VM or --all, not both", .{});
        if (!args.has("all") and vm == null) return ctx.fail(error.Usage, "missing VM (or --all)", .{});
        if (ctx.globals.no_wait) return ctx.fail(error.Usage, "--no-wait does not apply: each guest is checked before the next", .{});
        var c = try pve.Client.open(ctx);
        defer c.deinit();
        var op: RmOp = .{ .c = &c, .word = args.pos("KEY"), .vm = vm };
        try exec.run(ctx, &op, .{ .confirm = args.string("confirm") });
    }
};

pub const group = cli.group("keys", "The SSH keys that log in to guests", &.{cli.leaf(rm)});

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
    pub fn run(ctx: *Context, _: cli.Args(@This())) !void {
        const ch = try judge(ctx, result, "", "");
        try ctx.out.print("{s}|{s}\n", .{ ch.status.word(), ch.detail });
    }
};

test "the SSH keys row: unlisted, revoked and back, not in force, sshd's file gone" {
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
        .{ .r = .{ .code = 0, .err = "", .out = try answer(a, path, true, samples.three ++ "\nssh-dss AAAA\n", samples.one ++ "\n") }, .want = "failed|" ++ path ++ " has 1 line sshd cannot read, so it refuses every key\n" },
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

const Exit = testkit.Exit;
const proc = @import("../proc.zig");
const R = testkit.Gateway.FakeServer.Route;
const test_root = cli.group("artoo", "t", &.{@import("vm.zig").group});

fn ok(match: []const u8, body: []const u8) R {
    return .{ .match = match, .behavior = .{ .respond = .{ .body = body } } };
}

fn agentOut(a: std.mem.Allocator, code: i64, out: []const u8, err: []const u8) ![]const u8 {
    return std.json.Stringify.valueAlloc(a, .{ .data = .{ .exited = 1, .exitcode = code, .@"out-data" = out, .@"err-data" = err } }, .{});
}

const three_guests =
    \\{"data":[{"vmid":201,"name":"naboo","status":"running","tags":"artoo"},{"vmid":202,"name":"hoth","status":"running","tags":"artoo"},
    \\ {"vmid":203,"name":"scarif","status":"stopped","tags":"artoo;role-watch"},{"vmid":9000,"name":"ubuntu-2604","template":1,"tags":"artoo-template"},{"vmid":150,"name":"other","status":"running"}]}
;

/// The reads of one guest: ping, configuration, keys.
fn guestReads(a: std.mem.Allocator, vmid: u32, sshkeys: []const u8, state: []const u8) ![]const R {
    return a.dupe(R, &.{
        ok(try std.fmt.allocPrint(a, "/qemu/{d}/agent/ping ", .{vmid}), "{\"data\":{\"result\":{}}}"),
        ok(try std.fmt.allocPrint(a, "/qemu/{d}/config ", .{vmid}), try std.fmt.allocPrint(a, "{{\"data\":{{\"ipconfig0\":\"ip=192.168.1.{d}/24,gw=192.168.1.1\",\"sshkeys\":\"{s}\"}}}}", .{ vmid, sshkeys })),
        ok(try std.fmt.allocPrint(a, "/qemu/{d}/agent/exec ", .{vmid}), "{\"data\":{\"pid\":42}}"),
        ok(try std.fmt.allocPrint(a, "/qemu/{d}/agent/exec-status", .{vmid}), try agentOut(a, 0, state, "")),
    });
}

fn execRoutes(a: std.mem.Allocator, vmid: u32, code: i64, out: []const u8, err: []const u8) ![]const R {
    return (try a.dupe(R, &.{
        ok(try std.fmt.allocPrint(a, "/qemu/{d}/agent/exec ", .{vmid}), "{\"data\":{\"pid\":43}}"),
        ok(try std.fmt.allocPrint(a, "/qemu/{d}/agent/exec-status", .{vmid}), try agentOut(a, code, out, err)),
    }));
}

fn homeKeys(g: *testkit.Gateway) !void {
    try g.tmp.dir.createDirPath(testing.io, ".ssh");
    try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".ssh/id_ed25519.pub", .data = samples.one ++ " me@mac\n" });
}

/// Logins succeed until `fail_from` calls were made.
const Logins = struct {
    calls: usize = 0,
    fail_from: usize = std.math.maxInt(usize),

    fn runner(l: *Logins) proc.Runner {
        return .{ .ctx = l, .runFn = run };
    }

    fn run(ctx: ?*anyopaque, _: std.Io, _: std.mem.Allocator, argv: []const []const u8, _: ?[]const u8, _: std.Io.Timeout) proc.TimedError!proc.Result {
        const l: *Logins = @ptrCast(@alignCast(ctx.?));
        if (argv.len < 3 or !std.mem.eql(u8, argv[2], "ControlPath=none")) return error.Failed;
        l.calls += 1;
        const bad = l.calls > l.fail_from;
        return .{ .code = if (bad) 255 else 0, .stdout = "", .stderr = if (bad) "Permission denied (publickey).\n" else "" };
    }
};

fn expectAll(out: []const u8, wants: []const []const u8) !void {
    for (wants) |want| if (std.mem.find(u8, out, want) == null) {
        std.debug.print("missing: {s}\n--- output:\n{s}\n", .{ want, out });
        return error.TestUnexpectedResult;
    };
}

const encoded_three = "ssh-ed25519%20" ++ samples.three["ssh-ed25519 ".len..] ++ "%20old%40laptop";

test "vm keys rm --all: removed where held, revoked everywhere, read back; found by Proxmox's copy" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const path = keys.revoked_path;
    const naboo = try answer(a, "none", false, null, samples.one ++ " me@mac\n" ++ samples.three ++ " old@laptop\n");
    const hoth = try answer(a, "none", false, null, samples.one ++ " me@mac\n");
    const after = try answer(a, path, true, samples.three ++ "\n", samples.one ++ " me@mac\n");
    var routes: std.ArrayList(R) = .empty;
    for (0..2) |_| {
        try routes.append(a, ok("GET /api2/json/nodes/pve/qemu ", three_guests));
        try routes.appendSlice(a, try guestReads(a, 201, "", naboo));
        try routes.appendSlice(a, try guestReads(a, 202, encoded_three, hoth));
    }
    for ([_]u32{ 201, 202 }) |id| try routes.appendSlice(a, try execRoutes(a, id, 0, "", ""));
    for ([_]u32{ 201, 202 }) |id| try routes.appendSlice(a, try execRoutes(a, id, 0, after, ""));
    var g: testkit.Gateway = undefined;
    try g.initRoutes(routes.items);
    defer g.deinit();
    try homeKeys(&g);
    var logins: Logins = .{};
    g.h.hooks.runner = logins.runner();
    const print = try keys.parseLine(samples.three).?.fingerprint(a);

    try testing.expectEqual(Exit.ok, g.h.run(&test_root, "vm keys rm old@laptop --all -n"));
    try expectAll(g.h.stdout(), &.{
        try std.fmt.allocPrint(a, "Plan · Remove the SSH key old@laptop ({s}) from 2 guests  ▲ destructive\n", .{print}),
        "naboo  in authorized_keys → removed, and revoked in sshd\n",
        "hoth   not in authorized_keys → revoked in sshd\n",
        "Proxmox's cloud-init copy still holds it for hoth",
        "Skipped, so the key may still log in there: scarif (stopped).",
        "Dry run: nothing was sent.",
    });
    for (g.srv.received) |r| if (r) |q| try testing.expect(std.mem.find(u8, q, "command=artoo&command=ssh-ed25519") == null);

    const code = g.h.run(&test_root, try std.fmt.allocPrint(a, "vm keys rm {s} --all --yes --confirm every-guest", .{print}));
    if (code != .ok) std.debug.print("{s}\n{s}\n", .{ g.h.stdout(), g.h.stderr() });
    try testing.expectEqual(Exit.ok, code);
    try expectAll(g.h.stdout(), &.{ "removed and revoked", "no longer logs in to 2 guests; not done: scarif (stopped)" });
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    // Two before the dry run, two before and two after the change.
    try testing.expectEqual(@as(usize, 6), logins.calls);
}

test "vm keys rm: stops at the first guest that no longer accepts this machine, naming the way back" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const held = try answer(a, "none", false, null, samples.one ++ "\n" ++ samples.three ++ " old@laptop\n");
    var routes: std.ArrayList(R) = .empty;
    try routes.append(a, ok("GET /api2/json/nodes/pve/qemu ", three_guests));
    try routes.appendSlice(a, try guestReads(a, 201, "", held));
    try routes.appendSlice(a, try guestReads(a, 202, "", held));
    try routes.appendSlice(a, try execRoutes(a, 201, 0, "", ""));
    var g: testkit.Gateway = undefined;
    try g.initRoutes(routes.items);
    defer g.deinit();
    try homeKeys(&g);
    var logins: Logins = .{ .fail_from = 2 };
    g.h.hooks.runner = logins.runner();
    try testing.expectEqual(Exit.partial, g.h.run(&test_root, "vm keys rm old@laptop --all --yes --confirm every-guest"));
    try expectAll(g.h.stderr(), &.{ "naboo: it no longer accepts this machine's login (Permission denied (publickey).)", "'qm guest exec 201 -- rm " ++ keys.dropin_path ++ "'", "stopped, 1 more not touched" });
    try testing.expectEqual(@as(usize, 2 + 1 + login_retries), logins.calls);
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
}

test "vm keys rm --all: a line that stays, or a guest left out, does not hold the others back" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const four = try std.mem.replaceOwned(u8, a, three_guests, "{\"vmid\":203,\"name\":\"scarif\",\"status\":\"stopped\"", "{\"vmid\":203,\"name\":\"scarif\",\"status\":\"running\"");
    const held = try answer(a, "none", false, null, samples.one ++ "\n" ++ samples.three ++ " old@laptop\n");
    var routes: std.ArrayList(R) = .empty;
    try routes.append(a, ok("GET /api2/json/nodes/pve/qemu ", four));
    try routes.appendSlice(a, try guestReads(a, 201, "", held));
    try routes.appendSlice(a, try guestReads(a, 202, "", held));
    // Its user left only the key being removed.
    try routes.appendSlice(a, try guestReads(a, 203, "", try answer(a, "none", false, null, samples.three ++ " old@laptop\n")));
    try routes.appendSlice(a, try execRoutes(a, 201, 5, "", "mktemp: Permission denied\n"));
    try routes.appendSlice(a, try execRoutes(a, 202, 0, "", ""));
    var g: testkit.Gateway = undefined;
    try g.initRoutes(routes.items);
    defer g.deinit();
    try homeKeys(&g);
    var logins: Logins = .{};
    g.h.hooks.runner = logins.runner();
    try testing.expectEqual(Exit.partial, g.h.run(&test_root, "vm keys rm old@laptop --all --yes --confirm every-guest"));
    try expectAll(g.h.stdout(), &.{"scarif (it is the only key that logs in there; install another first)"});
    try expectAll(g.h.stderr(), &.{"its line stays in authorized_keys on naboo (mktemp: Permission denied)"});
    try testing.expectEqual(@as(usize, 0), g.srv.unused());
    try testing.expectEqual(@as(usize, 4), logins.calls);
}

test "vm keys rm: an agent that stops answering after the write leaves the outcome unknown" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var routes: std.ArrayList(R) = .empty;
    try routes.append(a, ok("GET /api2/json/nodes/pve/qemu ", three_guests));
    try routes.appendSlice(a, try guestReads(a, 201, "", try answer(a, "none", false, null, samples.one ++ "\n" ++ samples.three ++ " old@laptop\n")));
    try routes.append(a, ok("/qemu/201/agent/exec ", "{\"data\":{\"pid\":43}}"));
    try routes.append(a, .{ .match = "/qemu/201/agent/exec-status", .behavior = .{ .respond = .{ .status = 500, .body = "{\"data\":null,\"message\":\"QEMU guest agent is not running\\n\"}" } } });
    var g: testkit.Gateway = undefined;
    try g.initRoutes(routes.items);
    defer g.deinit();
    try homeKeys(&g);
    var logins: Logins = .{};
    g.h.hooks.runner = logins.runner();
    try testing.expectEqual(Exit.unknown, g.h.run(&test_root, "vm keys rm old@laptop naboo --yes --confirm naboo"));
    try expectAll(g.h.stderr(), &.{ "the outcome on naboo is unknown", "running this again is safe" });
}

test "vm keys rm: refusals change nothing" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const path = keys.revoked_path;
    const both = try answer(a, "none", false, null, samples.one ++ " x\n" ++ samples.three ++ " twin\n" ++ samples.two ++ " twin\n");
    for ([_]struct { state: []const u8, args: []const u8, fail_from: usize = 9, code: Exit = .refused, want: []const u8 }{
        .{ .state = both, .args = "x naboo", .want = "is the key this machine logs in to guests with" },
        .{ .state = both, .args = "twin naboo", .want = "more than one key has the comment 'twin'" },
        .{ .state = both, .args = "nobody naboo", .code = .usage, .want = "no key 'nobody' on naboo" },
        .{ .state = try answer(a, "none", false, null, samples.three ++ " old\n"), .args = "old naboo", .want = "naboo: it is the only key that logs in there" },
        .{ .state = try answer(a, "none", false, null, samples.two ++ " tablet\n" ++ samples.three ++ " old\n"), .args = "old naboo", .want = "naboo: this machine's own key (guests.ssh_public_key) does not log in there" },
        .{ .state = try answer(a, "/etc/ssh/mine", true, null, samples.three ++ " old\n"), .args = "old naboo", .want = "takes revoked keys from /etc/ssh/mine" },
        .{ .state = try answer(a, path, true, samples.three ++ " \n", samples.one ++ "\n"), .args = "~/.ssh/old.pub naboo", .want = "is already revoked on naboo" },
        .{ .state = both, .args = "~/.ssh/old.pub naboo", .fail_from = 0, .want = "naboo: this machine cannot log in now, so the change could not be checked: Permission denied (publickey)." },
    }) |case| {
        var routes: std.ArrayList(R) = .empty;
        try routes.append(a, ok("GET /api2/json/nodes/pve/qemu ", three_guests));
        try routes.appendSlice(a, try guestReads(a, 201, "", case.state));
        var g: testkit.Gateway = undefined;
        try g.initRoutes(routes.items);
        defer g.deinit();
        try homeKeys(&g);
        try g.tmp.dir.writeFile(testing.io, .{ .sub_path = ".ssh/old.pub", .data = samples.three ++ " old\n" });
        var logins: Logins = .{ .fail_from = case.fail_from };
        g.h.hooks.runner = logins.runner();
        const code = g.h.run(&test_root, try std.fmt.allocPrint(a, "vm keys rm {s} --yes --confirm naboo", .{case.args}));
        try expectAll(g.h.stderr(), &.{case.want});
        try testing.expectEqual(case.code, code);
        try testing.expectEqual(@as(usize, 0), g.srv.unused());
    }
    var g: testkit.Gateway = undefined;
    try g.initRoutes(&.{ok("GET /api2/json/nodes/pve/qemu ", three_guests)});
    defer g.deinit();
    try testing.expectEqual(Exit.usage, g.h.run(&test_root, "vm keys rm old naboo --all"));
    try testing.expectEqual(Exit.usage, g.h.run(&test_root, "vm keys rm old"));
    try testing.expectEqual(Exit.usage, g.h.run(&test_root, "vm keys rm old --all --no-wait"));
    try testing.expectEqual(Exit.refused, g.h.run(&test_root, "vm keys rm old other -n"));
}

test "the guest scripts, run by sh against stand-ins for sshd and the system" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(testing.io, ".", a);
    for ([_][]const u8{ "bin", "etc/sshd_config.d", "home/.ssh" }) |p| try tmp.dir.createDirPath(testing.io, p);
    // sshd reads the drop-in, unless the file "deaf" is there.
    const tools = [_][2][]const u8{
        .{ "getent", "#!/bin/sh\necho \"$2:x:1000:1000::DIR/home:/bin/sh\"\n" },
        .{ "runuser", "#!/bin/sh\nshift 3\nexec \"$@\"\n" },
        .{ "timeout", "#!/bin/sh\nshift\nexec \"$@\"\n" },
        .{ "systemctl", "#!/bin/sh\necho \"$*\" >> DIR/calls\n" },
        .{ "sshd", "#!/bin/sh\n[ \"$1\" = -G ] || exit 0\ncase \"$*\" in *-C*) case \"$*\" in *-T*) ;; *) echo '-C without -T' >&2; exit 1 ;; esac ;; esac\nr=none\nif [ ! -e DIR/deaf ] && [ -f DIR/etc/sshd_config.d/10-artoo-revoked.conf ]; then r=$(sed -n 's/^RevokedKeys //p' DIR/etc/sshd_config.d/10-artoo-revoked.conf); fi\necho \"port 22\"\necho \"revokedkeys $r\"\n" },
    };
    const local = struct {
        fn f(al: std.mem.Allocator, text: []const u8, d: []const u8) ![]const u8 {
            const x = try std.mem.replaceOwned(u8, al, text, "/etc/ssh/", try std.fmt.allocPrint(al, "{s}/etc/", .{d}));
            return std.mem.replaceOwned(u8, al, x, "DIR", d);
        }
    }.f;
    for (tools) |t| try tmp.dir.writeFile(testing.io, .{ .sub_path = try std.fmt.allocPrint(a, "bin/{s}", .{t[0]}), .data = try local(a, t[1], dir), .flags = .{ .permissions = .executable_file } });
    const path = try std.fmt.allocPrint(a, "PATH={s}/bin:/usr/bin:/bin:/usr/sbin:/sbin", .{dir});
    const sh = struct {
        fn f(al: std.mem.Allocator, p: []const u8, script: []const u8, args: []const []const u8) !proc.Result {
            return (proc.Runner{}).run(testing.io, al, try std.mem.concat(al, []const u8, &.{ &.{ "/usr/bin/env", p, "/bin/sh", "-c", script, "sh" }, args }), null);
        }
    }.f;
    const revoke = try local(a, revoke_script, dir);
    const read = try local(a, keys.read_script, dir);
    const old = keys.parseLine(samples.three).?;
    const args = [_][]const u8{ "artoo", old.kind, old.blob, forget_script };
    const file = "home/.ssh/authorized_keys";
    const before = "# " ++ samples.three ++ "\n" ++ samples.one ++ " me\nfrom=\"10.0.0.0/8\" " ++ samples.three ++ " old one\n" ++ samples.two ++ "\n" ++ samples.three;
    const list = "etc/artoo-revoked-keys";

    // sshd does not take the drop-in: everything as it was.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = file, .data = before });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "deaf", .data = "" });
    const deaf = try sh(a, path, revoke, &args);
    try testing.expectEqual(@as(?u8, 3), deaf.code);
    try testing.expectError(error.FileNotFound, tmp.dir.access(testing.io, list, .{}));
    try testing.expectError(error.FileNotFound, tmp.dir.access(testing.io, "etc/sshd_config.d/10-artoo-revoked.conf", .{}));
    try testing.expectEqualStrings(before, try tmp.dir.readFileAlloc(testing.io, file, a, .limited(4096)));
    try tmp.dir.deleteFile(testing.io, "deaf");

    // Twice: the second run finds nothing left to do.
    for (0..2) |_| {
        const r = try sh(a, path, revoke, &args);
        if (r.code != 0) std.debug.print("{s}\n", .{r.stderr});
        try testing.expectEqual(@as(?u8, 0), r.code);
        try testing.expectEqualStrings(samples.three ++ "\n", try tmp.dir.readFileAlloc(testing.io, list, a, .limited(4096)));
        try testing.expectEqualStrings("# " ++ samples.three ++ "\n" ++ samples.one ++ " me\n" ++ samples.two ++ "\n", try tmp.dir.readFileAlloc(testing.io, file, a, .limited(4096)));
    }
    try expectAll(try tmp.dir.readFileAlloc(testing.io, "calls", a, .limited(4096)), &.{"reload ssh.service"});

    // What verify then reads.
    const said = try sh(a, path, read, &.{"artoo"});
    try testing.expectEqual(@as(?u8, 0), said.code);
    const s = (try keys.parseState(a, said.stdout)).?;
    try testing.expect(s.present and s.isRevoked(old) and !s.keys.has(old));
    try testing.expectEqual(@as(usize, 2), s.keys.keys.len);

    // Never the last key: revoked, but the file is left alone.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = file, .data = samples.three ++ " old\n" });
    const last = try sh(a, path, revoke, &args);
    try testing.expectEqual(@as(?u8, 5), last.code);
    try testing.expectEqualStrings(samples.three ++ " old\n", try tmp.dir.readFileAlloc(testing.io, file, a, .limited(4096)));

    // A line sshd cannot read never reaches the list.
    const cut = try sh(a, path, revoke, &.{ "artoo", "ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIAEC", forget_script });
    try testing.expectEqual(@as(?u8, 3), cut.code);
    try testing.expectEqualStrings(samples.three ++ "\n", try tmp.dir.readFileAlloc(testing.io, list, a, .limited(4096)));

    // authorized_keys that is no file: refused, not waited for.
    try tmp.dir.deleteFile(testing.io, file);
    try tmp.dir.createDirPath(testing.io, file);
    const odd = try sh(a, path, read, &.{"artoo"});
    try testing.expectEqual(@as(?u8, 1), odd.code);
    try expectAll(odd.stderr, &.{"authorized_keys is not a regular file"});
}
