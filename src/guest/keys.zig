//! The guest user's SSH keys: the lines of an `authorized_keys` file,
//! sshd's list of revoked keys that artoo keeps on a guest, and the one
//! read of both. Keys are compared by their key material, never by their
//! comment, which anyone can write.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// sshd's `RevokedKeys` file as artoo writes it: one `TYPE BLOB` a line.
pub const revoked_path = "/etc/ssh/artoo-revoked-keys";
/// The drop-in that makes sshd read it.
pub const dropin_path = "/etc/ssh/sshd_config.d/10-artoo-revoked.conf";

pub const Key = struct {
    kind: []const u8,
    /// The key itself, base64.
    blob: []const u8,
    comment: []const u8 = "",
    /// The line starts with options (`from=`, `command=`, ...).
    options: bool = false,

    pub fn same(x: Key, y: Key) bool {
        return std.mem.eql(u8, x.blob, y.blob);
    }

    /// `SHA256:...` as `ssh-keygen -l` prints it.
    pub fn fingerprint(x: Key, a: Allocator) ![]const u8 {
        const raw = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(x.blob));
        try std.base64.standard.Decoder.decode(raw, x.blob);
        var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
        const enc = std.base64.standard_no_pad.Encoder;
        const text = try a.alloc(u8, enc.calcSize(digest.len));
        return std.fmt.allocPrint(a, "SHA256:{s}", .{enc.encode(text, &digest)});
    }

    /// `COMMENT (SHA256:...)`, the comment cut to a line's worth. The
    /// comment is the guest's text: clean it before printing.
    pub fn label(x: Key, a: Allocator) ![]const u8 {
        const fp = try x.fingerprint(a);
        if (x.comment.len == 0) return fp;
        return std.fmt.allocPrint(a, "{s} ({s})", .{ x.comment[0..@min(x.comment.len, 40)], fp });
    }
};

/// The key types OpenSSH reads, each with the fields after the type name
/// in its blob (ed25519's one field is 32 bytes).
const kinds = [_]struct { []const u8, usize }{
    .{ "ssh-ed25519", 1 },
    .{ "ssh-rsa", 2 },
    .{ "ecdsa-sha2-nistp256", 2 },
    .{ "ecdsa-sha2-nistp384", 2 },
    .{ "ecdsa-sha2-nistp521", 2 },
    .{ "sk-ssh-ed25519@openssh.com", 2 },
    .{ "sk-ecdsa-sha2-nistp256@openssh.com", 3 },
};

/// Whether `blob` is base64 of a whole key of type `kind`. A line that only
/// looks like a key must not pass: in the list of revoked keys it would make
/// sshd refuse every key.
fn valid(kind: []const u8, blob: []const u8) bool {
    const fields = for (kinds) |x| {
        if (std.mem.eql(u8, kind, x[0])) break x[1];
    } else return false;
    var buf: [8192]u8 = undefined;
    const size = std.base64.standard.Decoder.calcSizeForSlice(blob) catch return false;
    if (size > buf.len) return false;
    std.base64.standard.Decoder.decode(buf[0..size], blob) catch return false;
    var rest: []const u8 = buf[0..size];
    var n: usize = 0;
    while (rest.len > 0) : (n += 1) {
        if (rest.len < 4) return false;
        const len = std.mem.readInt(u32, rest[0..4], .big);
        if (len == 0 or len > rest.len - 4) return false;
        const field = rest[4..][0..len];
        if (n == 0 and !std.mem.eql(u8, field, kind)) return false;
        if (n == 1 and std.mem.endsWith(u8, fieldKind(kind), "ed25519") and len != 32) return false;
        rest = rest[4 + len ..];
    }
    return n == fields + 1;
}

/// `kind` without `@openssh.com`.
fn fieldKind(kind: []const u8) []const u8 {
    return kind[0 .. std.mem.findScalar(u8, kind, '@') orelse kind.len];
}

fn keyAt(text: []const u8, options: bool) ?Key {
    const t = std.mem.trim(u8, text, " \t\r");
    const k_end = std.mem.findAny(u8, t, " \t") orelse return null;
    const rest = std.mem.trimStart(u8, t[k_end..], " \t");
    const b_end = std.mem.findAny(u8, rest, " \t") orelse rest.len;
    if (!valid(t[0..k_end], rest[0..b_end])) return null;
    return .{ .kind = t[0..k_end], .blob = rest[0..b_end], .comment = std.mem.trim(u8, rest[b_end..], " \t"), .options = options };
}

/// The key on one `authorized_keys` line; null when sshd would not accept it.
pub fn parseLine(line: []const u8) ?Key {
    const t = std.mem.trim(u8, line, " \t\r");
    if (keyAt(t, false)) |x| return x;
    // Options come first: up to the first blank outside double quotes.
    var quoted = false;
    var i: usize = 0;
    while (i < t.len) : (i += 1) {
        if (t[i] == '\\' and i + 1 < t.len and t[i + 1] == '"') {
            i += 1;
        } else if (t[i] == '"') {
            quoted = !quoted;
        } else if (!quoted and (t[i] == ' ' or t[i] == '\t')) return keyAt(t[i..], true);
    }
    return null;
}

pub const Parsed = struct {
    keys: []const Key = &.{},
    /// Lines that are neither blank, a comment nor a key.
    bad: usize = 0,

    pub fn has(p: Parsed, x: Key) bool {
        for (p.keys) |y| if (x.same(y)) return true;
        return false;
    }
};

pub fn parse(a: Allocator, text: []const u8) !Parsed {
    var out: std.ArrayList(Key) = .empty;
    var bad: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const t = std.mem.trim(u8, line, " \t\r");
        if (t.len == 0 or t[0] == '#') continue;
        if (parseLine(t)) |x| try out.append(a, x) else bad += 1;
    }
    return .{ .keys = out.items, .bad = bad };
}

/// What a guest holds, as `read_script` prints it.
pub const State = struct {
    /// The guest user's `~/.ssh/authorized_keys`.
    keys: Parsed = .{},
    /// `~/.ssh/authorized_keys2`, which sshd reads too, has content.
    second: bool = false,
    /// The file sshd takes revoked keys from; null when none.
    revocations: ?[]const u8 = null,
    /// That file exists. Without it sshd refuses every key.
    present: bool = false,
    /// artoo's list; null when the guest has none.
    revoked: ?Parsed = null,

    /// sshd reads artoo's list.
    pub fn inForce(s: State) bool {
        const p = s.revocations orelse return false;
        return s.present and std.mem.eql(u8, p, revoked_path);
    }

    pub fn isRevoked(s: State, x: Key) bool {
        const list = s.revoked orelse return false;
        return list.has(x);
    }

    /// Keys that log in: in the file, and not refused by the list in force.
    pub fn working(s: State, except: ?Key) usize {
        var n: usize = 0;
        for (s.keys.keys) |x| {
            if (except) |e| if (x.same(e)) continue;
            if (!(s.inForce() and s.isRevoked(x))) n += 1;
        }
        return n;
    }
};

/// Run as root with the guest user's name as `$1`. The user's own file
/// comes last and is read as the user: its content can neither pass for
/// one of the lines above it nor make root read another file, and a file
/// that never ends does not hold the read up. sshd is asked for the guest
/// user, so a `Match` block about that user counts.
pub const read_script =
    \\u=$1
    \\list=
++ revoked_path ++ "\n" ++
    \\h=$(getent passwd "$u" | cut -d: -f6)
    \\[ -d "$h" ] || { echo 'no home for the guest user' >&2; exit 1; }
    \\c=$(sshd -G -T -C "user=$u,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22" 2>/dev/null) || { echo 'sshd -G failed' >&2; exit 1; }
    \\p=$(printf '%s\n' "$c" | sed -n 's/^[Rr]evoked[Kk]eys //p' | head -n 1)
    \\printf 'sshd %s\n' "${p:-none}"
    \\if [ -f "$p" ]; then echo 'file yes'; else echo 'file no'; fi
    \\if [ -f "$list" ]; then echo 'list yes'; else echo 'list no'; fi
    \\if [ -s "$h/.ssh/authorized_keys2" ]; then echo 'second yes'; else echo 'second no'; fi
    \\echo '==revoked=='
    \\if [ -f "$list" ]; then cat "$list" || exit 1; fi
    \\echo
    \\echo '==keys=='
    \\runuser -u "$u" -- sh -c '[ -e "$1" ] || exit 0; [ -f "$1" ] || { echo "authorized_keys is not a regular file" >&2; exit 1; }; timeout 5 head -c 262144 "$1"' sh "$h/.ssh/authorized_keys"
    \\
;

const keys_mark = "\n==keys==\n";
const revoked_mark = "\n==revoked==\n";

/// Null when `out` is not `read_script`'s answer.
pub fn parseState(a: Allocator, out: []const u8) !?State {
    const k_at = std.mem.find(u8, out, keys_mark) orelse return null;
    const r_at = std.mem.find(u8, out[0..k_at], revoked_mark) orelse return null;
    var s: State = .{};
    var seen: usize = 0;
    var listed = false;
    var lines = std.mem.splitScalar(u8, out[0..r_at], '\n');
    while (lines.next()) |line| {
        const sp = std.mem.findScalar(u8, line, ' ') orelse return null;
        const value = std.mem.trim(u8, line[sp + 1 ..], " \r");
        const yes = std.mem.eql(u8, value, "yes");
        const field = line[0..sp];
        if (std.mem.eql(u8, field, "sshd")) {
            s.revocations = if (std.mem.eql(u8, value, "none")) null else value;
        } else if (std.mem.eql(u8, field, "file")) {
            s.present = yes;
        } else if (std.mem.eql(u8, field, "list")) {
            listed = yes;
        } else if (std.mem.eql(u8, field, "second")) {
            s.second = yes;
        } else return null;
        seen += 1;
    }
    if (seen != 4) return null;
    if (listed) s.revoked = try parse(a, out[r_at + revoked_mark.len .. k_at]);
    s.keys = try parse(a, out[k_at + keys_mark.len ..]);
    return s;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// Three keys no one holds, for tests here and in the commands.
pub const samples = struct {
    pub const one = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
    pub const two = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";
    pub const three = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD";
};

test "parseLine: options, comments and what sshd would not accept" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const plain = parseLine(samples.one ++ " me@mac book\r").?;
    try testing.expectEqualStrings("me@mac book", plain.comment);
    try testing.expect(!plain.options);
    const limited = parseLine("from=\"192.168.1.0/24\",command=\"echo \\\"a b\\\"\" " ++ samples.one).?;
    try testing.expect(limited.options and limited.same(plain));
    try testing.expectEqualStrings("", limited.comment);
    for ([_][]const u8{
        "",
        "ssh-ed25519",
        "ssh-ed25519 AAAAkey me",
        // A type that is not the key's own.
        "ssh-rsa " ++ samples.one["ssh-ed25519 ".len..],
        "command=\"unclosed " ++ samples.one,
        // Cut short, with bytes after the key, broken base64 far in, and a
        // type sshd no longer reads.
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEC phone",
        samples.one ++ "AAAA",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=AAA",
        "ssh-dss AAAAB3NzaC1kc3MAAAABAQAAAAEBAAAAAQEAAAABAQ==",
        "not a key at all",
    }) |line| try testing.expect(parseLine(line) == null);
    // ssh-keygen -lf of the same line.
    try testing.expectEqualStrings("SHA256:RXm/ruZ0eTzRXKwi1AQEDynB0VgHQ2ac9KPSFdf/YnA", try plain.fingerprint(a));
    try testing.expectEqualStrings("me@mac book (SHA256:RXm/ruZ0eTzRXKwi1AQEDynB0VgHQ2ac9KPSFdf/YnA)", try plain.label(a));
}

test "parse: blanks and comments are skipped, other lines counted" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const p = try parse(arena.allocator(), "# mine\n\n" ++ samples.one ++ " a\nnonsense\n  " ++ samples.two ++ "\n");
    try testing.expectEqual(@as(usize, 2), p.keys.len);
    try testing.expectEqual(@as(usize, 1), p.bad);
    try testing.expect(p.has(parseLine(samples.two).?) and !p.has(parseLine(samples.three).?));
}

test "parseState: the user's file cannot pass for what root read" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const s = (try parseState(a, "sshd " ++ revoked_path ++ "\nfile yes\nlist yes\nsecond no\n==revoked==\n" ++ samples.three ++ "\n\n==keys==\n" ++ samples.one ++ " a\n" ++ samples.three ++ " old\n\n==keys==\nsshd none\nlist no\n")).?;
    try testing.expect(s.inForce() and s.isRevoked(parseLine(samples.three).?));
    try testing.expectEqual(@as(usize, 2), s.keys.keys.len);
    try testing.expectEqual(@as(usize, 3), s.keys.bad);
    try testing.expectEqual(@as(usize, 1), s.working(null));
    try testing.expectEqual(@as(usize, 0), s.working(parseLine(samples.one).?));
    const bare = (try parseState(a, "sshd none\nfile no\nlist no\nsecond yes\n==revoked==\n\n==keys==\n")).?;
    try testing.expect(bare.revocations == null and bare.revoked == null and bare.second and !bare.inForce());
    try testing.expect(try parseState(a, "") == null);
    try testing.expect(try parseState(a, "sshd none\n==revoked==\n\n==keys==\n") == null);
}
