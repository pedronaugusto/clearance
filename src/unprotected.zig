//! An unprotected header of a JWS or a JWE in the JSON serializations (RFC
//! 7515 §7.2.1, RFC 7516 §7.2.1): one JSON object, no name in it twice, and
//! none of its names in another header of the same signature or recipient.
const std = @import("std");
const aegis = @import("aegis");
const strand = @import("strand");

/// The most members an unprotected header holds. Every one is looked for in
/// the other headers before any key is, so the bound keeps that work in
/// proportion to the document's length.
pub const max_members = 64;

pub const Error = error{
    /// Not one JSON object, more than `max_members` members, or a name twice
    /// in it or in both headers.
    InvalidHeader,
    OutOfMemory,
};

/// The names of an unprotected header, unescaped.
pub const Names = struct {
    buffer: [max_members][]const u8,
    len: usize,
    /// Where the names written with an escape are unescaped.
    unescaped: []u8,

    /// Reads the names of `header`, a JSON text, which outlives them. Only a
    /// header with an escape in it takes memory, its own length of `gpa`'s,
    /// which `deinit` gives back.
    pub fn read(names: *Names, gpa: std.mem.Allocator, header: []const u8) Error!void {
        const escapes = std.mem.findScalar(u8, header, '\\') != null;
        names.len = 0;
        names.unescaped = if (escapes) try gpa.alloc(u8, header.len) else &.{};
        errdefer names.deinit(gpa);
        var free = names.unescaped;
        var members: strand.json.Members = undefined;
        members.init(header, .{});
        while (members.next() catch return error.InvalidHeader) |m| {
            for (names.slice()) |earlier| if (m.is(earlier)) return error.InvalidHeader;
            if (names.len == max_members) return error.InvalidHeader;
            names.buffer[names.len] = if (m.escaped) unescaped: {
                const name = m.nameInto(free) catch aegis.assert.never("the names of a header, as written and so unescaped, are together shorter than it");
                free = free[name.len..];
                break :unescaped name;
            } else m.name;
            names.len += 1;
        }
        _ = members.finish() catch return error.InvalidHeader;
    }

    pub fn deinit(names: *Names, gpa: std.mem.Allocator) void {
        gpa.free(names.unescaped);
        names.* = undefined;
    }

    pub fn slice(names: *const Names) []const []const u8 {
        return names.buffer[0..names.len];
    }

    /// Checks that `other`, another header's JSON text, holds none of the
    /// names, in one pass over it.
    pub fn disjointFrom(names: *const Names, other: []const u8) error{InvalidHeader}!void {
        var members: strand.json.Members = undefined;
        members.init(other, .{});
        while (members.next() catch return error.InvalidHeader) |m| {
            for (names.slice()) |name| if (m.is(name)) return error.InvalidHeader;
        }
    }
};

const expect = @import("shakedown").expect;

test "an unprotected header's names are its own, however they are written" {
    const gpa = std.testing.allocator;
    var names: Names = undefined;
    const long = "https://schemas.example.com/2026/identity/claims/tenant-region-code/of-the-signer";
    try names.read(gpa, "{\"k\\u0069d\":\"a\",\"" ++ long ++ "\":1}");
    defer names.deinit(gpa);
    try expect.equal(@as(usize, 2), names.slice().len);
    try std.testing.expectEqualStrings("kid", names.slice()[0]);
    try std.testing.expectEqualStrings(long, names.slice()[1]);
    try names.disjointFrom("{\"alg\":\"HS256\"}");
    try expect.failure(error.InvalidHeader, names.disjointFrom("{\"alg\":\"HS256\",\"kid\":\"b\"}"));
    try expect.failure(error.InvalidHeader, names.disjointFrom("{\"\\u006bid\":\"b\"}"));
    for ([_][]const u8{ "", "7", "{", "{} x", "{\"a\":1},\"b\":2", "{\"a\":1,\"a\":2}", "{\"a\":1,\"\\u0061\":2}" }) |text| {
        var refused: Names = undefined;
        try expect.failure(error.InvalidHeader, refused.read(gpa, text));
    }
}

test "an unprotected header holds as many members as the bound, and no more" {
    const gpa = std.testing.allocator;
    for ([_]usize{ max_members, max_members + 1 }) |count| {
        var text: std.Io.Writer.Allocating = .init(gpa);
        defer text.deinit();
        try text.writer.writeByte('{');
        for (0..count) |i| {
            if (i != 0) try text.writer.writeByte(',');
            try text.writer.print("\"m{d}\":0", .{i});
        }
        try text.writer.writeByte('}');
        var names: Names = undefined;
        const read = names.read(gpa, text.written());
        if (count > max_members) {
            try expect.failure(error.InvalidHeader, read);
        } else {
            try read;
            names.deinit(gpa);
        }
    }
}
