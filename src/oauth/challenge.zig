//! Bearer challenges (RFC 6750 §3): a resource server's `WWW-Authenticate`
//! answer written, and read by a client, with RFC 9728's
//! `resource_metadata` (§5.1) and the scope a step-up asks for. The
//! challenge syntax itself is `uplink.wire.auth`'s.
const std = @import("std");
const wire = @import("uplink.wire");
const errors = @import("errors.zig");

/// A Bearer challenge's parameters, or a DPoP challenge's (RFC 9449 §7.1),
/// which has the same ones and `algs`.
pub const Bearer = struct {
    /// The scheme written: `Bearer`, or `DPoP` for a resource that takes
    /// DPoP-bound tokens.
    scheme: Scheme = .bearer,
    realm: ?[]const u8 = null,
    /// `invalid_request` (400), `invalid_token` (401) or
    /// `insufficient_scope` (403); null when the request had no token.
    @"error": ?errors.Code = null,
    error_description: ?[]const u8 = null,
    error_uri: ?[]const u8 = null,
    /// The scope the resource needs, space-separated.
    scope: ?[]const u8 = null,
    /// RFC 9728 §5.1: where the resource's metadata is.
    resource_metadata: ?[]const u8 = null,
    /// RFC 9449 §7.1: the DPoP algorithms the resource accepts,
    /// space-separated; written for `DPoP` only.
    algs: ?[]const u8 = null,
    /// RFC 9470 §3, with `insufficient_user_authentication`: the
    /// authentication context classes the resource takes, space-separated in
    /// its order of preference, and how many seconds ago the user may have
    /// signed in at most. For the next authorization request, as they are
    /// (`authorize.Request.acr_values`, `max_age`).
    acr_values: ?[]const u8 = null,
    max_age: ?u32 = null,

    pub const Scheme = enum {
        bearer,
        dpop,

        pub fn name(s: Scheme) []const u8 {
            return switch (s) {
                .bearer => "Bearer",
                .dpop => "DPoP",
            };
        }
    };
};

pub const ReadError = error{
    /// A `WWW-Authenticate` value that is not a list of challenges.
    MalformedChallenge,
    OutOfMemory,
};

/// The first Bearer challenge in a response's `WWW-Authenticate` values, or
/// null when none is Bearer. Strings live in `arena`.
pub fn read(arena: std.mem.Allocator, values: []const []const u8) ReadError!?Bearer {
    return readScheme(arena, values, .bearer);
}

/// The first challenge of `scheme` (Bearer, or DPoP: RFC 9449 §7.1) in a
/// response's `WWW-Authenticate` values, or null when there is none.
/// Strings live in `arena`.
pub fn readScheme(arena: std.mem.Allocator, values: []const []const u8, scheme: Bearer.Scheme) ReadError!?Bearer {
    for (values) |value| {
        const challenges = try wire.auth.parse(arena, value);
        for (challenges) |c| {
            if (!std.ascii.eqlIgnoreCase(c.name, scheme.name())) continue;
            // An unquoted value is a slice of the header's own text, which
            // lives no longer than its response.
            return .{
                .scheme = scheme,
                .@"error" = if (c.param("error")) |name| errors.Code.parse(name) else null,
                .realm = try kept(arena, c.param("realm")),
                .error_description = try kept(arena, c.param("error_description")),
                .error_uri = try kept(arena, c.param("error_uri")),
                .scope = try kept(arena, c.param("scope")),
                .resource_metadata = try kept(arena, c.param("resource_metadata")),
                .algs = try kept(arena, c.param("algs")),
                .acr_values = try kept(arena, c.param("acr_values")),
                // A number that is none asks for nothing a client could do.
                .max_age = if (c.param("max_age")) |text| std.fmt.parseUnsigned(u32, text, 10) catch null else null,
            };
        }
    }
    return null;
}

/// The challenge that says why a resource refused a request: the first
/// Bearer one when it names an error, else the first DPoP one when that does.
/// With no error in either, the first Bearer one, else the first DPoP one;
/// null when there is neither. A resource that takes both schemes writes a
/// challenge for each and names the error in the one the token came by
/// (RFC 9449 §7.1); where its metadata is holds for both, and is taken from
/// the other when only that one says. Strings live in `arena`.
pub fn readRefusal(arena: std.mem.Allocator, values: []const []const u8) ReadError!?Bearer {
    const bearer = try readScheme(arena, values, .bearer);
    const dpop = try readScheme(arena, values, .dpop);
    var said = bearer orelse return dpop;
    var other = dpop orelse return bearer;
    if (said.@"error" == null and other.@"error" != null) std.mem.swap(Bearer, &said, &other);
    if (said.resource_metadata == null) said.resource_metadata = other.resource_metadata;
    return said;
}

fn kept(arena: std.mem.Allocator, value: ?[]const u8) std.mem.Allocator.Error!?[]const u8 {
    return try arena.dupe(u8, value orelse return null);
}

pub const WriteError = std.Io.Writer.Error || error{
    /// A value with a `"`, a `\` or a byte outside printable ASCII, which RFC
    /// 6750 §3 does not allow in a parameter.
    InvalidValue,
    /// `error` is `other`: name a registered code.
    InvalidError,
};

/// Writes the `WWW-Authenticate` value of `challenge`: `Bearer` and its
/// parameters, quoted.
pub fn write(w: *std.Io.Writer, challenge: Bearer) WriteError!void {
    try w.writeAll(challenge.scheme.name());
    var first = true;
    if (challenge.realm) |v| try param(w, &first, "realm", v);
    if (challenge.@"error") |code| {
        if (code == .other) return error.InvalidError;
        try param(w, &first, "error", @tagName(code));
    }
    if (challenge.error_description) |v| try param(w, &first, "error_description", v);
    if (challenge.error_uri) |v| try param(w, &first, "error_uri", v);
    if (challenge.scope) |v| try param(w, &first, "scope", v);
    if (challenge.resource_metadata) |v| try param(w, &first, "resource_metadata", v);
    if (challenge.scheme == .dpop) if (challenge.algs) |v| try param(w, &first, "algs", v);
    if (challenge.acr_values) |v| try param(w, &first, "acr_values", v);
    if (challenge.max_age) |seconds| {
        var digits: [10]u8 = undefined;
        try param(w, &first, "max_age", digits[0..std.fmt.printInt(&digits, seconds, 10, .lower, .{})]);
    }
}

fn param(w: *std.Io.Writer, first: *bool, name: []const u8, value: []const u8) WriteError!void {
    for (value) |c| if (c < 0x20 or c > 0x7e or c == '"' or c == '\\') return error.InvalidValue;
    try w.writeAll(if (first.*) " " else ", ");
    first.* = false;
    try w.print("{s}=\"{s}\"", .{ name, value });
}

/// Writes the scope to ask for in a step-up: what was asked before, then
/// what the challenge needs that it lacks, each once, space-separated. The
/// grant then covers both, so a step-up never drops a scope already held.
pub fn writeStepUp(w: *std.Io.Writer, previous: ?[]const u8, needed: []const u8) std.Io.Writer.Error!void {
    var first = true;
    var it = std.mem.tokenizeScalar(u8, previous orelse "", ' ');
    while (it.next()) |s| {
        if (seenBefore(previous.?, it.index - s.len, s)) continue;
        try word(w, &first, s);
    }
    var more = std.mem.tokenizeScalar(u8, needed, ' ');
    while (more.next()) |s| {
        if (contains(previous orelse "", s) or seenBefore(needed, more.index - s.len, s)) continue;
        try word(w, &first, s);
    }
}

fn word(w: *std.Io.Writer, first: *bool, s: []const u8) std.Io.Writer.Error!void {
    if (!first.*) try w.writeByte(' ');
    first.* = false;
    try w.writeAll(s);
}

/// Whether `scope`, a space-separated list, contains `s`.
pub fn contains(scope: []const u8, s: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, scope, ' ');
    while (it.next()) |t| if (std.mem.eql(u8, t, s)) return true;
    return false;
}

fn seenBefore(list: []const u8, at: usize, s: []const u8) bool {
    return contains(list[0..at], s);
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a Bearer challenge is read among others, its error and metadata kept" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const b = (try read(arena.allocator(), &.{
        "Basic realm=\"x\"",
        "Bearer error=\"insufficient_scope\", scope=\"files:read files:write\", resource_metadata=\"https://rs.example/.well-known/oauth-protected-resource/mcp\"",
    })).?;
    try expect.equal(errors.Code.insufficient_scope, b.@"error".?);
    try testing.expectEqualStrings("files:read files:write", b.scope.?);
    try testing.expectEqualStrings("https://rs.example/.well-known/oauth-protected-resource/mcp", b.resource_metadata.?);
    const bare = (try read(arena.allocator(), &.{"bearer"})).?;
    try expect.equal(@as(?errors.Code, null), bare.@"error");
    try expect.equal(@as(?Bearer, null), try read(arena.allocator(), &.{"Basic realm=\"x\""}));
    try expect.failure(error.MalformedChallenge, read(arena.allocator(), &.{"Bearer error=\"x"}));
    const dpop = (try readScheme(arena.allocator(), &.{"Bearer, DPoP error=\"use_dpop_nonce\", algs=\"ES256\""}, .dpop)).?;
    try expect.equal(errors.Code.use_dpop_nonce, dpop.@"error".?);
    try testing.expectEqualStrings("ES256", dpop.algs.?);
}

test "a refusal is the challenge that names the error, whichever its scheme" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const both = (try readRefusal(a, &.{"Bearer resource_metadata=\"https://rs.example/m\", DPoP error=\"insufficient_scope\", scope=\"admin\", algs=\"ES256\""})).?;
    try expect.equal(Bearer.Scheme.dpop, both.scheme);
    try testing.expectEqualStrings("admin", both.scope.?);
    try testing.expectEqualStrings("https://rs.example/m", both.resource_metadata.?);
    try expect.equal(Bearer.Scheme.bearer, (try readRefusal(a, &.{ "DPoP algs=\"ES256\"", "Bearer error=\"invalid_token\"" })).?.scheme);
    try expect.equal(Bearer.Scheme.bearer, (try readRefusal(a, &.{ "DPoP algs=\"ES256\"", "Bearer" })).?.scheme);
    try expect.equal(Bearer.Scheme.dpop, (try readRefusal(a, &.{"DPoP algs=\"ES256\""})).?.scheme);
    try expect.equal(@as(?Bearer, null), try readRefusal(a, &.{"Basic realm=\"x\""}));
}

test "a challenge read outlives the header it came in" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const header = try testing.allocator.dupe(u8, "Bearer error=insufficient_scope, scope=admin, realm=api, resource_metadata=\"https://rs.example/m\"");
    const b = read: {
        defer testing.allocator.free(header);
        defer @memset(header, '#');
        break :read (try read(arena.allocator(), &.{header})).?;
    };
    try expect.equal(errors.Code.insufficient_scope, b.@"error".?);
    try testing.expectEqualStrings("admin", b.scope.?);
    try testing.expectEqualStrings("api", b.realm.?);
    try testing.expectEqualStrings("https://rs.example/m", b.resource_metadata.?);
}

test "a challenge is written quoted, and refuses what it cannot quote" {
    var buffer: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try write(&w, .{ .resource_metadata = "https://rs.example/.well-known/oauth-protected-resource" });
    try testing.expectEqualStrings("Bearer resource_metadata=\"https://rs.example/.well-known/oauth-protected-resource\"", w.buffered());
    w = .fixed(&buffer);
    try write(&w, .{ .realm = "example", .@"error" = .insufficient_scope, .scope = "a b" });
    try testing.expectEqualStrings("Bearer realm=\"example\", error=\"insufficient_scope\", scope=\"a b\"", w.buffered());
    w = .fixed(&buffer);
    try write(&w, .{});
    try testing.expectEqualStrings("Bearer", w.buffered());
    w = .fixed(&buffer);
    try write(&w, .{ .scheme = .dpop, .@"error" = .use_dpop_nonce, .algs = "ES256 EdDSA" });
    try testing.expectEqualStrings("DPoP error=\"use_dpop_nonce\", algs=\"ES256 EdDSA\"", w.buffered());
    try expect.failure(error.InvalidValue, write(&w, .{ .error_description = "say \"hi\"" }));
    try expect.failure(error.InvalidError, write(&w, .{ .@"error" = .other }));
    // What is written reads back.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    w = .fixed(&buffer);
    try write(&w, .{ .@"error" = .invalid_token, .error_description = "expired", .resource_metadata = "https://rs.example/m" });
    const back = (try read(arena.allocator(), &.{w.buffered()})).?;
    try expect.equal(errors.Code.invalid_token, back.@"error".?);
    try testing.expectEqualStrings("expired", back.error_description.?);
}

test "a step-up keeps what was asked and adds what is needed, each once" {
    var buffer: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try writeStepUp(&w, "a b", "b c c d");
    try testing.expectEqualStrings("a b c d", w.buffered());
    w = .fixed(&buffer);
    try writeStepUp(&w, null, "x  y x");
    try testing.expectEqualStrings("x y", w.buffered());
    w = .fixed(&buffer);
    try writeStepUp(&w, "a a", "");
    try testing.expectEqualStrings("a", w.buffered());
}

test "RFC 9470 §3's challenges are written and read" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var buffer: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try write(&w, .{ .@"error" = .insufficient_user_authentication, .error_description = "A different authentication level is required", .acr_values = "myACR" });
    try testing.expectEqualStrings("Bearer error=\"insufficient_user_authentication\", error_description=\"A different authentication level is required\", acr_values=\"myACR\"", w.buffered());
    const level = (try readRefusal(a, &.{w.buffered()})).?;
    try expect.equal(errors.Code.insufficient_user_authentication, level.@"error".?);
    try testing.expectEqualStrings("myACR", level.acr_values.?);
    try expect.equal(@as(?u32, null), level.max_age);
    w = .fixed(&buffer);
    try write(&w, .{ .@"error" = .insufficient_user_authentication, .max_age = 5 });
    try testing.expectEqualStrings("Bearer error=\"insufficient_user_authentication\", max_age=\"5\"", w.buffered());
    try expect.equal(@as(?u32, 5), (try readRefusal(a, &.{w.buffered()})).?.max_age);
    w = .fixed(&buffer);
    try write(&w, .{ .max_age = std.math.maxInt(u32) });
    try testing.expectEqualStrings("Bearer max_age=\"4294967295\"", w.buffered());
    for ([_][]const u8{ "Bearer max_age=\"-1\"", "Bearer max_age=\"4294967296\"", "Bearer max_age=\"\"", "Bearer max_age=soon" }) |line| {
        try expect.equal(@as(?u32, null), (try readRefusal(a, &.{line})).?.max_age);
    }
}
