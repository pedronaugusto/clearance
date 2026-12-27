//! A resource server's check in its two steps: the token, once per request;
//! then the scopes, as often as the request asks.
const std = @import("std");
const uplink = @import("uplink");
const clearance = @import("clearance");
const oauth = @import("../../oauth.zig");

const testing = std.testing;
const expect = @import("shakedown").expect;
const Io = std.Io;
const bearer = oauth.bearer;

const private_jwk = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\",\"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"}";
const resource = "https://rs.example/mcp";

/// An introspection endpoint on 127.0.0.1 whose answer is `body`, and which
/// counts how often it was asked.
const Authority = struct {
    handler: uplink.server.Handler = .{ .handleFn = call },
    http: uplink.Server,
    listener: Io.net.Server,
    serving: Io.Future(uplink.Server.ServeError!void),
    url_buffer: [64]u8 = undefined,
    url: []const u8 = "",
    body: []const u8,
    asked: std.atomic.Value(u32) = .init(0),

    fn start(a: *Authority, io: Io, body: []const u8) !void {
        a.* = .{ .http = undefined, .listener = undefined, .serving = undefined, .body = body };
        a.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        a.url = try std.mem.print(&a.url_buffer, "http://127.0.0.1:{d}/introspect", .{a.listener.socket.address.getPort()});
        a.http = .init(testing.allocator, &a.handler, .{});
        a.serving = io.concurrent(uplink.Server.serve, .{ &a.http, io, &a.listener }) catch return error.SkipZigTest;
    }

    fn stop(a: *Authority, io: Io) void {
        a.http.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        a.serving.await(io) catch {};
        a.http.deinit(io);
        a.listener.deinit(io);
    }

    fn call(h: *uplink.server.Handler, io: Io, request: *uplink.server.Request, response: *uplink.server.Response) anyerror!void {
        _ = request;
        const a: *Authority = @alignCast(@fieldParentPtr("handler", h));
        _ = a.asked.fetchAdd(1, .monotonic);
        try response.header("Content-Type", "application/json");
        return response.send(io, a.body);
    }
};

test "a token is verified once, and its scopes are asked for any number of times without the network" {
    const gpa = testing.allocator;
    const io = testing.io;
    var private = try clearance.jwk.PrivateKey.parse(gpa, private_jwk, .{});
    defer private.deinit();
    var session: oauth.dpop.Session = .init(try .fromJwk(&private, null));
    var jkt: [43]u8 = undefined;
    _ = clearance.base64url.encodeInto(&jkt, &session.thumbprint());
    var body_buffer: [256]u8 = undefined;
    var authority: Authority = undefined;
    try authority.start(io, try std.mem.print(&body_buffer, "{{\"active\":true,\"sub\":\"u1\",\"scope\":\"mcp files:read\",\"aud\":\"{s}\",\"cnf\":{{\"jkt\":\"{s}\"}}}}", .{ resource, jkt }));
    defer authority.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    // No answer is kept, so every token asked about is a request seen.
    var introspector = try oauth.Introspector.init(gpa, authority.url, "https://as.example", .{ .id = "rs" }, .{ .max_lifetime = .zero });
    defer introspector.deinit();
    var replay: clearance.jwt.MemoryReplay = try .init(gpa, 4);
    defer replay.deinit();
    const verifier: bearer.Verifier = .{
        .source = .{ .introspection = &introspector },
        .issuer = "https://as.example",
        .resource = resource,
        .dpop = .{ .algorithms = &.{.es256}, .replay = &replay.replay },
        // The system may set its clock back between a proof and its check.
        .leeway = .fromSeconds(5),
    };
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var set = try oauth.TokenSet.init(gpa, .{ .access_token = "at", .token_type = .dpop });
    defer set.deinit();
    var h = try session.headers(gpa, io, "GET", resource, &set);
    defer h.deinit();
    const request: bearer.Request = .{ .authorization = h.authorization.expose(), .dpop = &.{h.dpop}, .url = resource };

    const p = (try verifier.verify(io, &http, arena, request)).allowed;
    try testing.expectEqualStrings("u1", p.subject.?);
    try expect.equal(bearer.Scheme.dpop, p.scheme);
    try expect.equal(@as(u32, 1), authority.asked.load(.monotonic));

    // Each asked of the principal alone: no request, no second record of the proof.
    for (0..3) |_| {
        try testing.expect(try verifier.grants(arena, &p, &.{}) == null);
        try testing.expect(try verifier.grants(arena, &p, &.{ "files:read", "mcp" }) == null);
        const missing = (try verifier.grants(arena, &p, &.{ "mcp", "files:write" })).?;
        try expect.equal(std.http.Status.forbidden, missing.status);
        // The error is in the scheme the token came with.
        try expect.equal(oauth.errors.Code.insufficient_scope, missing.dpop.?.@"error".?);
        try testing.expectEqualStrings("mcp files:write", missing.dpop.?.scope.?);
        try expect.equal(@as(?oauth.errors.Code, null), missing.challenge.@"error");
    }
    try expect.equal(@as(u32, 1), authority.asked.load(.monotonic));

    // The proof was recorded when the token was verified.
    const again = (try verifier.verify(io, &http, arena, request)).refused;
    try testing.expectEqualStrings("replay", again.dpop.?.error_description.?);
}

test "a bearer token's principal says so, and its missing scopes are a Bearer challenge" {
    const gpa = testing.allocator;
    const io = testing.io;
    var authority: Authority = undefined;
    try authority.start(io, "{\"active\":true,\"scope\":\"mcp\",\"aud\":\"" ++ resource ++ "\"}");
    defer authority.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var introspector = try oauth.Introspector.init(gpa, authority.url, "https://as.example", .{ .id = "rs" }, .{});
    defer introspector.deinit();
    const verifier: bearer.Verifier = .{ .source = .{ .introspection = &introspector }, .issuer = "https://as.example", .resource = resource };
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const p = (try verifier.verify(io, &http, arena, .{ .authorization = "Bearer at" })).allowed;
    try expect.equal(bearer.Scheme.bearer, p.scheme);
    const missing = (try verifier.grants(arena, &p, &.{"admin"})).?;
    try expect.equal(oauth.errors.Code.insufficient_scope, missing.challenge.@"error".?);
    try testing.expect(missing.dpop == null);
    // `check` is the two in turn: the same refusal, and the same principal.
    const refused = (try verifier.check(io, &http, arena, .{ .authorization = "Bearer at" }, &.{"admin"})).refused;
    try expect.equal(std.http.Status.forbidden, refused.status);
    try testing.expectEqualStrings("admin", refused.challenge.scope.?);
    try testing.expectEqualStrings("mcp", (try verifier.check(io, &http, arena, .{ .authorization = "Bearer at" }, &.{"mcp"})).allowed.scope.?);
}

test "a DPoP resource says whether it stops replay" {
    const fields = @typeInfo(bearer.Dpop).@"struct";
    const replay = std.meta.fieldIndex(bearer.Dpop, "replay").?;
    try testing.expect(comptime (fields.field_attrs[replay].default_value_ptr == null));
}
