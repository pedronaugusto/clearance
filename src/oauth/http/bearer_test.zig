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
    content_type: []const u8 = "application/json",
    /// Whether the last request accepted `content_type`, and nothing else.
    accepted: std.atomic.Value(bool) = .init(false),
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
        const a: *Authority = @alignCast(@fieldParentPtr("handler", h));
        _ = a.asked.fetchAdd(1, .monotonic);
        a.accepted.store(std.mem.eql(u8, request.headers.get("accept") orelse "", a.content_type), .monotonic);
        try response.header("Content-Type", a.content_type);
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

/// A set of the one public key of `private`, under the `kid` `1`.
fn publish(gpa: std.mem.Allocator, private: *const clearance.jwk.PrivateKey) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try clearance.jwk.writeSet(&out.writer, &.{private.public});
    return out.toOwnedSlice();
}

/// `Bearer` and an access token of `issuer` for `audience`, signed by `private`.
fn authorizationOf(arena: std.mem.Allocator, private: *const clearance.jwk.PrivateKey, issuer: []const u8, audience: []const u8) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    try out.writer.writeAll("Bearer ");
    const now = Io.Clock.real.now(testing.io).toSeconds();
    try clearance.jwt.sign(arena, testing.io, &out.writer, .{ .typ = "at+jwt", .kid = "1" }, .{
        .iss = issuer,
        .aud = audience,
        .sub = "u1",
        .client_id = "app",
        .scope = "mcp",
        .iat = now,
        .exp = now + 300,
        .jti = "j1",
        .tenant = "t1",
    }, try .fromJwk(private, null));
    return out.written();
}

test "a token of a further issuer is checked with that issuer's keys and no other's" {
    const gpa = testing.allocator;
    const io = testing.io;
    var one = try clearance.jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .es256 }, .kid = "1" });
    defer one.deinit();
    var two = try clearance.jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .es256 }, .kid = "1" });
    defer two.deinit();
    const first_set = try publish(gpa, &one);
    defer gpa.free(first_set);
    const second_set = try publish(gpa, &two);
    defer gpa.free(second_set);
    var first: Authority = undefined;
    try first.start(io, first_set);
    defer first.stop(io);
    var second: Authority = undefined;
    try second.start(io, second_set);
    defer second.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var first_keys = try oauth.RemoteKeySet.init(gpa, first.url, .{});
    defer first_keys.deinit();
    var second_keys = try oauth.RemoteKeySet.init(gpa, second.url, .{});
    defer second_keys.deinit();
    const verifier: bearer.Verifier = .{
        .source = .{ .keys = .{ .set = &first_keys, .algorithms = &.{.es256} } },
        .issuer = "https://one.example",
        .resource = resource,
        .other_resources = &.{"https://rs.example/"},
        .issuers = &.{.{ .issuer = "https://two.example", .set = &second_keys, .algorithms = &.{.es256}, .audience = "api://rs" }},
    };
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const Case = struct { signer: *const clearance.jwk.PrivateKey, issuer: []const u8, audience: []const u8, refused: ?[]const u8 };
    for ([_]Case{
        .{ .signer = &one, .issuer = "https://one.example", .audience = resource, .refused = null },
        .{ .signer = &one, .issuer = "https://one.example", .audience = "https://rs.example/", .refused = null },
        .{ .signer = &two, .issuer = "https://two.example", .audience = "api://rs", .refused = null },
        // Either issuer signing for the other, though both keys are called `1`.
        .{ .signer = &two, .issuer = "https://one.example", .audience = resource, .refused = "signature" },
        .{ .signer = &one, .issuer = "https://two.example", .audience = "api://rs", .refused = "signature" },
        // The other issuer's name for this resource.
        .{ .signer = &one, .issuer = "https://one.example", .audience = "api://rs", .refused = "audience" },
        .{ .signer = &two, .issuer = "https://two.example", .audience = resource, .refused = "audience" },
        // An issuer the resource does not have is the first one's to refuse.
        .{ .signer = &two, .issuer = "https://three.example", .audience = resource, .refused = "signature" },
    }) |case| {
        const outcome = try verifier.verify(io, &http, arena, .{ .authorization = try authorizationOf(arena, case.signer, case.issuer, case.audience) });
        if (case.refused) |why| {
            try testing.expectEqualStrings(why, outcome.refused.challenge.error_description.?);
        } else {
            try testing.expectEqualStrings(case.issuer, outcome.allowed.issuer);
            try testing.expectEqualStrings("u1", outcome.allowed.subject.?);
        }
    }
}

test "the caller's claims come beside the principal, from a JWT and from introspection, or the token is refused by the claim's name" {
    const gpa = testing.allocator;
    const io = testing.io;
    var private = try clearance.jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .es256 }, .kid = "1" });
    defer private.deinit();
    const set = try publish(gpa, &private);
    defer gpa.free(set);
    var publisher: Authority = undefined;
    try publisher.start(io, set);
    defer publisher.stop(io);
    var authority: Authority = undefined;
    try authority.start(io, "{\"active\":true,\"sub\":\"u2\",\"aud\":\"" ++ resource ++ "\",\"tenant\":\"t2\"}");
    defer authority.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var keys = try oauth.RemoteKeySet.init(gpa, publisher.url, .{});
    defer keys.deinit();
    var introspector = try oauth.Introspector.init(gpa, authority.url, "https://as.example", .{ .id = "rs" }, .{});
    defer introspector.deinit();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const Mine = struct { tenant: []const u8 };
    const Other = struct { tenant: u32 };
    const Absent = struct { plan: []const u8 };
    const sources = [_]bearer.Source{ .{ .keys = .{ .set = &keys, .algorithms = &.{.es256} } }, .{ .introspection = &introspector } };
    for (sources, [_][]const u8{ "u1", "u2" }, [_][]const u8{ "t1", "t2" }) |source, subject, tenant| {
        const verifier: bearer.Verifier = .{ .source = source, .issuer = "https://as.example", .resource = resource };
        const request: bearer.Request = .{ .authorization = try authorizationOf(arena, &private, "https://as.example", resource) };
        const allowed = (try verifier.verifyClaims(Mine, io, &http, arena, request)).allowed;
        try testing.expectEqualStrings(subject, allowed.principal.subject.?);
        try testing.expectEqualStrings(tenant, allowed.claims.tenant);
        // Kept answers have every member too.
        try testing.expectEqualStrings(tenant, (try verifier.verifyClaims(Mine, io, &http, arena, request)).allowed.claims.tenant);
        const mistyped = (try verifier.verifyClaims(Other, io, &http, arena, request)).refused;
        try expect.equal(std.http.Status.unauthorized, mistyped.status);
        try testing.expectEqualStrings("claim tenant", mistyped.challenge.error_description.?);
        const absent = (try verifier.verifyClaims(Absent, io, &http, arena, request)).refused;
        try testing.expectEqualStrings("claim plan", absent.challenge.error_description.?);
        // A token refused is refused for that, whatever it claims.
        const elsewhere: bearer.Verifier = .{ .source = source, .issuer = "https://as.example", .resource = "https://other.example" };
        const refused = (try elsewhere.verifyClaims(Absent, io, &http, arena, request)).refused;
        try testing.expectEqualStrings("audience", refused.challenge.error_description.?);
    }
}

test "a DPoP resource says whether it stops replay" {
    const fields = @typeInfo(bearer.Dpop).@"struct";
    const replay = std.meta.fieldIndex(bearer.Dpop, "replay").?;
    try testing.expect(comptime (fields.field_attrs[replay].default_value_ptr == null));
}

test "a resource server that asks for signed introspection answers takes no others" {
    const gpa = testing.allocator;
    const io = testing.io;
    var private = try clearance.jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .es256 }, .kid = "1" });
    defer private.deinit();
    const set = try publish(gpa, &private);
    defer gpa.free(set);
    var publisher: Authority = undefined;
    try publisher.start(io, set);
    defer publisher.stop(io);
    var keys = try oauth.RemoteKeySet.init(gpa, publisher.url, .{});
    defer keys.deinit();
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var answer: std.Io.Writer.Allocating = .init(gpa);
    defer answer.deinit();
    const Answer = struct { active: bool, sub: []const u8, aud: []const u8 };
    try clearance.jwt.sign(gpa, io, &answer.writer, .{ .typ = oauth.introspection.signed_type, .kid = "1" }, .{
        .iss = @as([]const u8, "https://as.example"),
        .aud = @as([]const u8, resource),
        .iat = @as(i64, @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s))), // safe: the clock's seconds fit
        .token_introspection = @as(Answer, .{ .active = true, .sub = "u1", .aud = resource }),
    }, .{ .private = .{ .alg = .es256, .key = private.key } });

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // The same JWT, for this resource server and for another.
    for ([_][]const u8{ resource, "https://other.example" }) |audience| {
        var authority: Authority = undefined;
        try authority.start(io, answer.written());
        defer authority.stop(io);
        authority.content_type = "application/token-introspection+jwt";
        var introspector = try oauth.Introspector.init(gpa, authority.url, "https://as.example", .{ .id = "rs" }, .{ .signed = .{ .keys = &keys, .algorithms = &.{.es256}, .audience = audience, .leeway = .fromSeconds(5) } });
        defer introspector.deinit();
        if (std.mem.eql(u8, audience, resource)) {
            const read = try introspector.introspect(io, &http, arena, "t");
            try testing.expectEqualStrings("u1", read.introspected.sub.?);
            // Kept as an unsigned one is.
            _ = try introspector.introspect(io, &http, arena, "t");
            try expect.equal(@as(u32, 1), authority.asked.load(.monotonic));
        } else {
            try expect.failure(error.InvalidSignature, introspector.introspect(io, &http, arena, "t"));
        }
        try testing.expect(authority.accepted.load(.monotonic));
    }
    var plain: Authority = undefined;
    try plain.start(io, "{\"active\":true}");
    defer plain.stop(io);
    var introspector = try oauth.Introspector.init(gpa, plain.url, "https://as.example", .{ .id = "rs" }, .{ .signed = .{ .keys = &keys, .algorithms = &.{.es256}, .audience = resource } });
    defer introspector.deinit();
    try expect.failure(error.WrongForm, introspector.introspect(io, &http, arena, "t"));
}

test "a sign-in too weak or too old is a 401 that says what is asked (RFC 9470)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var authority: Authority = undefined;
    try authority.start(io, "{\"active\":true,\"aud\":\"" ++ resource ++ "\",\"acr\":\"silver\",\"auth_time\":1700000000}");
    defer authority.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var introspector = try oauth.Introspector.init(gpa, authority.url, "https://as.example", .{ .id = "rs" }, .{});
    defer introspector.deinit();
    const verifier: bearer.Verifier = .{ .source = .{ .introspection = &introspector }, .issuer = "https://as.example", .resource = resource, .leeway = .fromSeconds(2) };
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // The second time from the answers kept.
    _ = try verifier.verify(io, &http, arena, .{ .authorization = "Bearer at" });
    const p = (try verifier.verify(io, &http, arena, .{ .authorization = "Bearer at" })).allowed;
    const at = struct {
        fn at(seconds: i96) Io.Timestamp {
            return .{ .nanoseconds = seconds * std.time.ns_per_s };
        }
    }.at;

    for ([_]bearer.Authentication{
        .{},
        .{ .acr_values = &.{ "gold", "silver" } },
        .{ .max_age = .fromSeconds(60) },
        .{ .acr_values = &.{"silver"}, .max_age = .fromSeconds(60) },
    }) |required| {
        // 60 seconds after the sign-in, and the leeway more.
        try testing.expect(try verifier.authenticated(arena, &p, required, at(1_700_000_062)) == null);
    }
    var buffer: [256]u8 = undefined;
    for ([_]bearer.Authentication{
        .{ .acr_values = &.{ "platinum", "gold" } },
        .{ .max_age = .fromSeconds(60) },
        .{ .acr_values = &.{"silver"}, .max_age = .fromSeconds(60) },
    }, [_][]const u8{
        "Bearer error=\"insufficient_user_authentication\", acr_values=\"platinum gold\"",
        "Bearer error=\"insufficient_user_authentication\", max_age=\"60\"",
        "Bearer error=\"insufficient_user_authentication\", acr_values=\"silver\", max_age=\"60\"",
    }) |required, header| {
        const refused = (try verifier.authenticated(arena, &p, required, at(1_700_000_063))).?;
        try expect.equal(std.http.Status.unauthorized, refused.status);
        var w: Io.Writer = .fixed(&buffer);
        try refused.write(&w);
        try testing.expectEqualStrings(header, w.buffered());
    }
    // A token that says neither meets neither.
    const silent: bearer.Principal = .{ .scheme = .bearer };
    try testing.expect(try verifier.authenticated(arena, &silent, .{}, at(0)) == null);
    try testing.expect(try verifier.authenticated(arena, &silent, .{ .acr_values = &.{"silver"} }, at(0)) != null);
    try testing.expect(try verifier.authenticated(arena, &silent, .{ .max_age = .max }, at(0)) != null);
}
