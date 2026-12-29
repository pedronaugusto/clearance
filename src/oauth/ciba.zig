//! Client-Initiated Backchannel Authentication (OpenID Connect CIBA Core
//! 1.0): a client that knows who the user is asks the provider to have them
//! approve on their own device, with no browser of the client's. The
//! authentication request, its answer read into an `Authorization` or the
//! server's error, and the ping that says the user has answered. The token
//! request is `token.Grant.ciba`. Tokens pushed to the client (§5's push
//! mode) are not read.
const std = @import("std");
const time = @import("clearance").time;
const aegis = @import("aegis");
const strand = @import("strand");
const clearance = @import("clearance");
const form = @import("uplink.wire").form;
const client_auth = @import("client_auth.zig");
const errors = @import("errors.zig");
const pkce = @import("pkce.zig");
const Scratch = @import("scratch.zig").Scratch;

/// The grant type the tokens are asked for with (§10.1).
pub const grant_type = "urn:openid:params:grant-type:ciba";

/// The interval when the answer names none (§7.3).
pub const default_interval = 5;

/// The longest `client_notification_token` (§7.1).
pub const max_notification_token = 1024;

/// The shortest one taken: 128 bits (§7.1) are 22 characters of base64url.
pub const min_notification_token = 22;

/// Who is asked to approve: exactly one hint (§7.1).
pub const Hint = union(enum) {
    /// What the provider knows the user by: an email address, a phone
    /// number, an account number.
    login_hint: []const u8,
    /// A token about the user, of a kind the provider and the client agreed
    /// on.
    login_hint_token: []const u8,
    /// An ID token the provider gave the client for this user before.
    id_token_hint: []const u8,
};

/// What the client asks for (§7.1).
pub const Request = struct {
    hint: Hint,
    /// Space-separated, `openid` among them.
    scope: []const u8 = "openid",
    /// The authentication context classes asked for, space-separated, in
    /// order of preference.
    acr_values: ?[]const u8 = null,
    /// Shown on both devices, so that the user sees that they belong
    /// together: short and plain.
    binding_message: ?[]const u8 = null,
    /// A secret between the user and the provider, for a client registered
    /// with `backchannel_user_code_parameter`.
    user_code: ?[]const u8 = null,
    /// Seconds the request should live, at least 1; the server's own when
    /// null.
    requested_expiry: ?u32 = null,
    /// Ping mode: what the provider presents when it calls the client
    /// (`readPing`), a b64token of `min_notification_token` to
    /// `max_notification_token` characters, new for each request.
    client_notification_token: ?[]const u8 = null,
    /// Any further parameters, written last.
    extra: []const form.Pair = &.{},
    /// Set for a client that registered
    /// `backchannel_authentication_request_signing_alg`: the parameters go
    /// as one JWT signed with this key (§7.1.1), never a client secret's.
    signed: ?client_auth.PrivateKeyJwt = null,
};

pub const RequestError = client_auth.Error || error{
    /// A scope without `openid`, an expiry of 0, a notification token that
    /// is no b64token or of another length, and for a signed request an
    /// HMAC signer, text that is not UTF-8, or a parameter named twice or
    /// as one of the JWT's own claims.
    InvalidRequest,
};

/// The authentication request, authenticated as `client` says.
pub fn request(gpa: std.mem.Allocator, io: std.Io, client: client_auth.Client, ask: Request, context: client_auth.Context) RequestError!client_auth.FormRequest {
    try check(ask);
    var digits: [10]u8 = undefined;
    // At most seven of its own.
    var pairs: client_auth.Fields = try .init(gpa, 7 + ask.extra.len);
    defer pairs.deinit(gpa);
    pairs.add(&.{.{ .name = "scope", .value = ask.scope }});
    switch (ask.hint) {
        inline else => |value, tag| pairs.add(&.{.{ .name = @tagName(tag), .value = value }}),
    }
    inline for (.{ "client_notification_token", "acr_values", "binding_message", "user_code" }) |name| {
        if (@field(ask, name)) |value| pairs.add(&.{.{ .name = name, .value = value }});
    }
    if (ask.requested_expiry) |seconds| pairs.add(&.{.{ .name = "requested_expiry", .value = digits[0..std.fmt.printInt(&digits, seconds, 10, .lower, .{})] }});
    pairs.add(ask.extra);
    const signing = ask.signed orelse return client_auth.formRequest(gpa, io, client, pairs.items(), context);
    var object = aegis.SecretBytes.init(gpa, 1024) catch return error.OutOfMemory;
    defer object.deinit(gpa);
    try sign(gpa, io, &object, client.id, pairs.items(), signing, context);
    // Nothing beside the JWT but the client's authentication (§7.1.1).
    return client_auth.formRequest(gpa, io, client, &.{.{ .name = "request", .value = object.expose() }}, context);
}

fn check(ask: Request) error{InvalidRequest}!void {
    var scopes = std.mem.tokenizeScalar(u8, ask.scope, ' ');
    while (scopes.next()) |scope| {
        if (std.mem.eql(u8, scope, "openid")) break;
    } else return error.InvalidRequest;
    if (ask.requested_expiry) |seconds| if (seconds == 0) return error.InvalidRequest;
    if (ask.client_notification_token) |token| {
        if (token.len < min_notification_token or token.len > max_notification_token) return error.InvalidRequest;
        const bare = std.mem.trimEnd(u8, token, "=");
        if (bare.len == 0) return error.InvalidRequest;
        // RFC 6750 §2.1's b64token.
        for (bare) |c| if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "-._~+/", c) == null) return error.InvalidRequest;
    }
}

/// The claims a signed request has beside its parameters (§7.1.1).
const own_claims = [_][]const u8{ "iss", "aud", "iat", "nbf", "exp", "jti" };

/// Writes the parameters into `out` as a JWT the client signs. Each is a
/// string, `requested_expiry` too, as §7.1.1 lets it be.
fn sign(gpa: std.mem.Allocator, io: std.Io, out: *aegis.SecretBytes, client_id: []const u8, pairs: []const form.Pair, signing: client_auth.PrivateKeyJwt, context: client_auth.Context) RequestError!void {
    // An asymmetric algorithm (§7.1.1): a secret's MAC would say no more
    // than the client's own authentication.
    if (signing.signer.algorithm().family() == .hmac) return error.InvalidRequest;
    for (pairs, 0..) |pair, i| {
        for (own_claims) |name| if (std.mem.eql(u8, pair.name, name)) return error.InvalidRequest;
        for (pairs[0..i]) |earlier| if (std.mem.eql(u8, pair.name, earlier.name)) return error.InvalidRequest;
    }
    var claims = aegis.SecretBytes.init(gpa, 1024) catch return error.OutOfMemory;
    defer claims.deinit(gpa);
    var body: aegis.SecretBytes.Writer = .init(&claims, gpa);
    writeClaims(io, &body.interface, client_id, pairs, signing.lifetime, context) catch |err| return switch (err) {
        error.WriteFailed => error.OutOfMemory,
        // strand refuses text that is not UTF-8.
        else => error.InvalidRequest,
    };
    body.interface.flush() catch return error.OutOfMemory;
    var w: aegis.SecretBytes.Writer = .init(out, gpa);
    clearance.jws.sign(gpa, io, &w.interface, .{ .kid = signing.kid }, claims.expose(), signing.signer) catch |err| return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        error.InvalidKey => error.InvalidKey,
        error.InvalidHeader => error.InvalidRequest,
        // The payload is encoded, so any is good.
        error.SigningFailed, error.InvalidPayload => error.SigningFailed,
    };
    w.interface.flush() catch return error.OutOfMemory;
}

fn writeClaims(io: std.Io, w: *std.Io.Writer, client_id: []const u8, pairs: []const form.Pair, lifetime: std.Io.Duration, context: client_auth.Context) !void {
    const now: time.NumericDate = .fromRaw(time.unixSeconds(context.now));
    var jti: [pkce.length]u8 = undefined;
    pkce.random(io, &jti);
    var open = try strand.json.writeObjectOpen(w, .{
        .iss = client_id,
        .aud = context.issuer,
        .iat = now.raw(),
        .nbf = now.raw(),
        .exp = now.saturatingAdd(time.wholeSeconds(lifetime, .down)).raw(),
        .jti = @as([]const u8, &jti),
    }, .{});
    for (pairs) |pair| try open.member(pair.name, pair.value);
    try open.close();
}

/// What the server answered (§7.3), owned. Whoever holds the id and the
/// client's credentials gets the tokens: it lives in memory `deinit` wipes.
pub const Authorization = struct {
    /// What the token request carries.
    auth_req_id: []const u8,
    /// When the request expires, in seconds since the epoch.
    expires_at: i64,
    /// Seconds to wait between token requests: at least 1.
    interval: u32,
    /// Private: holds the string above.
    storage: aegis.SecretBytes,
    /// What the secret bytes were allocated with, which frees them.
    gpa: std.mem.Allocator,

    pub fn deinit(a: *Authorization) void {
        a.storage.deinit(a.gpa);
        a.* = undefined;
    }

    /// Whether the request has expired at `now`: a new one is due.
    pub fn expired(a: *const Authorization, now: std.Io.Timestamp) bool {
        return time.unixSeconds(now) >= a.expires_at;
    }
};

/// The backchannel authentication endpoint's answer.
pub const Response = union(enum) {
    authorization: Authorization,
    refused: errors.ErrorResponse,
};

pub const ReadOptions = struct {
    /// The moment the answer arrived: `expires_in` counts from it.
    now: std.Io.Timestamp,
    max_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
};

pub const ReadError = error{
    TooLarge,
    /// A success that is not an answer to the request: not a JSON object, a
    /// required member missing or of the wrong type, a member twice, an
    /// `auth_req_id` with a character §7.3 does not allow, an `expires_in`
    /// of 0.
    InvalidResponse,
    /// Neither a success nor an OAuth error body.
    UnexpectedStatus,
} || std.mem.Allocator.Error;

const Wire = struct {
    auth_req_id: []const u8,
    expires_in: u63,
    interval: ?u32 = null,
};

/// Reads the backchannel authentication endpoint's answer: a 2xx as an
/// `Authorization`, any other status as the server's error when the body is
/// one (§13).
pub fn readAuthorization(gpa: std.mem.Allocator, status: u16, body: []const u8, options: ReadOptions) ReadError!Response {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    if (status < 200 or status > 299) {
        if (errors.readJson(body)) |e| return .{ .refused = e };
        return error.UnexpectedStatus;
    }
    var scratch: Scratch = undefined;
    try scratch.init(gpa, body.len);
    defer scratch.deinit();
    const wire = strand.json.parseLeaky(Wire, scratch.allocator(), body, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    if (!isRequestId(wire.auth_req_id) or wire.expires_in == 0) return error.InvalidResponse;
    const id = wire.auth_req_id;
    var storage = aegis.SecretBytes.init(gpa, id.len) catch return error.OutOfMemory;
    // glint-ignore: Z026 -- the capacity was just allocated at this length
    storage.resizeWithinCapacity(id.len) catch unreachable;
    const kept = storage.exposeMut()[0..id.len];
    @memcpy(kept, id);
    const now: i64 = time.unixSeconds(options.now);
    return .{ .authorization = .{
        .auth_req_id = kept,
        .expires_at = now +| @as(i64, wire.expires_in),
        .interval = @max(1, wire.interval orelse default_interval),
        .storage = storage,
        .gpa = gpa,
    } };
}

/// §7.3's characters, so that no reader decodes one differently.
fn isRequestId(text: []const u8) bool {
    for (text) |c| if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, ".-_", c) == null) return false;
    return text.len != 0;
}

/// The provider's word that the user has answered (§10.2), not yet known to
/// be the provider's: `answers` says so.
pub const Ping = struct {
    /// The request it is about.
    auth_req_id: []const u8,
    /// The bearer value it came with; null without one.
    presented: ?[]const u8,

    /// Whether this is the ping of the request `auth_req_id` made with the
    /// notification token `token`: compared in time that does not depend on
    /// where they differ. Answer 204 when it is, 401 when it is not, and
    /// ask for the tokens only when it is.
    pub fn answers(p: *const Ping, auth_req_id: []const u8, token: []const u8) bool {
        const presented = p.presented orelse return false;
        const right_token = pkce.same(presented, token);
        const right_request = pkce.same(p.auth_req_id, auth_req_id);
        return right_token and right_request;
    }
};

pub const PingOptions = struct {
    max_bytes: aegis.units.Bytes(usize) = .literal("8KiB"),
};

pub const ReadPingError = error{
    TooLarge,
    /// Not a JSON object with an `auth_req_id`. Answer 400.
    InvalidPing,
} || std.mem.Allocator.Error;

/// Reads the POST to the client's notification endpoint: its `Authorization`
/// value and its JSON body. Find the request by `auth_req_id`, then hold the
/// ping to it with `Ping.answers`. Strings live in `arena` or borrow from
/// `authorization` and `body`.
pub fn readPing(arena: std.mem.Allocator, authorization: ?[]const u8, body: []const u8, options: PingOptions) ReadPingError!Ping {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    const Body = struct { auth_req_id: []const u8 };
    const wire = strand.json.parseLeaky(Body, arena, body, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidPing,
    };
    if (!isRequestId(wire.auth_req_id)) return error.InvalidPing;
    return .{ .auth_req_id = wire.auth_req_id, .presented = if (authorization) |value| bearerOf(value) else null };
}

/// What follows `Bearer`: compared whole, so its syntax is not looked at.
fn bearerOf(value: []const u8) ?[]const u8 {
    const space = std.mem.findScalar(u8, value, ' ') orelse return null;
    if (!std.ascii.eqlIgnoreCase(value[0..space], "bearer")) return null;
    return std.mem.trimStart(u8, value[space..], " ");
}

const testing = std.testing;
const expect = @import("shakedown").expect;

const test_context: client_auth.Context = .{ .issuer = "https://server.example.com", .now = aegis.units.Instant(.real, .second, i64).fromRaw(1_700_000_000).toTimestamp() };

test "the request names one user and carries what was asked" {
    var r = try request(testing.allocator, testing.io, .{ .id = "s6BhdRkqt3" }, .{
        .hint = .{ .login_hint = "jane@example.com" },
        .scope = "openid email",
        .client_notification_token = "8d67dc78-7faa-4d41-aabd-67707b374255",
        .binding_message = "W4SCT",
        .requested_expiry = 4294967295,
        .extra = &.{.{ .name = "tenant", .value = "t" }},
    }, test_context);
    defer r.deinit();
    try testing.expectEqualStrings("scope=openid+email&login_hint=jane%40example.com&client_notification_token=8d67dc78-7faa-4d41-aabd-67707b374255&binding_message=W4SCT&requested_expiry=4294967295&tenant=t&client_id=s6BhdRkqt3", r.body.expose());
    var other = try request(testing.allocator, testing.io, .{ .id = "c" }, .{ .hint = .{ .id_token_hint = "a.b.c" }, .acr_values = "x y", .user_code = "1234" }, test_context);
    defer other.deinit();
    try testing.expectEqualStrings("scope=openid&id_token_hint=a.b.c&acr_values=x+y&user_code=1234&client_id=c", other.body.expose());
}

test "a request the specification does not allow is refused before it is sent" {
    const hint: Hint = .{ .login_hint = "u" };
    const cases = [_]Request{
        .{ .hint = hint, .scope = "email openidx" },
        .{ .hint = hint, .scope = "" },
        .{ .hint = hint, .requested_expiry = 0 },
        // 21 characters are 126 bits at most.
        .{ .hint = hint, .client_notification_token = "aaaaaaaaaaaaaaaaaaaaa" },
        .{ .hint = hint, .client_notification_token = "8d67dc78 7faa-4d41-aabd-67707b374255" },
        .{ .hint = hint, .client_notification_token = "8d67dc78=7faa-4d41-aabd-67707b374255" },
        .{ .hint = hint, .client_notification_token = "========================" },
    };
    for (cases) |ask| try expect.failure(error.InvalidRequest, request(testing.allocator, testing.io, .{ .id = "c" }, ask, test_context));
    try expect.failure(error.OutOfMemory, request(testing.failing_allocator, testing.io, .{ .id = "c" }, .{ .hint = hint }, test_context));
}

/// RFC 7515 A.3's P-256 key, with a name.
const es256_private = "{\"kid\":\"k1\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\",\"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"}";

test "a signed request is one JWT with every parameter, and nothing beside it" {
    const gpa = testing.allocator;
    var private = try clearance.jwk.PrivateKey.parse(gpa, es256_private, .{});
    defer private.deinit();
    const signing: client_auth.PrivateKeyJwt = .{ .signer = try .fromJwk(&private, null), .kid = "k1" };
    var ask: Request = .{ .hint = .{ .login_hint_token = "l.h.t" }, .binding_message = "W4SCT \"now\"", .requested_expiry = 120, .signed = signing };
    var r = try request(gpa, testing.io, .{ .id = "s6BhdRkqt3" }, ask, test_context);
    defer r.deinit();
    const body = r.body.expose();
    try testing.expect(std.mem.startsWith(u8, body, "request="));
    try testing.expect(std.mem.endsWith(u8, body, "&client_id=s6BhdRkqt3"));
    try expect.equal(@as(usize, 1), std.mem.count(u8, body, "&"));
    const object = body["request=".len..std.mem.findScalar(u8, body, '&').?];
    const Claims = struct { scope: []const u8, login_hint_token: []const u8, binding_message: []const u8, requested_expiry: []const u8 };
    var scratch: [4096]u8 = undefined;
    const v = try clearance.jwt.verify(Claims, object, &.{private.public}, .{
        .algorithms = &.{.es256},
        .issuer = "s6BhdRkqt3",
        .audience = "https://server.example.com",
        .required = .{ .iss = true, .aud = true, .exp = true, .iat = true, .nbf = true, .jti = true },
    }, test_context.now, &scratch);
    try testing.expectEqualStrings("openid", v.claims.scope);
    try testing.expectEqualStrings("l.h.t", v.claims.login_hint_token);
    try testing.expectEqualStrings("W4SCT \"now\"", v.claims.binding_message);
    try testing.expectEqualStrings("120", v.claims.requested_expiry);
    try expect.equal(@as(?i64, 1_700_000_060), v.registered.exp);

    // A parameter that would stand beside a claim of the same name.
    for ([_][]const u8{ "iss", "exp", "scope" }) |name| {
        ask.extra = &.{.{ .name = name, .value = "x" }};
        try expect.failure(error.InvalidRequest, request(gpa, testing.io, .{ .id = "c" }, ask, test_context));
    }
    ask.extra = &.{.{ .name = "x", .value = "\xff" }};
    try expect.failure(error.InvalidRequest, request(gpa, testing.io, .{ .id = "c" }, ask, test_context));
    ask.extra = &.{};
    const secret: [32]u8 = @splat(7);
    ask.signed = .{ .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } } };
    try expect.failure(error.InvalidRequest, request(gpa, testing.io, .{ .id = "c" }, ask, test_context));
}

test "§7.3's answer is read: expiry from now, the interval 5 when absent and never 0" {
    const at: ReadOptions = .{ .now = .{ .nanoseconds = 100 * std.time.ns_per_s } };
    var response = try readAuthorization(testing.allocator, 200, "{\"auth_req_id\":\"1c266114-a1be-4252-8ad1-04986c5b9ac1\",\"expires_in\":120,\"interval\":2}", at);
    defer response.authorization.deinit();
    const a = &response.authorization;
    try testing.expectEqualStrings("1c266114-a1be-4252-8ad1-04986c5b9ac1", a.auth_req_id);
    try expect.equal(@as(i64, 220), a.expires_at);
    try expect.equal(@as(u32, 2), a.interval);
    try testing.expect(!a.expired(.{ .nanoseconds = 219 * std.time.ns_per_s }));
    try testing.expect(a.expired(.{ .nanoseconds = 220 * std.time.ns_per_s }));
    var plain = try readAuthorization(testing.allocator, 200, "{\"auth_req_id\":\"a\",\"expires_in\":120}", at);
    defer plain.authorization.deinit();
    try expect.equal(@as(u32, 5), plain.authorization.interval);
    var zero = try readAuthorization(testing.allocator, 200, "{\"auth_req_id\":\"a\",\"expires_in\":120,\"interval\":0}", at);
    defer zero.authorization.deinit();
    try expect.equal(@as(u32, 1), zero.authorization.interval);
    try expect.failure(error.OutOfMemory, readAuthorization(testing.failing_allocator, 200, "{\"auth_req_id\":\"a\",\"expires_in\":120}", at));
}

test "an answer that is not one is refused, an error is the server's" {
    const at: ReadOptions = .{ .now = .{ .nanoseconds = 0 } };
    for ([_][]const u8{
        "{\"expires_in\":120}",
        "{\"auth_req_id\":\"\",\"expires_in\":120}",
        "{\"auth_req_id\":\"a b\",\"expires_in\":120}",
        "{\"auth_req_id\":\"a&scope=x\",\"expires_in\":120}",
        "{\"auth_req_id\":\"a\"}",
        "{\"auth_req_id\":\"a\",\"expires_in\":0}",
        "{\"auth_req_id\":\"a\",\"expires_in\":\"120\"}",
        "{\"auth_req_id\":\"a\",\"auth_req_id\":\"b\",\"expires_in\":120}",
        "[]",
    }) |body| try expect.failure(error.InvalidResponse, readAuthorization(testing.allocator, 200, body, at));
    try expect.failure(error.UnexpectedStatus, readAuthorization(testing.allocator, 502, "<html>", at));
    try expect.failure(error.TooLarge, readAuthorization(testing.allocator, 200, "{}", .{ .now = at.now, .max_bytes = .literal("1B") }));
    const refused = try readAuthorization(testing.allocator, 400, "{\"error\":\"unknown_user_id\",\"error_description\":\"Unknown user\"}", at);
    try expect.equal(errors.Code.unknown_user_id, refused.refused.code);
}

test "§10.2's ping is the provider's only with the request's own token" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const id = "1c266114-a1be-4252-8ad1-04986c5b9ac1";
    const token = "8d67dc78-7faa-4d41-aabd-67707b374255";
    const body = "{\"auth_req_id\":\"" ++ id ++ "\"}";
    const ping = try readPing(a, "Bearer " ++ token, body, .{});
    try testing.expectEqualStrings(id, ping.auth_req_id);
    try testing.expect(ping.answers(id, token));
    try testing.expect(!ping.answers("another", token));
    try testing.expect(!ping.answers(id, "8d67dc78-7faa-4d41-aabd-67707b374256"));
    try testing.expect((try readPing(a, "bearer  " ++ token, body, .{})).answers(id, token));
    for ([_]?[]const u8{ null, "", "Bearer", "Bearer ", "Basic " ++ token, token }) |authorization| {
        try testing.expect(!(try readPing(a, authorization, body, .{})).answers(id, token));
    }
    for ([_][]const u8{ "", "{}", "[]", "{\"auth_req_id\":1}", "{\"auth_req_id\":\"\"}", "{\"auth_req_id\":\"a\\nb\"}" }) |bad| {
        try expect.failure(error.InvalidPing, readPing(a, "Bearer " ++ token, bad, .{}));
    }
    try expect.failure(error.TooLarge, readPing(a, null, body, .{ .max_bytes = .literal("8B") }));
}
