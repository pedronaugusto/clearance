//! Token introspection (RFC 7662): a resource server asks the authorization
//! server what a token is. The request is a form request with the resource
//! server's own credentials; the answer is read and its claims checked by
//! type, as a JWT's are. The answer may be asked for signed (RFC 9701): a
//! JWT that shows who gave it, to a resource server that must be able to show
//! it later.
const std = @import("std");
const aegis = @import("aegis");
const strand = @import("strand");
const client_auth = @import("client_auth.zig");
const errors = @import("errors.zig");
const clearance = @import("clearance");
const base64url = clearance.base64url;
const jwt = clearance.jwt;

/// The introspection request for `token` (RFC 7662 §2.1).
pub fn request(gpa: std.mem.Allocator, io: std.Io, client: client_auth.Client, token: []const u8, context: client_auth.Context) client_auth.Error!client_auth.FormRequest {
    return client_auth.formRequest(gpa, io, client, &.{
        .{ .name = "token", .value = token },
        .{ .name = "token_type_hint", .value = "access_token" },
    }, context);
}

/// What the authorization server says of a token (RFC 7662 §2.2). An
/// inactive token has nothing else worth reading.
pub const Introspection = struct {
    active: bool,
    scope: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    username: ?[]const u8 = null,
    token_type: ?[]const u8 = null,
    exp: ?i64 = null,
    iat: ?i64 = null,
    nbf: ?i64 = null,
    sub: ?[]const u8 = null,
    /// One audience or several, as a JWT's `aud`.
    aud: []const []const u8 = &.{},
    iss: ?[]const u8 = null,
    jti: ?[]const u8 = null,
    /// How the user signed in (their authentication context class) and when,
    /// in seconds since the epoch (RFC 9470 §6.2).
    acr: ?[]const u8 = null,
    auth_time: ?i64 = null,
    /// Whether the token is bound (`cnf`, RFC 7800): a DPoP or mTLS token,
    /// usable only with the binding proved.
    bound: bool = false,
    /// The DPoP key's thumbprint the binding names (`cnf.jkt`, RFC 9449
    /// §6.2), when it names one that decodes to SHA-256's length.
    jkt: ?[32]u8 = null,
    /// The client certificate's SHA-256 (`cnf`'s `x5t#S256`, RFC 8705
    /// §3.2), likewise.
    x5t_s256: ?[32]u8 = null,
    /// The whole answer, one JSON object as the server wrote it, for the
    /// members this type does not have (RFC 7662 §2.2 lets a server add its
    /// own). Empty for a token that is not active.
    json: []const u8 = "",

    /// Whether `aud` contains `value`.
    pub fn hasAudience(i: *const Introspection, value: []const u8) bool {
        for (i.aud) |a| if (std.mem.eql(u8, a, value)) return true;
        return false;
    }
};

const Wire = struct {
    active: bool,
    scope: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    username: ?[]const u8 = null,
    token_type: ?[]const u8 = null,
    exp: ?i64 = null,
    iat: ?i64 = null,
    nbf: ?i64 = null,
    sub: ?[]const u8 = null,
    aud: ?strand.json.Raw = null,
    iss: ?[]const u8 = null,
    jti: ?[]const u8 = null,
    acr: ?[]const u8 = null,
    auth_time: ?i64 = null,
    cnf: ?strand.json.Raw = null,
};

pub const Response = union(enum) {
    introspected: Introspection,
    refused: errors.ErrorResponse,
};

pub const ReadError = error{
    TooLarge,
    /// Not a JSON object with a boolean `active`; a member of the wrong type
    /// or twice.
    InvalidResponse,
    UnexpectedStatus,
} || std.mem.Allocator.Error;

pub const ReadOptions = struct {
    max_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
};

/// Reads the answer into `arena`, which owns the strings.
pub fn readResponse(arena: std.mem.Allocator, status: u16, body: []const u8, options: ReadOptions) ReadError!Response {
    if (try refusal(status, body, options)) |refused| return .{ .refused = refused };
    return .{ .introspected = try readObject(arena, try arena.dupe(u8, body)) };
}

/// The `typ` of a signed answer (RFC 9701 §5).
pub const signed_type = "token-introspection+jwt";

/// The media type that asks for a signed answer, and that one comes in (RFC
/// 9701 §4, §5).
pub const signed_media_type = "application/" ++ signed_type;

/// What a signed answer is held to.
pub const Signed = struct {
    /// What the server signs its answers with: the resource server's
    /// registered `introspection_signed_response_alg`.
    algorithms: []const clearance.Algorithm,
    /// The authorization server: the JWT's `iss`.
    issuer: []const u8,
    /// This resource server, as the authorization server knows it: the JWT's
    /// `aud` names it.
    audience: []const u8,
    /// Clock skew forgiven; at most five minutes.
    leeway: std.Io.Duration = .zero,
};

pub const SignedReadError = ReadError || error{
    /// A success in another media type: the answer was asked for signed, and
    /// is not taken otherwise.
    WrongForm,
    /// None of the keys fits the JWT: the server's set may have a new one.
    NoKey,
    /// The JWT does not verify, is of another type, or names another issuer
    /// or audience.
    InvalidSignature,
};

/// Reads a signed answer (RFC 9701 §5) into `arena`, which owns the strings:
/// a JWT one of `keys` signed, of the type `signed_type`, from the server and
/// for this resource server, its `token_introspection` the answer.
/// `content_type` is the answer's media type, without parameters. An answer
/// that is encrypted too is `InvalidSignature`: it is not read here.
pub fn readSignedResponse(arena: std.mem.Allocator, status: u16, content_type: []const u8, body: []const u8, keys: []const clearance.Key, expected: Signed, now: std.Io.Timestamp, options: ReadOptions) SignedReadError!Response {
    if (try refusal(status, body, options)) |refused| return .{ .refused = refused };
    if (!std.ascii.eqlIgnoreCase(content_type, signed_media_type)) return error.WrongForm;
    const token = std.mem.trim(u8, body, " \t\r\n");
    const verified = jwt.verify(void, token, keys, .{
        .algorithms = expected.algorithms,
        .issuer = expected.issuer,
        .audience = expected.audience,
        .typ = signed_type,
        .required = .{ .iss = true, .aud = true, .iat = true, .exp = false },
        .leeway = expected.leeway,
        .max_bytes = options.max_bytes,
    }, now, try arena.alloc(u8, clearance.jws.scratchLength(token.len))) catch |err| return switch (err) {
        error.NoKey => error.NoKey,
        error.InvalidClaims, error.MissingClaim => error.InvalidResponse,
        else => error.InvalidSignature,
    };
    const Claims = struct { token_introspection: strand.json.Raw };
    const claims = strand.json.parseLeaky(Claims, arena, verified.payload, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 32 } }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    return .{ .introspected = try readObject(arena, claims.token_introspection.bytes) };
}

/// The server's error where the answer is no success; null for one.
fn refusal(status: u16, body: []const u8, options: ReadOptions) ReadError!?errors.ErrorResponse {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    if (status >= 200 and status <= 299) return null;
    return errors.readJson(body) orelse error.UnexpectedStatus;
}

/// The answer's object, whose bytes `arena` owns.
fn readObject(arena: std.mem.Allocator, owned: []const u8) ReadError!Introspection {
    const opts: strand.json.ParseOptions = .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } };
    const wire = strand.json.parseLeaky(Wire, arena, owned, opts) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    if (!wire.active) return .{ .active = false };
    var i: Introspection = .{ .active = true, .bound = wire.cnf != null, .json = owned };
    if (wire.cnf) |raw| {
        const Confirmation = struct { jkt: ?[]const u8 = null, @"x5t#S256": ?[]const u8 = null };
        const c = raw.parse(Confirmation, arena, opts) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidResponse,
        };
        i.jkt = digest(c.jkt);
        i.x5t_s256 = digest(c.@"x5t#S256");
    }
    inline for (.{ "scope", "client_id", "username", "token_type", "exp", "iat", "nbf", "sub", "iss", "jti", "acr", "auth_time" }) |name| {
        @field(i, name) = @field(wire, name);
    }
    if (wire.aud) |raw| {
        if (raw.parse([]const u8, arena, opts)) |one| {
            i.aud = try arena.dupe([]const u8, &.{one});
        } else |not_one| {
            if (not_one == error.OutOfMemory) return error.OutOfMemory;
            i.aud = raw.parse([]const []const u8, arena, opts) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.InvalidResponse,
            };
        }
    }
    return i;
}

/// A base64url SHA-256 digest, or null when it is absent or not one.
fn digest(text: ?[]const u8) ?[32]u8 {
    return base64url.decodeExact(32, text orelse return null) catch null;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "RFC 7662 §2.2's answer is read, its audience one or several" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try readResponse(a, 200,
        \\{"active":true,"client_id":"l238j323ds-23ij4","username":"jdoe","scope":"read write dolphin","sub":"Z5O3upPC88QrAjx00dis",
        \\"aud":"https://protected.example.net/resource","iss":"https://server.example.com/","exp":1419356238,"iat":1419350238,"extension_field":"twenty-seven"}
    , .{});
    const i = r.introspected;
    try testing.expect(i.active);
    try testing.expectEqualStrings("read write dolphin", i.scope.?);
    try testing.expect(i.hasAudience("https://protected.example.net/resource"));
    try expect.equal(@as(?i64, 1419356238), i.exp);
    try testing.expect(!i.bound);
    const several = try readResponse(a, 200, "{\"active\":true,\"aud\":[\"a\",\"b\"],\"cnf\":{\"jkt\":\"x\"}}", .{});
    try testing.expect(several.introspected.hasAudience("b"));
    try testing.expect(several.introspected.bound);
    try expect.equal(@as(?[32]u8, null), several.introspected.jkt);
    const bound = try readResponse(a, 200, "{\"active\":true,\"cnf\":{\"jkt\":\"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I\"}}", .{});
    try testing.expect(bound.introspected.jkt != null);
    // A digest longer than a SHA-256 is no key's: the token stays bound, to nothing.
    const digits: [64]u8 = @splat('A');
    const long = try readResponse(a, 200, "{\"active\":true,\"cnf\":{\"jkt\":\"" ++ &digits ++ "\",\"x5t#S256\":\"" ++ &digits ++ "\"}}", .{});
    try testing.expect(long.introspected.bound);
    try expect.equal(@as(?[32]u8, null), long.introspected.jkt);
    try expect.equal(@as(?[32]u8, null), long.introspected.x5t_s256);
    try expect.failure(error.InvalidResponse, readResponse(a, 200, "{\"active\":true,\"cnf\":{\"jkt\":7}}", .{}));
    const inactive = try readResponse(a, 200, "{\"active\":false,\"scope\":\"x\"}", .{});
    try testing.expect(!inactive.introspected.active);
    try expect.equal(@as(?[]const u8, null), inactive.introspected.scope);
}

test "an answer of the wrong shape is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expect.failure(error.InvalidResponse, readResponse(a, 200, "{\"active\":\"true\"}", .{}));
    try expect.failure(error.InvalidResponse, readResponse(a, 200, "{\"scope\":\"x\"}", .{}));
    try expect.failure(error.InvalidResponse, readResponse(a, 200, "{\"active\":true,\"exp\":\"1\"}", .{}));
    try expect.failure(error.InvalidResponse, readResponse(a, 200, "{\"active\":true,\"aud\":[1]}", .{}));
    try expect.failure(error.InvalidResponse, readResponse(a, 200, "{\"active\":true,\"active\":false}", .{}));
    const refused = try readResponse(a, 401, "{\"error\":\"invalid_client\"}", .{});
    try expect.equal(errors.Code.invalid_client, refused.refused.code);
}

test "the request carries the token and the resource server's credentials" {
    var r = try request(testing.allocator, testing.io, .{ .id = "rs", .credentials = .{ .client_secret_basic = "pw" } }, "mF_9.B5f-4.1JqM", .{ .issuer = "https://as.example", .now = .{ .nanoseconds = 0 } });
    defer r.deinit();
    try testing.expectEqualStrings("token=mF_9.B5f-4.1JqM&token_type_hint=access_token", r.body.expose());
    try testing.expect(r.authorization != null);
}

test "RFC 9701 §5's signed answer: its type, issuer and audience held to, its answer read" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const secret: [32]u8 = @splat(0x21);
    const keys = [_]clearance.Key{clearance.Key.hmac(&secret)};
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_514_797_892 * std.time.ns_per_s };
    const expected: Signed = .{ .algorithms = &.{.hs256}, .issuer = "https://as.example.com/", .audience = "https://rs.example.com/resource" };
    const head = "{\"iss\":\"https://as.example.com/\",\"aud\":\"https://rs.example.com/resource\",\"iat\":1514797892";
    const good = head ++
        \\,"token_introspection":{"active":true,"iss":"https://as.example.com/","aud":"https://rs.example.com/resource",
        \\"iat":1514797822,"exp":1514797942,"client_id":"paiB2goo0a","scope":"read write dolphin","sub":"Z5O3upPC88QrAjx00dis","birthdate":"1982-02-01"}}
    ;
    const read = struct {
        fn read(gpa: std.mem.Allocator, claims: []const u8, typ: ?[]const u8, media: []const u8, with: []const clearance.Key, held: Signed, at: std.Io.Timestamp) !Response {
            var out: std.Io.Writer.Allocating = .init(gpa);
            try clearance.jws.sign(gpa, testing.io, &out.writer, .{ .typ = typ }, claims, .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
            return readSignedResponse(gpa, 200, media, out.written(), with, held, at, .{});
        }
    }.read;
    const answer = (try read(a, good, signed_type, signed_media_type, &keys, expected, now)).introspected;
    try testing.expect(answer.active);
    try testing.expectEqualStrings("read write dolphin", answer.scope.?);
    try expect.equal(@as(?i64, 1514797942), answer.exp);
    const Birth = struct { birthdate: []const u8 };
    const birth = try strand.json.parseLeaky(Birth, a, answer.json, .{ .ignore_unknown_fields = true });
    try testing.expectEqualStrings("1982-02-01", birth.birthdate);
    const inactive = try read(a, head ++ ",\"token_introspection\":{\"active\":false}}", signed_type, signed_media_type, &keys, expected, now);
    try testing.expect(!inactive.introspected.active);

    // An access token or any other JWT of the server's is no answer, and one
    // for another resource server is none to this one.
    for ([_]?[]const u8{ "at+jwt", "JWT", null }) |typ| {
        try expect.failure(error.InvalidSignature, read(a, good, typ, signed_media_type, &keys, expected, now));
    }
    var other = expected;
    other.audience = "https://other.example";
    try expect.failure(error.InvalidSignature, read(a, good, signed_type, signed_media_type, &keys, other, now));
    other = expected;
    other.issuer = "https://evil.example";
    try expect.failure(error.InvalidSignature, read(a, good, signed_type, signed_media_type, &keys, other, now));
    try expect.failure(error.NoKey, read(a, good, signed_type, signed_media_type, &.{}, expected, now));
    const wrong: [32]u8 = @splat(0x22);
    try expect.failure(error.InvalidSignature, read(a, good, signed_type, signed_media_type, &.{clearance.Key.hmac(&wrong)}, expected, now));
    // Asked for signed, it is not taken in another form.
    try expect.failure(error.WrongForm, read(a, good, signed_type, "application/jwt", &keys, expected, now));
    try expect.failure(error.WrongForm, readSignedResponse(a, 200, "application/json", "{\"active\":true}", &keys, expected, now, .{}));
    try expect.failure(error.InvalidResponse, read(a, head ++ "}", signed_type, signed_media_type, &keys, expected, now));
    try expect.failure(error.InvalidResponse, read(a, head ++ ",\"token_introspection\":true}", signed_type, signed_media_type, &keys, expected, now));
    try expect.failure(error.InvalidResponse, read(a, "{\"iss\":\"https://as.example.com/\",\"token_introspection\":{\"active\":true}}", signed_type, signed_media_type, &keys, expected, now));
    // A refusal is JSON, as it is for an unsigned answer.
    const refused = try readSignedResponse(a, 401, "application/json", "{\"error\":\"invalid_client\"}", &keys, expected, now, .{});
    try expect.equal(errors.Code.invalid_client, refused.refused.code);
}
