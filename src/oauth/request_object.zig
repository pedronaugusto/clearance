//! JWT-Secured Authorization Requests (RFC 9101): the authorization
//! request's parameters as a JWT the client signs (a request object), and
//! encrypts to the server when the server asks (§6.1: signed, then
//! encrypted). Sent by value (`authorize.writeSignedUrl`) or pushed
//! (`par.requestObject`), as FAPI 2.0 asks.
const std = @import("std");
const time = @import("clearance").time;
const strand = @import("strand");
const clearance = @import("clearance");
const authorize = @import("authorize.zig");
const pkce = @import("pkce.zig");

const jws = clearance.jws;
const jwe = clearance.jwe;
const jwt = clearance.jwt;

/// The `typ` of a request object (RFC 9101 §10.8).
pub const media_type = "oauth-authz-req+jwt";

pub const Options = struct {
    /// The client's key: the one its registered `request_object_signing_alg`
    /// names.
    signer: jws.Signer,
    /// The `kid` of that key in the client's published set.
    kid: ?[]const u8 = null,
    /// How long the object is good for, in whole seconds; FAPI 2.0 asks for at most 60 s.
    lifetime: std.Io.Duration = .fromSeconds(60),
    /// Set when the server takes encrypted request objects: the signed
    /// object becomes the content of a compact JWE to this recipient (the
    /// server's encryption key), `cty` `JWT`.
    encryption: ?Encryption = null,

    pub const Encryption = struct {
        recipient: jwe.Recipient,
        enc: jwe.ContentEncryption,
    };
};

pub const Error = error{
    /// The signer's key does not fit its algorithm, or the recipient's key
    /// does not fit its algorithm.
    InvalidKey,
    SigningFailed,
    /// A parameter, the issuer or the `kid` is not UTF-8, which JSON cannot
    /// hold.
    InvalidRequest,
    /// The system's secure random source failed while drawing the
    /// encryption's ephemeral key (ECDH-ES).
    EntropyUnavailable,
} || std.mem.Allocator.Error || std.Io.Cancelable;

/// Writes the request object of `request` for the server `issuer`: every
/// authorization parameter as a claim (`resource`, those in `extra` too, as
/// an array when there are several, RFC 8707 §2.1; `max_age` as a number, and `claims`,
/// `authorization_details` and `registration` as the JSON they are, RFC 9101
/// §4; any other as a string), with `iss` the client, `aud` the issuer,
/// `iat`, `nbf`, `exp` and a fresh `jti` (RFC 9101 §4, §10.2). `io` draws
/// the `jti` and the signature's and encryption's randomness.
pub fn write(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, issuer: []const u8, request: authorize.Request, options: Options, now: std.Io.Timestamp) Error!void {
    var claims: std.Io.Writer.Allocating = .init(gpa);
    defer claims.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    writeClaims(arena.allocator(), &claims.writer, io, issuer, request, options.lifetime, now) catch |err| return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        // strand refuses a string that is not UTF-8.
        else => error.InvalidRequest,
    };
    if (options.kid) |kid| if (!std.unicode.utf8ValidateSlice(kid)) return error.InvalidRequest;
    const header: jws.SignHeader = .{ .typ = media_type, .kid = options.kid };
    const encryption = options.encryption orelse return sign(gpa, io, out, header, claims.written(), options.signer);
    var signed: std.Io.Writer.Allocating = .init(gpa);
    defer signed.deinit();
    try sign(gpa, io, &signed.writer, header, claims.written(), options.signer);
    jwe.encrypt(gpa, io, out, .{ .enc = encryption.enc, .cty = "JWT" }, signed.written(), &.{encryption.recipient}, .compact, .{}) catch |err| return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        error.InvalidKey, error.InvalidRecipients => error.InvalidKey,
        error.EntropyUnavailable => error.EntropyUnavailable,
        error.Canceled => error.Canceled,
    };
}

fn sign(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, header: jws.SignHeader, claims: []const u8, signer: jws.Signer) Error!void {
    jws.sign(gpa, io, out, header, claims, signer) catch |err| return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        error.InvalidKey => error.InvalidKey,
        // No extra header member and an encoded payload: neither refusal can happen.
        error.SigningFailed, error.InvalidHeader, error.InvalidPayload => error.SigningFailed,
    };
}

fn writeClaims(arena: std.mem.Allocator, w: *std.Io.Writer, io: std.Io, issuer: []const u8, request: authorize.Request, lifetime: std.Io.Duration, now: std.Io.Timestamp) !void {
    const made: time.NumericDate = .fromRaw(time.unixSeconds(now));
    const end = made.saturatingAdd(time.wholeSeconds(lifetime, .down));
    var jti: [pkce.length]u8 = undefined;
    pkce.random(io, &jti);
    try w.writeAll("{\"iss\":");
    try string(w, request.client_id);
    try w.writeAll(",\"aud\":");
    try string(w, issuer);
    try w.print(",\"iat\":{d},\"nbf\":{d},\"exp\":{d},\"jti\":", .{ made.raw(), made.raw(), end.raw() });
    try string(w, &jti);
    var resources: usize = 0;
    var it: authorize.Params = .{ .request = request };
    while (it.next()) |pair| {
        if (std.mem.eql(u8, pair.name, "resource")) {
            resources += 1;
            continue;
        }
        try w.writeByte(',');
        try string(w, pair.name);
        try w.writeByte(':');
        if (try asJson(arena, pair.name, pair.value)) |json| try w.writeAll(json) else try string(w, pair.value);
    }
    if (resources > 0) {
        // Each its own parameter in a URL, one claim here.
        try w.writeAll(if (resources == 1) ",\"resource\":" else ",\"resource\":[");
        var first = true;
        var again: authorize.Params = .{ .request = request };
        while (again.next()) |pair| {
            if (!std.mem.eql(u8, pair.name, "resource")) continue;
            if (!first) try w.writeByte(',');
            first = false;
            try string(w, pair.value);
        }
        if (resources > 1) try w.writeByte(']');
    }
    try w.writeByte('}');
}

/// The parameters whose value is a JSON object or array (OpenID Connect Core
/// §5.5 and §7.2.1, RFC 9396 §2).
const json_parameters = [_][]const u8{ "claims", "authorization_details", "registration" };

/// `value` as the JSON the parameter `name` is defined to be; null for a
/// string, and for a value that is not what its name says: written as the
/// string it is, for the server to refuse.
fn asJson(arena: std.mem.Allocator, name: []const u8, value: []const u8) std.mem.Allocator.Error!?[]const u8 {
    if (std.mem.eql(u8, name, "max_age")) {
        const digits = value.len > 0 and std.mem.findNone(u8, value, "0123456789") == null;
        return if (digits and (value.len == 1 or value[0] != '0')) value else null;
    }
    for (json_parameters) |parameter| {
        if (!std.mem.eql(u8, name, parameter)) continue;
        const json = std.mem.trim(u8, value, " \t\r\n");
        if (json.len == 0 or (json[0] != '{' and json[0] != '[')) return null;
        // One JSON value and nothing after it.
        _ = strand.json.parseLeaky(strand.json.Raw, arena, json, .{}) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
        return json;
    }
    return null;
}

fn string(w: *std.Io.Writer, value: []const u8) !void {
    try strand.json.write(w, value, .{});
}

const testing = std.testing;
const expect = @import("shakedown").expect;

const test_request: authorize.Request = .{
    .client_id = "s6BhdRkqt3",
    .redirect_uri = "https://client.example.org/cb",
    .state = "af0ifjsldkj",
    .code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    .scope = "openid email",
    .resources = &.{ "https://rs.example/a", "https://rs.example/b" },
    .nonce = "n-0S6_WzA2Mj",
    .extra = &.{.{ .name = "prompt", .value = "login \"now\"" }},
};

test "a request object carries every parameter as a claim, signed for the issuer" {
    const gpa = testing.allocator;
    const secret: [32]u8 = @splat(0x52);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };
    try write(gpa, testing.io, &out.writer, "https://server.example.com", test_request, .{ .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } } }, now);
    const Claims = struct {
        client_id: []const u8,
        response_type: []const u8,
        redirect_uri: []const u8,
        state: []const u8,
        scope: []const u8,
        nonce: []const u8,
        code_challenge_method: []const u8,
        resource: []const []const u8,
        prompt: []const u8,
    };
    var scratch: [4096]u8 = undefined;
    const v = try jwt.verify(Claims, out.written(), &.{clearance.Key.hmac(&secret)}, .{
        .algorithms = &.{.hs256},
        .issuer = "s6BhdRkqt3",
        .audience = "https://server.example.com",
        .typ = media_type,
        .required = .{ .iss = true, .aud = true, .exp = true, .iat = true, .nbf = true, .jti = true },
    }, now, &scratch);
    try testing.expectEqualStrings("code", v.claims.response_type);
    try testing.expectEqualStrings("s6BhdRkqt3", v.claims.client_id);
    try testing.expectEqualStrings("S256", v.claims.code_challenge_method);
    try expect.equal(@as(usize, 2), v.claims.resource.len);
    try testing.expectEqualStrings("login \"now\"", v.claims.prompt);
    try expect.equal(@as(?i64, 1_700_000_060), v.registered.exp);
}

test "a parameter that is a number or JSON is a claim of that type" {
    const gpa = testing.allocator;
    const secret: [32]u8 = @splat(0x52);
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };
    const options: Options = .{ .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } } };
    const validation: jwt.Validation = .{ .algorithms = &.{.hs256}, .audience = "https://server.example.com", .typ = media_type };
    var scratch: [16384]u8 = undefined;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var request = test_request;
    request.extra = &.{
        .{ .name = "max_age", .value = "300" },
        .{ .name = "claims", .value = "{\"id_token\":{\"auth_time\":{\"essential\":true}}}" },
        .{ .name = "authorization_details", .value = "[{\"type\":\"account\"}]" },
        .{ .name = "login_hint", .value = "42" },
    };
    try write(gpa, testing.io, &out.writer, "https://server.example.com", request, options, now);
    const Claims = struct {
        max_age: u32,
        claims: struct { id_token: struct { auth_time: struct { essential: bool } } },
        authorization_details: []const struct { type: []const u8 },
        login_hint: []const u8,
    };
    const typed = try jwt.verify(Claims, out.written(), &.{clearance.Key.hmac(&secret)}, validation, now, &scratch);
    try expect.equal(@as(u32, 300), typed.claims.max_age);
    try testing.expect(typed.claims.claims.id_token.auth_time.essential);
    try testing.expectEqualStrings("account", typed.claims.authorization_details[0].type);
    try testing.expectEqualStrings("42", typed.claims.login_hint);

    // A value that is not what its name says stays the one string it is.
    out.clearRetainingCapacity();
    request.extra = &.{ .{ .name = "max_age", .value = "0300" }, .{ .name = "claims", .value = "{},\"iss\":\"x\"" }, .{ .name = "registration", .value = "{\"a\":" } };
    try write(gpa, testing.io, &out.writer, "https://server.example.com", request, options, now);
    const Strings = struct { max_age: []const u8, claims: []const u8, registration: []const u8 };
    const strings = try jwt.verify(Strings, out.written(), &.{clearance.Key.hmac(&secret)}, validation, now, &scratch);
    try testing.expectEqualStrings("0300", strings.claims.max_age);
    try testing.expectEqualStrings("{},\"iss\":\"x\"", strings.claims.claims);
    try testing.expectEqualStrings("{\"a\":", strings.claims.registration);
}

test "a resource among the extra parameters joins the resource claim" {
    const gpa = testing.allocator;
    const secret: [32]u8 = @splat(0x52);
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };
    const options: Options = .{ .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } } };
    const validation: jwt.Validation = .{ .algorithms = &.{.hs256}, .audience = "https://server.example.com", .typ = media_type };
    var scratch: [16384]u8 = undefined;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var request = test_request;
    request.extra = &.{.{ .name = "resource", .value = "https://rs.example/c" }};
    try write(gpa, testing.io, &out.writer, "https://server.example.com", request, options, now);
    const three = try jwt.verify(struct { resource: []const []const u8 }, out.written(), &.{clearance.Key.hmac(&secret)}, validation, now, &scratch);
    try expect.equal(@as(usize, 3), three.claims.resource.len);
    try testing.expectEqualStrings("https://rs.example/c", three.claims.resource[2]);
    out.clearRetainingCapacity();
    request.resources = &.{};
    try write(gpa, testing.io, &out.writer, "https://server.example.com", request, options, now);
    const one = try jwt.verify(struct { resource: []const u8 }, out.written(), &.{clearance.Key.hmac(&secret)}, validation, now, &scratch);
    try testing.expectEqualStrings("https://rs.example/c", one.claims.resource);
}

test "a parameter that is not UTF-8 is an invalid request" {
    const gpa = testing.allocator;
    const secret: [32]u8 = @splat(0x52);
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var options: Options = .{ .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } } };
    var request = test_request;
    request.extra = &.{.{ .name = "login_hint", .value = "caf\xe9" }};
    try expect.failure(error.InvalidRequest, write(gpa, testing.io, &out.writer, "https://server.example.com", request, options, now));
    options.kid = "\xff";
    try expect.failure(error.InvalidRequest, write(gpa, testing.io, &out.writer, "https://server.example.com", test_request, options, now));
}

test "an encrypted request object is the signed one inside a JWE to the server" {
    const gpa = testing.allocator;
    const secret: [32]u8 = @splat(0x52);
    const kek: [16]u8 = @splat(0x4b);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };
    try write(gpa, testing.io, &out.writer, "https://server.example.com", test_request, .{
        .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } },
        .encryption = .{ .recipient = .{ .alg = .a128kw, .key = .{ .key = clearance.Key.hmac(&kek) } }, .enc = .a128gcm },
    }, now);
    try expect.equal(@as(usize, 4), std.mem.count(u8, out.written(), "."));
    var scratch: [jwe.scratchLength(4096)]u8 = undefined;
    const decryption: jwt.Decryption = .{ .keys = &.{.{ .material = .{ .secret = &kek } }}, .options = .{ .key_algorithms = &.{.a128kw}, .encryptions = &.{.a128gcm} } };
    const v = try jwt.verifyNested(struct { state: []const u8 }, testing.io, out.written(), decryption, &.{clearance.Key.hmac(&secret)}, .{
        .algorithms = &.{.hs256},
        .issuer = "s6BhdRkqt3",
        .audience = "https://server.example.com",
        .typ = media_type,
    }, now, &scratch);
    try testing.expectEqualStrings("af0ifjsldkj", v.claims.state);
    // A recipient key that does not fit its algorithm.
    try expect.failure(error.InvalidKey, write(gpa, testing.io, &out.writer, "https://server.example.com", test_request, .{
        .signer = .{ .hmac = .{ .alg = .hs256, .secret = &secret } },
        .encryption = .{ .recipient = .{ .alg = .a256kw, .key = .{ .key = clearance.Key.hmac(&kek) } }, .enc = .a128gcm },
    }, now));
}
