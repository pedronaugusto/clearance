//! OpenID Connect's UserInfo (Core §5.3): the claims about the signed-in
//! user, asked for with the access token, as JSON or as a JWT: signed,
//! encrypted, or signed then encrypted (§5.3.2). The
//! answer's `sub` must be the ID token's (§5.3.4): a response for another
//! user would otherwise pass, so the subject is a required argument.
const std = @import("std");
const aegis = @import("aegis");
const strand = @import("strand");
const clearance = @import("clearance");
const errors = @import("errors.zig");
const challenge = @import("challenge.zig");

const jwt = clearance.jwt;

/// OpenID Connect Core §5.1's standard claims, each optional but `sub`.
pub const Standard = struct {
    sub: []const u8,
    name: ?[]const u8 = null,
    given_name: ?[]const u8 = null,
    family_name: ?[]const u8 = null,
    middle_name: ?[]const u8 = null,
    nickname: ?[]const u8 = null,
    preferred_username: ?[]const u8 = null,
    profile: ?[]const u8 = null,
    picture: ?[]const u8 = null,
    website: ?[]const u8 = null,
    email: ?[]const u8 = null,
    email_verified: ?bool = null,
    gender: ?[]const u8 = null,
    birthdate: ?[]const u8 = null,
    zoneinfo: ?[]const u8 = null,
    locale: ?[]const u8 = null,
    phone_number: ?[]const u8 = null,
    phone_number_verified: ?bool = null,
    address: ?Address = null,
    updated_at: ?i64 = null,

    pub const Address = struct {
        formatted: ?[]const u8 = null,
        street_address: ?[]const u8 = null,
        locality: ?[]const u8 = null,
        region: ?[]const u8 = null,
        postal_code: ?[]const u8 = null,
        country: ?[]const u8 = null,
    };
};

/// What the answer must be.
pub const Expected = struct {
    /// The ID token's `sub`: the answer's must equal it, byte for byte.
    subject: []const u8,
    /// Set when the client registered a signed UserInfo response
    /// (`userinfo_signed_response_alg`): the answer must be a JWT these
    /// keys verify. Null takes JSON alone.
    signed: ?Signed = null,

    pub const Signed = struct {
        keys: []const clearance.Key,
        algorithms: []const clearance.Algorithm,
        /// The issuer: the JWT's `iss`, when it carries one (§5.3.2).
        issuer: []const u8,
        /// The client: the JWT's `aud` must contain it, when it carries one.
        client_id: []const u8,
        now: std.Io.Timestamp,
    };
};

pub fn Response(comptime Claims: type) type {
    return union(enum) {
        /// The claims, their strings in the arena.
        claims: Claims,
        /// The resource refused the token: its challenge's error (RFC 6750
        /// §3.1: `invalid_token`, `insufficient_scope`), or the error body.
        refused: errors.ErrorResponse,
    };
}

pub const ReadOptions = struct {
    max_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
};

pub const ReadError = error{
    TooLarge,
    /// A 200 that is not the claims: not a JSON object, a claim of the
    /// wrong type, no `sub`.
    InvalidResponse,
    /// The answer is about another user.
    WrongSubject,
    /// A signed or encrypted answer was expected and JSON came (or a JWT
    /// signed only), or a JWT came and no keys were given to read it.
    WrongForm,
    /// An encrypted answer that does not decrypt with the keys, under the
    /// allowlists.
    InvalidEncryption,
    /// A signed answer that does not verify, or names another issuer or
    /// audience.
    InvalidSignature,
    /// Neither the claims nor a refusal that says why.
    UnexpectedStatus,
} || std.mem.Allocator.Error;

/// Reads a UserInfo answer into `Claims` (a struct; `Standard` reads OpenID
/// Connect's own). `content_type` is the answer's media type, without
/// parameters; `challenges` its `WWW-Authenticate` lines. Strings live in
/// `arena`. An encrypted answer is refused (`WrongForm`): a client that
/// registered `userinfo_encrypted_response_alg` reads with
/// `readEncryptedResponse`.
pub fn readResponse(comptime Claims: type, arena: std.mem.Allocator, status: u16, content_type: []const u8, challenges: []const []const u8, body: []const u8, expected: Expected, options: ReadOptions) ReadError!Response(Claims) {
    if (try refusal(Claims, arena, status, challenges, body, options)) |refused| return refused;
    const is_jwt = std.ascii.eqlIgnoreCase(content_type, "application/jwt");
    if (is_jwt != (expected.signed != null)) return error.WrongForm;
    // A compact JWE: an encrypted answer, which only `readEncryptedResponse` reads.
    if (is_jwt and std.mem.count(u8, std.mem.trim(u8, body, " \t\r\n"), ".") == 4) return error.WrongForm;
    return readContent(Claims, arena, body, &.{}, expected, options);
}

/// `readResponse` for a client that registered an encrypted answer
/// (`userinfo_encrypted_response_alg`): a JWE `decryption` decrypts, its
/// content the signed JWT when `expected.signed` is set and the claims as JSON
/// when not. An answer that is not encrypted is refused (`WrongForm`). `io` is
/// what the decryption draws from.
pub fn readEncryptedResponse(comptime Claims: type, io: std.Io, arena: std.mem.Allocator, status: u16, content_type: []const u8, challenges: []const []const u8, body: []const u8, decryption: jwt.Decryption, expected: Expected, options: ReadOptions) ReadError!Response(Claims) {
    if (try refusal(Claims, arena, status, challenges, body, options)) |refused| return refused;
    if (!std.ascii.eqlIgnoreCase(content_type, "application/jwt")) return error.WrongForm;
    const scratch = try arena.alloc(u8, clearance.jwe.scratchLength(body.len));
    var diagnostics: clearance.jws.Diagnostics = .{};
    const nested = jwt.decryptNested(io, std.mem.trim(u8, body, " \t\r\n"), decryption, scratch, &diagnostics) catch |err| return switch (err) {
        error.NotEncrypted => error.WrongForm,
        error.TooLarge => error.TooLarge,
        else => error.InvalidEncryption,
    };
    return readContent(Claims, arena, nested.content, nested.rest, expected, options);
}

/// An answer that is not a 200: the resource's refusal, read from its
/// challenge or its error body; null for a 200.
fn refusal(comptime Claims: type, arena: std.mem.Allocator, status: u16, challenges: []const []const u8, body: []const u8, options: ReadOptions) ReadError!?Response(Claims) {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    if (status == 200) return null;
    const said = challenge.readRefusal(arena, challenges) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // The body may still say why.
        error.MalformedChallenge => null,
    };
    if (said) |c| if (c.@"error") |code| if (code != .other) {
        return .{ .refused = .{ .code = code, .name = .init(@tagName(code)), .description = .init(c.error_description orelse "") } };
    };
    var scratch: [1024]u8 = undefined;
    if (body.len <= 4096) if (errors.readJson(body, &scratch)) |e| return .{ .refused = e };
    return error.UnexpectedStatus;
}

/// A 200's content, decrypted already where it came encrypted: the signed JWT
/// when `expected.signed` is set, else the claims as JSON. `scratch` is what is
/// left of the decryption's buffer, or empty.
fn readContent(comptime Claims: type, arena: std.mem.Allocator, content: []const u8, decrypted_rest: []u8, expected: Expected, options: ReadOptions) ReadError!Response(Claims) {
    if (expected.signed) |signed| {
        const scratch = if (decrypted_rest.len != 0) decrypted_rest else try arena.alloc(u8, clearance.jws.scratchLength(content.len));
        const token = std.mem.trim(u8, content, " \t\r\n");
        // An audience, when the token names one, must be the client (§5.3.2
        // has it SHOULD): asked for only then, since `jwt.verify` refuses an
        // `aud` it was not told of.
        const audience: ?[]const u8 = if (jwt.inspect(void, token, .{ .required = .{ .exp = false }, .max_bytes = options.max_bytes }, signed.now, scratch)) |_| null else |err| switch (err) {
            error.WrongAudience => signed.client_id,
            error.InvalidClaims => return error.InvalidResponse,
            else => return error.InvalidSignature,
        };
        return readSigned(Claims, arena, token, expected, signed, audience, options, scratch);
    }
    const options_json: strand.json.ParseOptions = .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } };
    const owned = try arena.dupe(u8, content);
    const Subject = struct { sub: []const u8 };
    const subject = strand.json.parseLeaky(Subject, arena, owned, options_json) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    if (!std.mem.eql(u8, subject.sub, expected.subject)) return error.WrongSubject;
    const claims = strand.json.parseLeaky(Claims, arena, owned, options_json) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    return .{ .claims = claims };
}

/// A signed answer: verified with the keys, for `audience` when it names
/// one, its `iss` the issuer when present, its `sub` the expected one; then
/// its claims read into the arena, which holds them whatever `Claims` takes.
fn readSigned(comptime Claims: type, arena: std.mem.Allocator, token: []const u8, expected: Expected, signed: Expected.Signed, audience: ?[]const u8, options: ReadOptions, scratch: []u8) ReadError!Response(Claims) {
    const verified = jwt.verify(void, token, signed.keys, .{
        .algorithms = signed.algorithms,
        .audience = audience,
        .required = .{ .exp = false, .sub = true },
        .max_bytes = options.max_bytes,
    }, signed.now, scratch) catch |err| return switch (err) {
        error.InvalidClaims, error.MissingClaim => error.InvalidResponse,
        else => error.InvalidSignature,
    };
    if (verified.registered.iss) |iss| if (!std.mem.eql(u8, iss, signed.issuer)) return error.InvalidSignature;
    if (!std.mem.eql(u8, verified.registered.sub.?, expected.subject)) return error.WrongSubject;
    const claims = strand.json.parseLeaky(Claims, arena, verified.payload, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 32 } }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
    return .{ .claims = claims };
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "OIDC Core §5.3.2's answer is read for its subject, and refused for another" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const body =
        \\{"sub":"248289761001","name":"Jane Doe","given_name":"Jane","family_name":"Doe","preferred_username":"j.doe",
        \\"email":"janedoe@example.com","email_verified":true,"picture":"http://example.com/janedoe/me.jpg",
        \\"address":{"country":"US"},"updated_at":1311280970,"x-custom":[1,2]}
    ;
    const r = try readResponse(Standard, a, 200, "application/json", &.{}, body, .{ .subject = "248289761001" }, .{});
    try testing.expectEqualStrings("Jane Doe", r.claims.name.?);
    try testing.expect(r.claims.email_verified.?);
    try testing.expectEqualStrings("US", r.claims.address.?.country.?);
    try expect.failure(error.WrongSubject, readResponse(Standard, a, 200, "application/json", &.{}, body, .{ .subject = "248289761002" }, .{}));
    try expect.failure(error.InvalidResponse, readResponse(Standard, a, 200, "application/json", &.{}, "{\"name\":\"x\"}", .{ .subject = "s" }, .{}));
    try expect.failure(error.InvalidResponse, readResponse(Standard, a, 200, "application/json", &.{}, "{\"sub\":\"s\",\"email_verified\":\"true\"}", .{ .subject = "s" }, .{}));
    try expect.failure(error.InvalidResponse, readResponse(Standard, a, 200, "application/json", &.{}, "{\"sub\":\"s\",\"sub\":\"t\"}", .{ .subject = "s" }, .{}));
    try expect.failure(error.WrongForm, readResponse(Standard, a, 200, "application/jwt", &.{}, "e.y.j", .{ .subject = "s" }, .{}));
}

test "a refusal is read from the challenge, else from the body" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try readResponse(Standard, a, 401, "", &.{"Bearer error=\"invalid_token\", error_description=\"The Access Token expired\""}, "", .{ .subject = "s" }, .{});
    try expect.equal(errors.Code.invalid_token, r.refused.code);
    try testing.expectEqualStrings("The Access Token expired", r.refused.description.slice());
    // A DPoP-bound token's refusal is in the DPoP challenge, beside a Bearer one or alone.
    for ([_][]const u8{ "DPoP error=\"invalid_token\", algs=\"ES256\"", "Bearer, DPoP error=\"invalid_token\", algs=\"ES256\"" }) |line| {
        const bound = try readResponse(Standard, a, 401, "", &.{line}, "", .{ .subject = "s" }, .{});
        try expect.equal(errors.Code.invalid_token, bound.refused.code);
    }
    const body = try readResponse(Standard, a, 403, "application/json", &.{}, "{\"error\":\"insufficient_scope\"}", .{ .subject = "s" }, .{});
    try expect.equal(errors.Code.insufficient_scope, body.refused.code);
    try expect.failure(error.UnexpectedStatus, readResponse(Standard, a, 500, "text/html", &.{}, "<html>", .{ .subject = "s" }, .{}));
}

test "a signed answer is verified, its issuer, audience and subject held" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const secret: [32]u8 = @splat(0x55);
    const keys = [_]clearance.Key{clearance.Key.hmac(&secret)};
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_800_000_000 * std.time.ns_per_s };
    const signed: Expected.Signed = .{ .keys = &keys, .algorithms = &.{.hs256}, .issuer = "https://as.example", .client_id = "app", .now = now };
    const claims = [_][]const u8{
        "{\"iss\":\"https://as.example\",\"aud\":\"app\",\"sub\":\"u1\",\"name\":\"Jane\"}",
        "{\"sub\":\"u1\",\"name\":\"Jane\"}",
        "{\"iss\":\"https://evil.example\",\"aud\":\"app\",\"sub\":\"u1\"}",
        "{\"iss\":\"https://as.example\",\"aud\":\"other\",\"sub\":\"u1\"}",
        "{\"iss\":\"https://as.example\",\"aud\":\"app\",\"sub\":\"u2\"}",
    };
    var tokens: [claims.len][]const u8 = undefined;
    for (claims, &tokens) |c, *t| {
        var out: std.Io.Writer.Allocating = .init(a);
        try clearance.jws.sign(a, testing.io, &out.writer, .{ .typ = "JWT" }, c, .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
        t.* = out.written();
    }
    const expected: Expected = .{ .subject = "u1", .signed = signed };
    try testing.expectEqualStrings("Jane", (try readResponse(Standard, a, 200, "application/jwt", &.{}, tokens[0], expected, .{})).claims.name.?);
    try testing.expectEqualStrings("Jane", (try readResponse(Standard, a, 200, "application/jwt", &.{}, tokens[1], expected, .{})).claims.name.?);
    try expect.failure(error.InvalidSignature, readResponse(Standard, a, 200, "application/jwt", &.{}, tokens[2], expected, .{}));
    try expect.failure(error.InvalidSignature, readResponse(Standard, a, 200, "application/jwt", &.{}, tokens[3], expected, .{}));
    try expect.failure(error.WrongSubject, readResponse(Standard, a, 200, "application/jwt", &.{}, tokens[4], expected, .{}));
    try expect.failure(error.WrongForm, readResponse(Standard, a, 200, "application/json", &.{}, "{\"sub\":\"u1\"}", expected, .{}));
}

test "an encrypted answer is decrypted: its content the claims, or the signed JWT when signing was registered too" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kek: [32]u8 = @splat(0x4b);
    const encrypted: jwt.Decryption = .{
        .keys = &.{.{ .material = .{ .secret = &kek } }},
        .options = .{ .key_algorithms = &.{.a256kw}, .encryptions = &.{.a256gcm} },
    };
    const recipient = [_]clearance.jwe.Recipient{.{ .alg = .a256kw, .key = .{ .key = clearance.Key.hmac(&kek) } }};
    const seal = struct {
        fn seal(gpa: std.mem.Allocator, content: []const u8, cty: ?[]const u8, to: []const clearance.jwe.Recipient) ![]const u8 {
            var out: std.Io.Writer.Allocating = .init(gpa);
            try clearance.jwe.encrypt(gpa, testing.io, &out.writer, .{ .enc = .a256gcm, .cty = cty }, content, to, .compact, .{});
            return out.written();
        }
    }.seal;
    // Encrypted only: the content is the claims as JSON.
    const plain: Expected = .{ .subject = "u1" };
    const sealed = try seal(a, "{\"sub\":\"u1\",\"name\":\"Jane\"}", null, &recipient);
    try testing.expectEqualStrings("Jane", (try readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, sealed, encrypted, plain, .{})).claims.name.?);
    try expect.failure(error.WrongSubject, readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, try seal(a, "{\"sub\":\"u2\"}", null, &recipient), encrypted, plain, .{}));
    try expect.failure(error.WrongForm, readEncryptedResponse(Standard, testing.io, a, 200, "application/json", &.{}, "{\"sub\":\"u1\"}", encrypted, plain, .{}));
    // Signed then encrypted: the content is a JWT the keys verify.
    const secret: [32]u8 = @splat(0x55);
    const keys = [_]clearance.Key{clearance.Key.hmac(&secret)};
    const now: std.Io.Timestamp = .{ .nanoseconds = 1_800_000_000 * std.time.ns_per_s };
    const both: Expected = .{ .subject = "u1", .signed = .{ .keys = &keys, .algorithms = &.{.hs256}, .issuer = "https://as.example", .client_id = "app", .now = now } };
    var signed: std.Io.Writer.Allocating = .init(a);
    try clearance.jws.sign(a, testing.io, &signed.writer, .{ .typ = "JWT" }, "{\"iss\":\"https://as.example\",\"aud\":\"app\",\"sub\":\"u1\",\"name\":\"Jane\"}", .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
    try testing.expectEqualStrings("Jane", (try readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, try seal(a, signed.written(), "JWT", &recipient), encrypted, both, .{})).claims.name.?);
    // A signed answer that was not encrypted, the claims encrypted unsigned,
    // and a JWE under another key.
    try expect.failure(error.WrongForm, readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, signed.written(), encrypted, both, .{}));
    try expect.failure(error.InvalidSignature, readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, sealed, encrypted, both, .{}));
    const other: [32]u8 = @splat(0x11);
    const elsewhere = [_]clearance.jwe.Recipient{.{ .alg = .a256kw, .key = .{ .key = clearance.Key.hmac(&other) } }};
    // The plain read refuses an encrypted answer by its form: it is
    // `readEncryptedResponse`'s.
    try expect.failure(error.WrongForm, readResponse(Standard, a, 200, "application/jwt", &.{}, sealed, both, .{}));
    try expect.failure(error.InvalidEncryption, readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, try seal(a, signed.written(), "JWT", &elsewhere), encrypted, both, .{}));
    // A header of members nobody asked for is read as any other.
    var header: std.Io.Writer.Allocating = .init(a);
    try header.writer.writeAll("{\"alg\":\"A256KW\",\"enc\":\"A256GCM\"");
    for (0..3000) |i| try header.writer.print(",\"m{d}\":0", .{i});
    try header.writer.writeByte('}');
    var many: std.Io.Writer.Allocating = .init(a);
    try clearance.base64url.encode(&many.writer, header.written());
    try many.writer.writeAll(".AAAA.AAAA.AAAA.AAAA");
    try expect.failure(error.InvalidEncryption, readEncryptedResponse(Standard, testing.io, a, 200, "application/jwt", &.{}, many.written(), encrypted, plain, .{}));
}
