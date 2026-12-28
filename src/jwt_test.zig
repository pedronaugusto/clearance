const std = @import("std");
const expect = @import("shakedown").expect;
const jwt = @import("jwt.zig");
const jws = @import("jws.zig");
const Key = @import("Key.zig");

const gpa = std.testing.allocator;
const secret: [32]u8 = @splat(0x42);
const keys = [_]Key{Key.hmac(&secret)};
const now: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };

/// A token over `claims` (JSON text), signed with the test secret.
fn token(out: *std.Io.Writer.Allocating, claims: []const u8, typ: ?[]const u8) !void {
    out.clearRetainingCapacity();
    try jws.sign(gpa, std.testing.io, &out.writer, .{ .typ = typ }, claims, .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
}

fn check(claims: []const u8, validation: jwt.Validation) jwt.VerifyError!void {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    token(&out, claims, "JWT") catch unreachable;
    var scratch: [4096]u8 = undefined;
    _ = try jwt.verify(void, out.written(), &keys, validation, now, &scratch);
}

const base: jwt.Validation = .{ .algorithms = &.{.hs256} };

test "a leeway and an age are counted in whole seconds, at any length" {
    // Part of a second forgives nothing, and less than none is none.
    try expect.failure(error.Expired, check("{\"exp\":1700000000}", .{ .algorithms = &.{.hs256}, .leeway = .fromMilliseconds(999) }));
    try expect.failure(error.Expired, check("{\"exp\":1699999999}", .{ .algorithms = &.{.hs256}, .leeway = .fromMilliseconds(1999) }));
    try check("{\"exp\":1700000001}", .{ .algorithms = &.{.hs256}, .leeway = .fromSeconds(-1) });
    try check("{\"exp\":1800000000,\"iat\":1699999999}", .{ .algorithms = &.{.hs256}, .max_age = .fromMilliseconds(1500) });
    try expect.failure(error.TooOld, check("{\"exp\":1800000000,\"iat\":1699999998}", .{ .algorithms = &.{.hs256}, .max_age = .fromMilliseconds(1500) }));
    try expect.failure(error.TooOld, check("{\"exp\":1800000000,\"iat\":1699999999}", .{ .algorithms = &.{.hs256}, .max_age = .fromSeconds(-1) }));
    try check("{\"exp\":1800000000,\"iat\":0}", .{ .algorithms = &.{.hs256}, .max_age = .max });
}

test "the time claims, with leeway" {
    try check("{\"exp\":1700000001}", base);
    try expect.failure(error.Expired, check("{\"exp\":1700000000}", base));
    try check("{\"exp\":1699999990}", .{ .algorithms = &.{.hs256}, .leeway = .fromSeconds(11) });
    try expect.failure(error.NotYetValid, check("{\"exp\":1800000000,\"nbf\":1700000001}", base));
    try check("{\"exp\":1800000000,\"nbf\":1700000001}", .{ .algorithms = &.{.hs256}, .leeway = .fromSeconds(1) });
    try expect.failure(error.MissingClaim, check("{}", base));
    try check("{}", .{ .algorithms = &.{.hs256}, .required = .{ .exp = false } });
    // A fraction of a second is allowed and dropped toward the past (RFC 7519 2).
    try check("{\"exp\":1700000000.5e0}", .{ .algorithms = &.{.hs256}, .leeway = .fromSeconds(1) });
    try expect.failure(error.TooOld, check("{\"exp\":1800000000,\"iat\":1699990000}", .{ .algorithms = &.{.hs256}, .max_age = .fromSeconds(3600) }));
    try check("{\"exp\":1800000000,\"iat\":1699999000}", .{ .algorithms = &.{.hs256}, .max_age = .fromSeconds(3600) });
    // Under a `max_age`, a token issued in the future, and as far ahead as the leeway goes.
    const aged: jwt.Validation = .{ .algorithms = &.{.hs256}, .max_age = .fromSeconds(3600) };
    var forgiving = aged;
    forgiving.leeway = .fromSeconds(5);
    try expect.failure(error.TooOld, check("{\"exp\":1800000000,\"iat\":1700000001}", aged));
    try check("{\"exp\":1800000000,\"iat\":1700000005}", forgiving);
    try expect.failure(error.TooOld, check("{\"exp\":1800000000,\"iat\":1700000006}", forgiving));
    // With none, `iat` is not looked at.
    try check("{\"exp\":1800000000,\"iat\":1700000001}", base);
}

test "a registered claim of the wrong type refuses the token, never reads as absent (jsonwebtoken CVE-2026-25537)" {
    const relaxed: jwt.Validation = .{ .algorithms = &.{.hs256}, .required = .{ .exp = false } };
    try expect.failure(error.InvalidClaims, check("{\"nbf\":\"99999999999\"}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"exp\":\"1800000000\"}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"exp\":null}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"exp\":true}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"exp\":1e400}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"iss\":7}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"aud\":null}", relaxed));
    try expect.failure(error.InvalidClaims, check("{\"aud\":[\"a\",1]}", relaxed));
    try expect.failure(error.InvalidClaims, check("[1]", relaxed));
    // A claim given twice is refused, not read as either (strand's strict parse).
    try expect.failure(error.InvalidClaims, check("{\"exp\":1800000000,\"exp\":1}", base));
}

test "issuer, subject and audience, one audience or several (jwt-go CVE-2020-26160)" {
    const v: jwt.Validation = .{ .algorithms = &.{.hs256}, .issuer = "https://as.example", .audience = "api", .subject = "u1" };
    try check("{\"exp\":1800000000,\"iss\":\"https://as.example\",\"aud\":\"api\",\"sub\":\"u1\"}", v);
    try check("{\"exp\":1800000000,\"iss\":\"https://as.example\",\"aud\":[\"other\",\"api\"],\"sub\":\"u1\"}", v);
    try expect.failure(error.WrongAudience, check("{\"exp\":1800000000,\"iss\":\"https://as.example\",\"aud\":[\"other\"],\"sub\":\"u1\"}", v));
    try expect.failure(error.WrongAudience, check("{\"exp\":1800000000,\"iss\":\"https://as.example\",\"aud\":[],\"sub\":\"u1\"}", v));
    try expect.failure(error.WrongIssuer, check("{\"exp\":1800000000,\"iss\":\"https://as.example/\",\"aud\":\"api\",\"sub\":\"u1\"}", v));
    try expect.failure(error.WrongSubject, check("{\"exp\":1800000000,\"iss\":\"https://as.example\",\"aud\":\"api\",\"sub\":\"u2\"}", v));
    try expect.failure(error.MissingClaim, check("{\"exp\":1800000000,\"aud\":\"api\",\"sub\":\"u1\"}", v));
    // A token for some audience, checked by a verifier that asked about none.
    try expect.failure(error.WrongAudience, check("{\"exp\":1800000000,\"aud\":\"api\"}", base));
}

test "a verifier of several names takes a token for any of them, and for no other" {
    var v: jwt.Validation = .{ .algorithms = &.{.hs256}, .audience = "api", .other_audiences = &.{ "https://api.example", "legacy" } };
    try check("{\"exp\":1800000000,\"aud\":\"api\"}", v);
    try check("{\"exp\":1800000000,\"aud\":[\"x\",\"legacy\"]}", v);
    try expect.failure(error.WrongAudience, check("{\"exp\":1800000000,\"aud\":\"other\"}", v));
    try expect.failure(error.MissingClaim, check("{\"exp\":1800000000}", v));
    // The further names alone are asked about too.
    v.audience = null;
    try check("{\"exp\":1800000000,\"aud\":\"legacy\"}", v);
    try expect.failure(error.WrongAudience, check("{\"exp\":1800000000,\"aud\":\"api\"}", v));
}

test "a token is held to the issuer it names: another issuer's key signs nothing for it" {
    const other_secret: [48]u8 = @splat(0x43);
    var first_key = Key.hmac(&secret);
    var other_key = Key.hmac(&other_secret);
    // One name for two keys, as two providers may choose.
    first_key.kid = "1";
    other_key.kid = "1";
    const issuers = [_]jwt.Issuer{
        .{ .issuer = "https://a.example", .keys = &.{first_key}, .algorithms = &.{.hs256}, .audience = "api" },
        .{ .issuer = "https://b.example", .keys = &.{other_key}, .algorithms = &.{.hs384}, .audience = "api-at-b", .other_audiences = &.{"b2"} },
    };
    const Case = struct { iss: []const u8, aud: []const u8, alg: @import("Algorithm.zig").Algorithm, secret: []const u8, err: ?anyerror };
    const max: jws.Bytes = .literal("16KiB");
    for ([_]Case{
        .{ .iss = "https://a.example", .aud = "api", .alg = .hs256, .secret = &secret, .err = null },
        .{ .iss = "https://b.example", .aud = "b2", .alg = .hs384, .secret = &other_secret, .err = null },
        // Signed by the other issuer, for this one.
        .{ .iss = "https://a.example", .aud = "api", .alg = .hs256, .secret = &other_secret, .err = error.InvalidSignature },
        // The other's algorithm, and the other's audience.
        .{ .iss = "https://b.example", .aud = "api-at-b", .alg = .hs256, .secret = &other_secret, .err = error.AlgorithmNotAllowed },
        .{ .iss = "https://a.example", .aud = "api-at-b", .alg = .hs256, .secret = &secret, .err = error.WrongAudience },
        // An issuer the caller does not have, and one that only looks like it.
        .{ .iss = "https://evil.example", .aud = "api", .alg = .hs256, .secret = &secret, .err = error.WrongIssuer },
        .{ .iss = "https://a.example/", .aud = "api", .alg = .hs256, .secret = &secret, .err = error.WrongIssuer },
    }) |case| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        try jwt.sign(gpa, std.testing.io, &out.writer, .{ .kid = "1" }, .{ .iss = case.iss, .aud = case.aud, .exp = @as(i64, 1800000000) }, .{ .hmac = .{ .alg = case.alg, .secret = case.secret } });
        var scratch: [4096]u8 = undefined;
        const result: anyerror!void = blk: {
            const from = jwt.issuerIn(out.written(), &issuers, max, &scratch) catch |err| break :blk err;
            const verified = jwt.verify(void, out.written(), from.keys, from.validation(), now, &scratch) catch |err| break :blk err;
            try std.testing.expectEqualStrings(from.issuer, verified.registered.iss.?);
        };
        if (case.err) |err| try expect.failure(err, result) else try result;
    }
}

test "what names no issuer chooses none" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var scratch: [4096]u8 = undefined;
    const max: jws.Bytes = .literal("16KiB");
    try token(&out, "{\"exp\":1800000000}", "JWT");
    try expect.failure(error.MissingClaim, jwt.issuerIn(out.written(), &.{}, max, &scratch));
    try token(&out, "{\"iss\":7}", "JWT");
    try expect.failure(error.InvalidClaims, jwt.issuerIn(out.written(), &.{}, max, &scratch));
    // Two names: neither is taken.
    try token(&out, "{\"iss\":\"a\",\"iss\":\"b\"}", "JWT");
    try expect.failure(error.InvalidClaims, jwt.issuerIn(out.written(), &.{}, max, &scratch));
    try expect.failure(error.Malformed, jwt.issuerIn("opaque", &.{}, max, &scratch));
    try expect.failure(error.Encrypted, jwt.issuerIn("a.b.c.d.e", &.{}, max, &scratch));
    try expect.failure(error.ScratchTooSmall, jwt.issuerIn(out.written(), &.{}, max, scratch[0..8]));
}

test "explicit typing: at+jwt with or without application/, any case" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var scratch: [4096]u8 = undefined;
    const v: jwt.Validation = .{ .algorithms = &.{.hs256}, .typ = "at+jwt" };
    try token(&out, "{\"exp\":1800000000}", "application/AT+JWT");
    _ = try jwt.verify(void, out.written(), &keys, v, now, &scratch);
    try token(&out, "{\"exp\":1800000000}", "JWT");
    try expect.failure(error.WrongType, jwt.verify(void, out.written(), &keys, v, now, &scratch));
    try token(&out, "{\"exp\":1800000000}", null);
    try expect.failure(error.WrongType, jwt.verify(void, out.written(), &keys, v, now, &scratch));
}

test "custom claims read into the caller's type; a claims type that does not fit refuses" {
    const Claims = struct { scope: []const u8, admin: bool = false };
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try jwt.sign(gpa, std.testing.io, &out.writer, .{}, .{ .exp = @as(i64, 1800000000), .scope = "read write", .admin = true }, .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
    var scratch: [4096]u8 = undefined;
    var diagnostics: jws.Diagnostics = .{};
    const verified = try jwt.verify(Claims, out.written(), &keys, .{ .algorithms = &.{.hs256}, .diagnostics = &diagnostics }, now, &scratch);
    try std.testing.expectEqualStrings("read write", verified.claims.scope);
    try std.testing.expect(verified.claims.admin);
    try expect.equal(@as(i64, 1800000000), verified.registered.exp.?);
    try std.testing.expectEqualStrings("JWT", verified.header.typ.?);
    const Wrong = struct { scope: u32 };
    try expect.failure(error.InvalidClaims, jwt.verify(Wrong, out.written(), &keys, .{ .algorithms = &.{.hs256}, .diagnostics = &diagnostics }, now, &scratch));
    try expect.equal(jws.Check.claims, diagnostics.check);
}

test "claims of strings, their arrays and many unread members fit the scratch asked for; a buffer that runs out is named" {
    var claims: std.Io.Writer.Allocating = .init(gpa);
    defer claims.deinit();
    try claims.writer.writeAll("{\"exp\":1800000000,\"aud\":[\"api\"");
    for (0..100) |i| try claims.writer.print(",\"a{d}\"", .{i});
    try claims.writer.writeAll("],\"roles\":[\"r\"");
    for (1..200) |i| try claims.writer.print(",\"r{d}\"", .{i});
    try claims.writer.writeByte(']');
    for (0..100) |i| try claims.writer.print(",\"m{d}\":0", .{i});
    try claims.writer.writeByte('}');
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try token(&out, claims.written(), "JWT");
    const scratch = try gpa.alloc(u8, jws.scratchLength(out.written().len));
    defer gpa.free(scratch);
    const Claims = struct { roles: []const []const u8 };
    const v: jwt.Validation = .{ .algorithms = &.{.hs256}, .audience = "a99" };
    const verified = try jwt.verify(Claims, out.written(), &keys, v, now, scratch);
    try expect.equal(@as(usize, 200), verified.claims.roles.len);
    try std.testing.expectEqualStrings("r199", verified.claims.roles[199]);
    try expect.equal(@as(usize, 101), verified.registered.aud.values.len);
    var diagnostics: jws.Diagnostics = .{};
    var told = v;
    told.diagnostics = &diagnostics;
    try expect.failure(error.ScratchTooSmall, jwt.verify(Claims, out.written(), &keys, told, now, scratch[0 .. out.written().len + 1024]));
    try expect.equal(jws.Check.scratch, diagnostics.check);
}

test "inspect checks type and claims as verify does, with no key and any signature" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try token(&out, "{\"iss\":\"https://idp.example\",\"aud\":\"https://as.example\",\"exp\":1700000060,\"client_id\":\"c\"}", "oauth-id-jag+jwt");
    // The signature is not looked at: another secret's token reads the same.
    const written = out.written();
    var forged: [512]u8 = undefined;
    const tail = std.mem.findScalarLast(u8, written, '.').?;
    @memcpy(forged[0 .. tail + 1], written[0 .. tail + 1]);
    @memcpy(forged[tail + 1 ..][0..4], "AAAA");
    const other = forged[0 .. tail + 5];
    var scratch: [4096]u8 = undefined;
    const C = struct { client_id: []const u8 };
    const expected: jwt.Inspection = .{ .issuer = "https://idp.example", .audience = "https://as.example", .typ = "oauth-id-jag+jwt" };
    for ([_][]const u8{ written, other }) |t| {
        const read = try jwt.inspect(C, t, expected, now, &scratch);
        try std.testing.expectEqualStrings("HS256", read.header.alg);
        try std.testing.expectEqualStrings("c", read.claims.client_id);
        try expect.equal(@as(?i64, 1700000060), read.registered.exp);
    }
    try expect.failure(error.WrongType, jwt.inspect(C, written, .{ .audience = "https://as.example", .typ = "at+jwt" }, now, &scratch));
    try expect.failure(error.WrongIssuer, jwt.inspect(C, written, .{ .issuer = "https://evil.example", .audience = "https://as.example" }, now, &scratch));
    try expect.failure(error.WrongAudience, jwt.inspect(C, written, .{ .audience = "https://other.example" }, now, &scratch));
    try expect.failure(error.Expired, jwt.inspect(C, written, expected, .{ .nanoseconds = 1_700_000_060 * std.time.ns_per_s }, &scratch));
    try expect.failure(error.InvalidClaims, jwt.inspect(struct { client_id: u32 }, written, expected, now, &scratch));
    try expect.failure(error.Unsigned, jwt.inspect(void, "eyJhbGciOiJub25lIn0.e30.", .{}, now, &scratch));
}

test "a nested JWT is verifyNested's alone: verify refuses a JWE by name, and verifyNested refuses a signed token" {
    const jwe = @import("jwe.zig");
    var signed: std.Io.Writer.Allocating = .init(gpa);
    defer signed.deinit();
    try token(&signed, "{\"exp\":1700000001}", "JWT");
    const kek: [16]u8 = @splat(0x4b);
    var sealed: std.Io.Writer.Allocating = .init(gpa);
    defer sealed.deinit();
    try jwe.encrypt(gpa, std.testing.io, &sealed.writer, .{ .enc = .a128gcm, .cty = "JWT" }, signed.written(), &.{.{ .alg = .a128kw, .key = .{ .key = Key.hmac(&kek) } }}, .compact, .{});
    const decryption: jwt.Decryption = .{ .keys = &.{.{ .material = .{ .secret = &kek } }}, .options = .{ .key_algorithms = &.{.a128kw}, .encryptions = &.{.a128gcm} } };
    var scratch: [jwe.scratchLength(4096)]u8 = undefined;
    _ = try jwt.verifyNested(void, std.testing.io, sealed.written(), decryption, &keys, base, now, &scratch);
    // The length `decrypt` asks for holds the claims of the token inside too.
    var claims: std.Io.Writer.Allocating = .init(gpa);
    defer claims.deinit();
    try claims.writer.writeAll("{\"exp\":1700000001");
    for (0..1100) |i| try claims.writer.print(",\"m{d}\":0", .{i});
    try claims.writer.writeByte('}');
    var many: std.Io.Writer.Allocating = .init(gpa);
    defer many.deinit();
    try token(&many, claims.written(), "JWT");
    var sealed_many: std.Io.Writer.Allocating = .init(gpa);
    defer sealed_many.deinit();
    try jwe.encrypt(gpa, std.testing.io, &sealed_many.writer, .{ .enc = .a128gcm, .cty = "JWT" }, many.written(), &.{.{ .alg = .a128kw, .key = .{ .key = Key.hmac(&kek) } }}, .compact, .{});
    const room = try gpa.alloc(u8, jwe.scratchLength(sealed_many.written().len));
    defer gpa.free(room);
    const read = try jwt.verifyNested(struct { m1099: u32 }, std.testing.io, sealed_many.written(), decryption, &keys, base, now, room);
    try expect.equal(@as(u32, 0), read.claims.m1099);
    // No downgrade where encryption is expected.
    try expect.failure(error.NotEncrypted, jwt.verifyNested(void, std.testing.io, signed.written(), decryption, &keys, base, now, &scratch));
    // A JWE handed to `verify` is named for the call that reads it.
    var diagnostics: jws.Diagnostics = .{};
    var told = base;
    told.diagnostics = &diagnostics;
    try expect.failure(error.Encrypted, jwt.verify(void, sealed.written(), &keys, told, now, &scratch));
    try expect.equal(jws.Check.shape, diagnostics.check);
}

test "a claim the caller's type lacks is passed over, or refused when the validation asks" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try token(&out, "{\"exp\":1800000000,\"scope\":\"read\",\"extra\":1}", "JWT");
    const Claims = struct { exp: i64, scope: []const u8 };
    var scratch: [4096]u8 = undefined;
    var validation = base;
    const read = try jwt.verify(Claims, out.written(), &keys, validation, now, &scratch);
    try std.testing.expectEqualStrings("read", read.claims.scope);
    validation.ignore_unknown_claims = false;
    try expect.failure(error.InvalidClaims, jwt.verify(Claims, out.written(), &keys, validation, now, &scratch));
    try token(&out, "{\"exp\":1800000000,\"scope\":\"read\"}", "JWT");
    _ = try jwt.verify(Claims, out.written(), &keys, validation, now, &scratch);
}

test "claims held as a std.json.Value are signed as they stand" {
    const claims = try std.json.parseFromSlice(std.json.Value, gpa, "{\"exp\":1800000000,\"scope\":\"read\"}", .{});
    defer claims.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try jwt.sign(gpa, std.testing.io, &out.writer, .{}, claims.value, .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
    var scratch: [4096]u8 = undefined;
    const verified = try jwt.verify(struct { scope: []const u8 }, out.written(), &keys, base, now, &scratch);
    try std.testing.expectEqualStrings("read", verified.claims.scope);
    try expect.equal(@as(i64, 1800000000), verified.registered.exp.?);
}

test "a refused claim is named: the caller's, a registered one, absent or of another type" {
    const Claims = struct { email: []const u8, address: struct { city: []const u8 } = .{ .city = "" }, age: u8 = 0 };
    const Case = struct { claims: []const u8, err: anyerror, check: jws.Check, name: []const u8 };
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    for ([_]Case{
        .{ .claims = "{\"exp\":1800000000}", .err = error.InvalidClaims, .check = .claims, .name = "email" },
        .{ .claims = "{\"exp\":1800000000,\"email\":7}", .err = error.InvalidClaims, .check = .claims, .name = "email" },
        .{ .claims = "{\"exp\":1800000000,\"email\":\"a\",\"age\":300}", .err = error.InvalidClaims, .check = .claims, .name = "age" },
        // The claim, and not the member inside it.
        .{ .claims = "{\"exp\":1800000000,\"email\":\"a\",\"address\":{\"city\":1}}", .err = error.InvalidClaims, .check = .claims, .name = "address" },
        .{ .claims = "{\"exp\":\"soon\",\"email\":\"a\"}", .err = error.InvalidClaims, .check = .claims, .name = "exp" },
        .{ .claims = "{\"exp\":1800000000,\"jti\":1,\"email\":\"a\"}", .err = error.InvalidClaims, .check = .claims, .name = "jti" },
        .{ .claims = "{\"email\":\"a\"}", .err = error.MissingClaim, .check = .required, .name = "exp" },
        // A check that fails comes first: what the caller asked for is not looked at.
        .{ .claims = "{\"exp\":1}", .err = error.Expired, .check = .expired, .name = "" },
    }) |case| {
        try token(&out, case.claims, "JWT");
        var scratch: [4096]u8 = undefined;
        var diagnostics: jws.Diagnostics = .{};
        try expect.failure(case.err, jwt.verify(Claims, out.written(), &keys, .{ .algorithms = &.{.hs256}, .diagnostics = &diagnostics }, now, &scratch));
        try expect.equal(case.check, diagnostics.check);
        try std.testing.expectEqualStrings(case.name, diagnostics.claim.view());
    }
    var claim: jws.Diagnostics.ClaimName = .{};
    var scratch: [4096]u8 = undefined;
    try token(&out, "{\"exp\":1800000000}", "JWT");
    try expect.failure(error.InvalidClaims, jwt.inspect(Claims, out.written(), .{ .claim = &claim }, now, &scratch));
    try std.testing.expectEqualStrings("email", claim.view());
}
