//! Signed authorization answers (JWT Secured Authorization Response Mode for
//! OAuth 2.0, JARM): the authorization server's answer as one JWT, in the
//! parameter `response`. Its signature shows who gave the answer and that
//! nobody changed it on its way through the browser.
//!
//! `authorize.ResponseMode` asks for one. An encrypted answer (JARM §2.2) is
//! not read: it is refused as `Encrypted`.
const std = @import("std");
const clearance = @import("clearance");
const authorize = @import("authorize.zig");
const pkce = @import("pkce.zig");
const errors = @import("errors.zig");

const jws = clearance.jws;
const jwt = clearance.jwt;

/// What the client sent, and who may answer.
pub const Expected = struct {
    /// The `state` the request carried.
    state: []const u8,
    /// The authorization server's issuer identifier, as its metadata gave it:
    /// the JWT's `iss`.
    issuer: []const u8,
    /// The client: the JWT's only audience.
    client_id: []const u8,
    /// What the server signs its answers with: the client's registered
    /// `authorization_signed_response_alg`, never what the JWT says.
    algorithms: []const clearance.Algorithm,
    /// Clock skew forgiven on `exp`; at most five minutes.
    leeway: std.Io.Duration = .zero,
    diagnostics: ?*jws.Diagnostics = null,
};

/// Why an answer is refused: a JWT's reasons, and an answer's own.
pub const ReadError = jwt.VerifyError || error{
    /// No `response`: an answer that came unsigned is not read, for whoever
    /// can change one could take the signature away.
    MissingResponse,
    /// No `state` in the JWT, or another than the request's.
    StateMismatch,
    /// Neither a code nor an error.
    MissingCode,
};

/// How much scratch `read` takes at most for a query this long.
pub fn scratchLength(query_len: usize) usize {
    return query_len + jws.scratchLength(query_len);
}

/// Reads a signed answer from the redirect's query (`authorize.queryOf`) or
/// the body of a form post (JARM §2.4): the signature by one of `keys`, the
/// server's, under one of the caller's algorithms; `iss` the server, `aud`
/// the client alone, `exp` still to come; then `state`, then the code or the
/// error. Parameters beside `response` are not looked at. The answer lives in
/// `scratch`, `scratchLength(query.len)` bytes.
pub fn read(query: []const u8, keys: []const clearance.Key, expected: Expected, now: std.Io.Timestamp, scratch: []u8) ReadError!authorize.Callback {
    if (query.len > scratch.len) return error.ScratchTooSmall;
    const text = scratch[0..query.len];
    @memcpy(text, query);
    const values = try authorize.parameters(enum { response }, text);
    const token = values.get(.response) orelse return error.MissingResponse;
    const Claims = struct {
        state: ?[]const u8 = null,
        code: ?[]const u8 = null,
        @"error": ?[]const u8 = null,
        error_description: ?[]const u8 = null,
        error_uri: ?[]const u8 = null,
    };
    const verified = try jwt.verify(Claims, token, keys, .{
        .algorithms = expected.algorithms,
        .issuer = expected.issuer,
        .audience = expected.client_id,
        .required = .{ .iss = true, .aud = true, .exp = true },
        .leeway = expected.leeway,
        .max_bytes = .fromRaw(@max(token.len, 1)),
        .diagnostics = expected.diagnostics,
    }, now, scratch[query.len..]);
    // An answer another client could be given too is no answer to this one.
    if (verified.registered.aud.values.len != 1) {
        if (expected.diagnostics) |d| d.check = .audience;
        return error.WrongAudience;
    }
    const claims = verified.claims;
    const state = claims.state orelse return error.StateMismatch;
    if (!pkce.same(state, expected.state)) return error.StateMismatch;
    return authorize.callbackOf(.{ .code = claims.code, .@"error" = claims.@"error", .error_description = claims.error_description, .error_uri = claims.error_uri });
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const aegis = @import("aegis");

const test_secret: [32]u8 = @splat(0x33);
const test_keys = [_]clearance.Key{clearance.Key.hmac(&test_secret)};
const test_now: std.Io.Timestamp = aegis.units.Instant(.real, .second, i64).fromRaw(1_311_281_000).toTimestamp();
const test_expected: Expected = .{ .state = "S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw", .issuer = "https://accounts.example.com", .client_id = "s6BhdRkqt3", .algorithms = &.{.hs256} };

/// `response=` and a JWT of `claims`.
fn signedAnswer(out: *std.Io.Writer.Allocating, claims: []const u8) !void {
    out.clearRetainingCapacity();
    try out.writer.writeAll("response=");
    try jws.sign(testing.allocator, testing.io, &out.writer, .{}, claims, .{ .hmac = .{ .alg = .hs256, .secret = &test_secret } });
}

test "JARM §2.1's answers: a code, and an error" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var scratch: [16384]u8 = undefined;
    try signedAnswer(&out,
        \\{"iss":"https://accounts.example.com","aud":"s6BhdRkqt3","exp":1311281970,"code":"PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA",
        \\"state":"S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw"}
    );
    const answer = try read(out.written(), &test_keys, test_expected, test_now, scratch[0..scratchLength(out.written().len)]);
    try testing.expectEqualStrings("PyyFaux2o7Q0YfXBU32jhw.5FXSQpvr8akv9CeRDSd0QA", answer.code);
    try signedAnswer(&out,
        \\{"error":"access_denied","state":"S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw","iss":"https://accounts.example.com","aud":"s6BhdRkqt3","exp":1311281970}
    );
    const refused = try read(out.written(), &test_keys, test_expected, test_now, &scratch);
    try expect.equal(errors.Code.access_denied, refused.refused.code);
}

test "an answer from another, for another, late, without its state or unsigned is refused" {
    const state = "\"state\":\"S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw\"";
    const iss = "\"iss\":\"https://accounts.example.com\"";
    const Case = struct { claims: []const u8, err: anyerror };
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var scratch: [16384]u8 = undefined;
    for ([_]Case{
        .{ .claims = "{\"iss\":\"https://evil.example\",\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970,\"code\":\"c\"," ++ state ++ "}", .err = error.WrongIssuer },
        .{ .claims = "{\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970,\"code\":\"c\"," ++ state ++ "}", .err = error.MissingClaim },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"other\",\"exp\":1311281970,\"code\":\"c\"," ++ state ++ "}", .err = error.WrongAudience },
        .{ .claims = "{" ++ iss ++ ",\"aud\":[\"s6BhdRkqt3\",\"other\"],\"exp\":1311281970,\"code\":\"c\"," ++ state ++ "}", .err = error.WrongAudience },
        .{ .claims = "{" ++ iss ++ ",\"exp\":1311281970,\"code\":\"c\"," ++ state ++ "}", .err = error.MissingClaim },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"exp\":1311280970,\"code\":\"c\"," ++ state ++ "}", .err = error.Expired },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"code\":\"c\"," ++ state ++ "}", .err = error.MissingClaim },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970,\"code\":\"c\",\"state\":\"other\"}", .err = error.StateMismatch },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970,\"code\":\"c\"}", .err = error.StateMismatch },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970," ++ state ++ "}", .err = error.MissingCode },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970,\"code\":\"c\",\"error\":\"access_denied\"," ++ state ++ "}", .err = error.Malformed },
        .{ .claims = "{" ++ iss ++ ",\"aud\":\"s6BhdRkqt3\",\"exp\":1311281970,\"code\":7," ++ state ++ "}", .err = error.InvalidClaims },
    }) |case| {
        try signedAnswer(&out, case.claims);
        try expect.failure(case.err, read(out.written(), &test_keys, test_expected, test_now, &scratch));
    }

    // The last one's JWT under another key, another algorithm, and twice.
    const other: [32]u8 = @splat(0x44);
    try expect.failure(error.InvalidSignature, read(out.written(), &.{clearance.Key.hmac(&other)}, test_expected, test_now, &scratch));
    var asymmetric = test_expected;
    asymmetric.algorithms = &.{.es256};
    try expect.failure(error.AlgorithmNotAllowed, read(out.written(), &test_keys, asymmetric, test_now, &scratch));
    const twice = try std.mem.concat(testing.allocator, u8, &.{ out.written(), "&", out.written() });
    defer testing.allocator.free(twice);
    try expect.failure(error.Malformed, read(twice, &test_keys, test_expected, test_now, &scratch));
    // The parameters of an unsigned answer are none.
    try expect.failure(error.MissingResponse, read("code=c&state=S8NJ7uqk5fY4EjNvP_G_FtyJu6pUsvH9jsYni9dMAJw", &test_keys, test_expected, test_now, &scratch));
    try expect.failure(error.MissingResponse, read("", &test_keys, test_expected, test_now, &scratch));
    try expect.failure(error.Malformed, read("response=", &test_keys, test_expected, test_now, &scratch));
    try expect.failure(error.Encrypted, read("response=a.b.c.d.e", &test_keys, test_expected, test_now, &scratch));
    try expect.failure(error.ScratchTooSmall, read(out.written(), &test_keys, test_expected, test_now, scratch[0..16]));
}
