//! A resource server's token check: the token read from `Authorization:
//! Bearer` (RFC 6750 §2.1; never from the query) or `Authorization: DPoP`
//! with its proof (RFC 9449 §7), checked as a JWT access token (RFC 9068)
//! with a remote key set or asked of the authorization server (RFC 7662),
//! held to this resource as its audience, to the scopes the request needs,
//! and to the key its DPoP proof holds when it is bound; and the answer when
//! it fails: 400, 401 or 403 with the `WWW-Authenticate` challenges that say
//! why (RFC 6750 §3, RFC 9449 §7.1) and where this resource's metadata is
//! (RFC 9728 §5.1).
const std = @import("std");
const expect = @import("shakedown").expect;
const time = @import("clearance").time;
const uplink = @import("uplink");
const clearance = @import("clearance");
const challenge = @import("../challenge.zig");
const errors = @import("../errors.zig");
const RemoteKeySet = @import("RemoteKeySet.zig");
const Introspector = @import("Introspector.zig");

const access_token = clearance.access_token;
const jws = clearance.jws;
const dpop = clearance.dpop;
const Algorithm = clearance.Algorithm;

/// Where tokens are checked.
pub const Source = union(enum) {
    /// JWT access tokens, verified with the authorization server's keys.
    keys: struct { set: *RemoteKeySet, algorithms: []const Algorithm },
    /// Tokens of any form, asked of the authorization server.
    introspection: *Introspector,
};

/// A further issuer whose JWT access tokens a resource takes, with the keys
/// it alone signs with. A token is held to the entry its `iss` names and to
/// nothing of another's.
pub const Issuer = struct {
    /// Its identifier: `iss`, byte for byte.
    issuer: []const u8,
    set: *RemoteKeySet,
    algorithms: []const Algorithm,
    /// What its tokens name this resource as, when that is not
    /// `Verifier.resource` or one of its `other_resources`.
    audience: ?[]const u8 = null,
};

/// Who the token speaks for. Strings live in the arena `verify` was given.
pub const Principal = struct {
    /// What the token was presented as: a refusal answers in it.
    scheme: Scheme,
    /// Who issued the token: the verifier's own text of it. A subject is
    /// unique at its issuer alone, so with several a user is the two together.
    issuer: []const u8 = "",
    subject: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    /// Space-separated.
    scope: ?[]const u8 = null,
    /// Seconds since the epoch.
    expires_at: ?i64 = null,
    /// The DPoP key the token is bound to, when it was presented with its
    /// proof.
    jkt: ?[32]u8 = null,
    /// How the user signed in, as their authentication context class, and
    /// when, in seconds since the epoch; null where the token does not say.
    acr: ?[]const u8 = null,
    auth_time: ?i64 = null,
};

/// How a user must have signed in for a request (RFC 9470).
pub const Authentication = struct {
    /// The authentication context classes taken, the most wanted first;
    /// empty takes any, and a token that names none.
    acr_values: []const []const u8 = &.{},
    /// How long ago the user may have signed in at most, in whole seconds;
    /// null is any time, or none said.
    max_age: ?std.Io.Duration = null,
};

/// What of the request the check reads.
pub const Request = struct {
    /// The `Authorization` value; null when the request has none.
    authorization: ?[]const u8,
    /// Every `DPoP` field the request carries (RFC 9449 §4.3: one, for a
    /// DPoP token).
    dpop: []const []const u8 = &.{},
    /// The method and the absolute URL the request was received at: what a
    /// DPoP proof names.
    method: []const u8 = "GET",
    url: []const u8 = "",
    /// The TLS client certificate (DER) the connection proved, when it is
    /// mutual TLS (uplink's `server.Request.peer_certificate`): a token
    /// bound to a certificate (RFC 8705 §3) must name this one. A resumed
    /// TLS session proves no certificate (cloak keeps no peer's leaf across
    /// resumption), so a certificate-bound token over one is refused: the
    /// client sends it on a full handshake.
    client_certificate: ?[]const u8 = null,
};

/// How a resource that takes DPoP-bound tokens checks their proofs.
pub const Dpop = struct {
    /// The asymmetric algorithms accepted for proofs.
    algorithms: []const Algorithm,
    /// Where proofs' `jti`s are kept for their life (RFC 9449 §11.1), each
    /// recorded once its access token is found valid: requests without one
    /// take no place. Null records none: the same proof is accepted again
    /// for as long as `max_age` and the leeway let it, unless the caller
    /// stops it (a `nonce` it uses once).
    replay: ?*clearance.jwt.Replay,
    max_age: std.Io.Duration = .fromSeconds(60),
    /// The nonce proofs must carry, when the resource gives them (§9); the
    /// caller rotates it. A proof without it is answered `use_dpop_nonce`
    /// with it in `DPoP-Nonce`.
    nonce: ?[]const u8 = null,
};

/// A request refused: the status to answer with and its challenges.
pub const Refusal = struct {
    /// 400 (a malformed `Authorization`), 401 (no token, or one not valid
    /// here) or 403 (a valid token without the scopes needed).
    status: std.http.Status,
    challenge: challenge.Bearer,
    /// The `DPoP` challenge beside it, for a resource that takes DPoP
    /// tokens: the error is in the scheme the request used.
    dpop: ?challenge.Bearer = null,
    /// The `DPoP-Nonce` to answer with (RFC 9449 §9).
    dpop_nonce: ?[]const u8 = null,

    /// Writes the `WWW-Authenticate` value: the Bearer challenge, then the
    /// DPoP one.
    pub fn write(r: Refusal, w: *std.Io.Writer) challenge.WriteError!void {
        try challenge.write(w, r.challenge);
        if (r.dpop) |d| {
            try w.writeAll(", ");
            try challenge.write(w, d);
        }
    }
};

pub const Outcome = union(enum) {
    allowed: Principal,
    refused: Refusal,
};

/// What `Verifier.verifyClaims` gives: the principal and the token's claims as
/// the caller's type, or the refusal.
pub fn ClaimsOutcome(comptime Claims: type) type {
    return union(enum) {
        allowed: struct { principal: Principal, claims: Claims },
        refused: Refusal,
    };
}

/// A token examined: the outcome, and when it is allowed everything it says,
/// as one JSON object.
const Examined = struct { outcome: Outcome, claims: []const u8 = "" };

pub const CheckError = error{
    /// The key server or the introspection endpoint could not answer, or
    /// refused this resource server's credentials, or the DPoP replay set
    /// is full: a 503, not the client's fault.
    Unavailable,
    Canceled,
    OutOfMemory,
};

pub const Verifier = struct {
    source: Source,
    /// The authorization server's issuer identifier.
    issuer: []const u8,
    /// This resource's identifier: the audience every token must name.
    resource: []const u8,
    /// More identifiers this resource goes by: a token naming one of them is
    /// for it too.
    other_resources: []const []const u8 = &.{},
    /// More issuers of JWT access tokens. A token whose `iss` is one of
    /// theirs is verified with that one's keys and no others; every other token is
    /// `source`'s to check, `issuer` its issuer.
    issuers: []const Issuer = &.{},
    /// Where this resource's metadata is, named in every challenge.
    resource_metadata: ?[]const u8 = null,
    realm: ?[]const u8 = null,
    leeway: std.Io.Duration = .zero,
    max_token_bytes: jws.Bytes = .literal("16KiB"),
    /// Set to take DPoP-bound tokens (RFC 9449 §7); null takes bearer tokens
    /// alone, a bound one refused.
    dpop: ?Dpop = null,

    /// Checks `request` for a token valid here that grants every scope of
    /// `scopes`: `verify`, then `grants`. A request that learns its scopes
    /// later, or asks for them more than once, calls the two itself.
    pub fn check(v: *const Verifier, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, request: Request, scopes: []const []const u8) CheckError!Outcome {
        const outcome = try v.verify(io, http, arena, request);
        switch (outcome) {
            .refused => {},
            .allowed => |p| if (try v.grants(arena, &p, scopes)) |missing| return .{ .refused = missing },
        }
        return outcome;
    }

    /// Whether `p`, whom `verify` allowed, holds every scope of `scopes`:
    /// null when it does, otherwise the 403 naming them all, in the scheme
    /// the token was presented with. Asks nothing of the network and records
    /// nothing, so any number of times for one request. The refusal lives in
    /// `arena`.
    pub fn grants(v: *const Verifier, arena: std.mem.Allocator, p: *const Principal, scopes: []const []const u8) std.mem.Allocator.Error!?Refusal {
        if (access_token.hasScopes(p.scope, scopes)) return null;
        const needed = try std.mem.join(arena, " ", scopes);
        return try v.refusal(arena, .forbidden, p.scheme, .insufficient_scope, null, needed);
    }

    /// Whether `p`, whom `verify` allowed, signed in as `required` says: null
    /// when they did, otherwise the 401 that has the client ask for a new
    /// sign-in (RFC 9470 §3), in the scheme the token was presented with. What
    /// the token does not say does not meet a requirement. Like `grants` it
    /// asks nothing of the network. The refusal lives in `arena`.
    pub fn authenticated(v: *const Verifier, arena: std.mem.Allocator, p: *const Principal, required: Authentication, now: std.Io.Timestamp) std.mem.Allocator.Error!?Refusal {
        const at_level = required.acr_values.len == 0 or for (required.acr_values) |taken| {
            if (std.mem.eql(u8, taken, p.acr orelse break false)) break true;
        } else false;
        const longest: ?time.Span = if (required.max_age) |age| time.wholeSeconds(age, .down) else null;
        const in_time = if (longest) |age| blk: {
            const at: time.NumericDate = .fromRaw(p.auth_time orelse break :blk false);
            const since = at.saturatingDurationTo(.fromRaw(time.unixSeconds(now)));
            break :blk since.compare(age.saturatingAdd(time.wholeSeconds(v.leeway, .down))) != .gt;
        } else true;
        if (at_level and in_time) return null;
        var refused = try v.refusal(arena, .unauthorized, p.scheme, .insufficient_user_authentication, null, null);
        const named = if (refused.dpop) |*d| (if (p.scheme == .dpop) d else &refused.challenge) else &refused.challenge;
        // All that is asked for, for one new sign-in to meet.
        if (required.acr_values.len != 0) named.acr_values = try std.mem.join(arena, " ", required.acr_values);
        if (longest) |age| named.max_age = std.math.cast(u32, age.raw()) orelse std.math.maxInt(u32);
        return refused;
    }

    /// Checks `request` for a token valid here, whatever it grants: a bearer
    /// token, or a DPoP token with its proof, which is then recorded in
    /// `Dpop.replay`. Once per request: with a replay set, a second call
    /// refuses the request's proof as a replay.
    pub fn verify(v: *const Verifier, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, request: Request) CheckError!Outcome {
        return (try v.examine(io, http, arena, request)).outcome;
    }

    /// `verify`, then the token's claims read into `Claims`, a struct of the
    /// caller's: from the JWT, or from the introspection answer. They are read
    /// once the token has passed every check, its proof recorded, and never
    /// before. One that is absent and has no default, or is of another type,
    /// refuses the token (401 `invalid_token`), the description naming it.
    /// Strings live in `arena`.
    pub fn verifyClaims(v: *const Verifier, comptime Claims: type, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, request: Request) CheckError!ClaimsOutcome(Claims) {
        const examined = try v.examine(io, http, arena, request);
        const principal = switch (examined.outcome) {
            .refused => |refused| return .{ .refused = refused },
            .allowed => |principal| principal,
        };
        var claim: jws.Diagnostics.ClaimName = .{};
        const claims = clearance.jwt.decode(Claims, arena, examined.claims, true, &claim) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidClaims => {
                const description = if (claim.len == 0) "claims" else try std.mem.concat(arena, u8, &.{ "claim ", claim.view() });
                return .{ .refused = try v.refusal(arena, .unauthorized, principal.scheme, .invalid_token, description, null) };
            },
        };
        return .{ .allowed = .{ .principal = principal, .claims = claims } };
    }

    fn examine(v: *const Verifier, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, request: Request) CheckError!Examined {
        const presented = switch (credentials(request.authorization)) {
            .none => return v.refuse(arena, .unauthorized, .bearer, null, null),
            .malformed => return v.refuse(arena, .bad_request, .bearer, .invalid_request, "malformed Authorization"),
            .token => |t| t,
        };
        const scheme = presented.scheme;
        // A resource without DPoP reads another scheme as no token.
        if (scheme == .dpop and v.dpop == null) return v.refuse(arena, .unauthorized, .bearer, null, null);
        const token = presented.token;
        if (v.max_token_bytes.compare(.fromRaw(token.len)) == .lt) return v.refuse(arena, .unauthorized, scheme, .invalid_token, "size");
        const now = std.Io.Clock.real.now(io);

        var binding: access_token.Binding = .{};
        if (request.client_certificate) |der| {
            var h: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(der, &h, .{});
            binding.mtls = h;
        }
        var proved: ?*const dpop.Verified = null;
        if (scheme == .dpop) {
            const d = v.dpop.?;
            if (request.dpop.len != 1) return v.refuse(arena, .unauthorized, .dpop, .invalid_dpop_proof, "one DPoP proof");
            const text = request.dpop[0];
            var diagnostics: jws.Diagnostics = .{};
            const expected: dpop.Expected = .{
                .algorithms = d.algorithms,
                .htm = request.method,
                .htu = request.url,
                .access_token = token,
                .nonce = d.nonce,
                .max_age = d.max_age,
                .leeway = v.leeway,
                .diagnostics = &diagnostics,
            };
            // Held to its bound before room is made for it.
            if (expected.max_bytes.compare(.fromRaw(text.len)) == .lt) return v.refuse(arena, .unauthorized, .dpop, .invalid_dpop_proof, "size");
            const scratch = try arena.alloc(u8, jws.scratchLength(text.len));
            const proof = try arena.create(dpop.Verified);
            dpop.verifyProof(io, text, expected, now, scratch, proof) catch |err| return switch (err) {
                error.UseNonce => v.refuse(arena, .unauthorized, .dpop, .use_dpop_nonce, null),
                else => v.refuse(arena, .unauthorized, .dpop, .invalid_dpop_proof, @tagName(diagnostics.check)),
            };
            binding.dpop = proof.thumbprint;
            proved = proof;
        }
        const examined = if (try v.further(arena, token)) |i| try v.checkJwt(io, http, arena, i, token, binding, scheme, now) else switch (v.source) {
            .keys => |k| try v.checkJwt(io, http, arena, .{ .issuer = v.issuer, .set = k.set, .algorithms = k.algorithms }, token, binding, scheme, now),
            .introspection => |i| try v.checkIntrospected(io, http, arena, i, token, binding, scheme, now),
        };
        if (examined.outcome == .refused) return examined;
        if (proved) |proof| if (v.dpop.?.replay) |replay| dpop.record(io, replay, proof, v.dpop.?.max_age, v.leeway, now) catch |err| return switch (err) {
            error.Replayed => v.refuse(arena, .unauthorized, .dpop, .invalid_dpop_proof, "replay"),
            error.ReplayFull => error.Unavailable,
            error.Canceled => error.Canceled,
        };
        return examined;
    }

    /// The further issuer `token` names, or null: it names none of them, or is
    /// no JWT, and `source` judges it. What it names is only which keys to try.
    fn further(v: *const Verifier, arena: std.mem.Allocator, token: []const u8) std.mem.Allocator.Error!?Issuer {
        if (v.issuers.len == 0) return null;
        const scratch = try arena.alloc(u8, jws.scratchLength(token.len));
        const named = clearance.jwt.claimedIssuer(token, v.max_token_bytes, scratch) catch |err| switch (err) {
            // `source` refuses what is no token, and asks about an opaque one.
            else => return null,
        };
        for (v.issuers) |i| if (std.mem.eql(u8, i.issuer, named)) return i;
        return null;
    }

    fn checkJwt(v: *const Verifier, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, issuer: Issuer, token: []const u8, binding: access_token.Binding, scheme: Scheme, now: std.Io.Timestamp) CheckError!Examined {
        const scratch = try arena.alloc(u8, jws.scratchLength(token.len));
        var want: RemoteKeySet.Want = .current;
        while (true) {
            var lease = issuer.set.lease(io, http, want) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.OutOfMemory => error.OutOfMemory,
                else => error.Unavailable,
            };
            defer lease.release();
            var diagnostics: jws.Diagnostics = .{};
            const expected: access_token.Expected = .{
                .algorithms = issuer.algorithms,
                .issuer = issuer.issuer,
                .audience = issuer.audience orelse v.resource,
                .other_audiences = if (issuer.audience == null) v.other_resources else &.{},
                .leeway = v.leeway,
                .binding = binding,
                .max_bytes = v.max_token_bytes,
                .diagnostics = &diagnostics,
            };
            const verified = access_token.verify(void, token, lease.keys, expected, now, scratch) catch |err| {
                // A key the set lacks: fetched again once, as its cooldown allows.
                if (err == error.NoKey and want == .current) {
                    want = .missing_key;
                    continue;
                }
                return v.refuse(arena, .unauthorized, scheme, .invalid_token, @tagName(diagnostics.check));
            };
            // The strings live in `scratch`, the arena's; none in the keys.
            return .{ .claims = verified.payload, .outcome = .{ .allowed = .{
                .scheme = scheme,
                .issuer = issuer.issuer,
                .subject = verified.registered.sub,
                .client_id = verified.access.client_id,
                .scope = verified.access.scope,
                .expires_at = verified.registered.exp,
                .jkt = binding.dpop,
                .acr = verified.access.acr,
                .auth_time = verified.access.auth_time,
            } } };
        }
    }

    fn checkIntrospected(v: *const Verifier, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, introspector: *Introspector, token: []const u8, binding: access_token.Binding, scheme: Scheme, now: std.Io.Timestamp) CheckError!Examined {
        const result = introspector.introspect(io, http, arena, token) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => error.Unavailable,
        };
        const i = switch (result) {
            .refused => |e| {
                // The server introspects no token of this kind (oidc-provider
                // says so of the JWT access tokens it issues, with RFC 7009's
                // code): the token is not shown valid here, the client's to fix.
                if (e.code == .unsupported_token_type)
                    return v.refuse(arena, .unauthorized, scheme, .invalid_token, "unsupported_token_type");
                // The server refused this resource server's own credentials,
                // or failed.
                return error.Unavailable;
            },
            .introspected => |i| i,
        };
        const today = time.NumericDate.fromRaw(time.unixSeconds(now));
        const leeway = time.wholeSeconds(v.leeway, .down);
        if (!i.active) return v.refuse(arena, .unauthorized, scheme, .invalid_token, "inactive");
        access_token.holds(binding, i.jkt, i.x5t_s256, i.bound and i.jkt == null and i.x5t_s256 == null) catch |err| return v.refuse(arena, .unauthorized, scheme, .invalid_token, switch (err) {
            error.BoundToken => "bound",
            error.WrongBinding => "binding",
        });
        if (i.exp) |exp| if (today.compare(time.NumericDate.fromRaw(exp).saturatingAdd(leeway)) != .lt) return v.refuse(arena, .unauthorized, scheme, .invalid_token, "expired");
        if (i.nbf) |nbf| if (today.saturatingAdd(leeway).compare(.fromRaw(nbf)) == .lt) return v.refuse(arena, .unauthorized, scheme, .invalid_token, "not_yet_valid");
        if (i.iss) |iss| if (!std.mem.eql(u8, iss, v.issuer)) return v.refuse(arena, .unauthorized, scheme, .invalid_token, "issuer");
        // A token must name this resource: one for another would be replayed
        // here (RFC 8707, MCP's audience rule).
        const named = i.hasAudience(v.resource) or for (v.other_resources) |other| {
            if (i.hasAudience(other)) break true;
        } else false;
        if (!named) return v.refuse(arena, .unauthorized, scheme, .invalid_token, "audience");
        return .{ .claims = i.json, .outcome = .{ .allowed = .{ .scheme = scheme, .issuer = v.issuer, .subject = i.sub, .client_id = i.client_id, .scope = i.scope, .expires_at = i.exp, .jkt = binding.dpop, .acr = i.acr, .auth_time = i.auth_time } } };
    }

    /// `refusal` for a token that is none, or not valid here.
    fn refuse(v: *const Verifier, arena: std.mem.Allocator, status: std.http.Status, scheme: Scheme, code: ?errors.Code, description: ?[]const u8) std.mem.Allocator.Error!Examined {
        return .{ .outcome = .{ .refused = try v.refusal(arena, status, scheme, code, description, null) } };
    }

    /// The refusal: its error in the challenge of the scheme the request
    /// used, a bare challenge of the other beside it when the resource takes
    /// DPoP, the nonce when the proof needs one.
    fn refusal(v: *const Verifier, arena: std.mem.Allocator, status: std.http.Status, scheme: Scheme, code: ?errors.Code, description: ?[]const u8, scope: ?[]const u8) std.mem.Allocator.Error!Refusal {
        const named: challenge.Bearer = .{
            .realm = v.realm,
            .@"error" = code,
            .error_description = description,
            .scope = scope,
            .resource_metadata = v.resource_metadata,
        };
        const bare: challenge.Bearer = .{ .realm = v.realm, .resource_metadata = v.resource_metadata };
        const d = v.dpop orelse return .{ .status = status, .challenge = named };
        var algs: std.Io.Writer.Allocating = .init(arena);
        for (d.algorithms, 0..) |a, i| {
            if (i != 0) algs.writer.writeByte(' ') catch return error.OutOfMemory;
            algs.writer.writeAll(a.name()) catch return error.OutOfMemory;
        }
        var bearer = if (scheme == .bearer) named else bare;
        var other = if (scheme == .dpop) named else bare;
        bearer.scheme = .bearer;
        other.scheme = .dpop;
        other.algs = algs.written();
        return .{
            .status = status,
            .challenge = bearer,
            .dpop = other,
            .dpop_nonce = if (code == .use_dpop_nonce) d.nonce else null,
        };
    }
};

/// The schemes a token is presented with.
pub const Scheme = challenge.Bearer.Scheme;

/// A token as `Authorization` presents it.
pub const Presented = struct { scheme: Scheme, token: []const u8 };

/// What an `Authorization` value holds for a token check.
pub const Credentials = union(enum) { none, malformed, token: Presented };

/// The token of an `Authorization: Bearer` or `Authorization: DPoP` value
/// (RFC 6750 §2.1, RFC 9449 §7.1): the scheme without case, one or more
/// spaces, a b64token. Another scheme is no token.
pub fn credentials(authorization: ?[]const u8) Credentials {
    const value = authorization orelse return .none;
    const space = std.mem.findScalar(u8, value, ' ') orelse value.len;
    const scheme: Scheme = if (std.ascii.eqlIgnoreCase(value[0..space], "bearer")) .bearer else if (std.ascii.eqlIgnoreCase(value[0..space], "dpop")) .dpop else return .none;
    return switch (bearerToken(value[space..])) {
        .none, .malformed => .malformed,
        .token => |t| .{ .token = .{ .scheme = scheme, .token = t } },
    };
}

/// What follows a scheme: a token, or nothing usable.
const Extracted = union(enum) { none, malformed, token: []const u8 };

/// A b64token after its scheme (RFC 6750 §2.1): one or more spaces, then
/// the token and nothing else.
fn bearerToken(rest: []const u8) Extracted {
    if (rest.len == 0 or rest[0] != ' ') return .malformed;
    const token = std.mem.trimStart(u8, rest, " ");
    if (token.len == 0) return .malformed;
    var i: usize = 0;
    while (i < token.len and (std.ascii.isAlphanumeric(token[i]) or std.mem.findScalar(u8, "-._~+/", token[i]) != null)) i += 1;
    if (i == 0) return .malformed;
    while (i < token.len and token[i] == '=') i += 1;
    if (i != token.len) return .malformed;
    return .{ .token = token };
}

test "the token is read from a Bearer or DPoP value alone" {
    try std.testing.expectEqualStrings("mF_9.B5f-4.1JqM", credentials("Bearer mF_9.B5f-4.1JqM").token.token);
    try expect.equal(Scheme.bearer, credentials("Bearer mF_9.B5f-4.1JqM").token.scheme);
    try std.testing.expectEqualStrings("abc==", credentials("bearer   abc==").token.token);
    try expect.equal(Scheme.dpop, credentials("DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU").token.scheme);
    try expect.equal(Credentials.none, credentials(null));
    try expect.equal(Credentials.none, credentials("Basic dXNlcjpwdw=="));
    try expect.equal(Credentials.malformed, credentials("Bearer"));
    try expect.equal(Credentials.malformed, credentials("DPoP"));
    try expect.equal(Credentials.malformed, credentials("Bearer "));
    try expect.equal(Credentials.malformed, credentials("Bearer a b"));
    try expect.equal(Credentials.malformed, credentials("Bearer a=b"));
    try expect.equal(Credentials.malformed, credentials("Bearer \"a\""));
}
