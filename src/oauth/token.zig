//! The token endpoint (RFC 6749 §3.2, §4.1.3, §4.4, §6 as OAuth 2.1 §3.2 has
//! them): the grants clearance asks for written as form requests, and the
//! answer read into a `TokenSet` or the server's error.
const std = @import("std");
const time = @import("clearance").time;
const aegis = @import("aegis");
const strand = @import("strand");
const form = @import("uplink.wire").form;
const client_auth = @import("client_auth.zig");
const errors = @import("errors.zig");
const exchange = @import("exchange.zig");
const ciba = @import("ciba.zig");
const device = @import("device.zig");
const Scratch = @import("scratch.zig").Scratch;

/// What the client asks a token for.
pub const Grant = union(enum) {
    /// The code from the authorization response (OAuth 2.1 §4.1.3).
    authorization_code: struct {
        code: []const u8,
        /// The `redirect_uri` the authorization request carried.
        redirect_uri: []const u8,
        /// `Pkce.verifier`.
        code_verifier: []const u8,
    },
    /// A new access token for a refresh token (OAuth 2.1 §4.3).
    refresh_token: struct {
        refresh_token: []const u8,
        /// Space-separated; at most what was granted. Null keeps the grant's.
        scope: ?[]const u8 = null,
    },
    /// The client on its own behalf (OAuth 2.1 §4.2).
    client_credentials: struct {
        scope: ?[]const u8 = null,
    },
    /// One token for another (RFC 8693 §2.1): an identity provider's for an
    /// ID-JAG, in MCP's enterprise-managed authorization.
    token_exchange: exchange.Request,
    /// A JWT as the grant (RFC 7523 §2.1): an ID-JAG redeemed at the
    /// authorization server it names, or a workload's identity token.
    jwt_bearer: struct {
        assertion: []const u8,
        /// Space-separated. Null: what the assertion carries, or the
        /// server's default.
        scope: ?[]const u8 = null,
    },
    /// A device's code, redeemed once the person has entered its user code
    /// (RFC 8628 §3.4).
    device_code: struct {
        device_code: []const u8,
    },
    /// A user's approval asked for through the backchannel (CIBA Core
    /// §10.1).
    ciba: struct {
        auth_req_id: []const u8,
    },
    /// A grant clearance has no member for (RFC 6749 §4.5): a server's own,
    /// or an extension's. It is sent, and its answer read, as the others are.
    other: struct {
        /// The type's absolute URI.
        grant_type: []const u8,
        /// The grant's own parameters, `scope` among them, in this order. The
        /// client's and `RequestOptions`' are added to them.
        parameters: []const form.Pair = &.{},
    },

    /// The grant type it is sent as.
    pub fn typeName(g: Grant) []const u8 {
        return switch (g) {
            .authorization_code => "authorization_code",
            .refresh_token => "refresh_token",
            .client_credentials => "client_credentials",
            .token_exchange => exchange.grant_type,
            .jwt_bearer => jwt_bearer_grant_type,
            .device_code => device.grant_type,
            .ciba => ciba.grant_type,
            .other => |o| o.grant_type,
        };
    }
};

/// The grant type of a JWT used as an authorization grant (RFC 7523 §2.1).
pub const jwt_bearer_grant_type = "urn:ietf:params:oauth:grant-type:jwt-bearer";

pub const RequestOptions = struct {
    /// RFC 8707's `resource`, once each.
    resources: []const []const u8 = &.{},
    /// Any further parameters, written last.
    extra: []const form.Pair = &.{},
};

/// The token request for `grant`, authenticated as `client` says; null
/// sends no client at all (a JWT-bearer grant whose assertion is the only
/// credential, RFC 7521 §4.1).
pub fn request(gpa: std.mem.Allocator, io: std.Io, client: ?client_auth.Client, grant: Grant, options: RequestOptions, context: client_auth.Context) client_auth.Error!client_auth.FormRequest {
    // A grant's own fields are at most six (a token exchange's, with its type),
    // or the type and what the caller gives.
    const own = switch (grant) {
        .other => |o| 1 + o.parameters.len,
        else => 6,
    };
    var pairs: client_auth.Fields = try .init(gpa, own + options.resources.len + options.extra.len);
    defer pairs.deinit(gpa);
    pairs.add(&.{.{ .name = "grant_type", .value = grant.typeName() }});
    switch (grant) {
        .authorization_code => |g| pairs.add(&.{
            .{ .name = "code", .value = g.code },
            .{ .name = "redirect_uri", .value = g.redirect_uri },
            .{ .name = "code_verifier", .value = g.code_verifier },
        }),
        .refresh_token => |g| {
            pairs.add(&.{.{ .name = "refresh_token", .value = g.refresh_token }});
            if (g.scope) |scope| pairs.add(&.{.{ .name = "scope", .value = scope }});
        },
        .client_credentials => |g| if (g.scope) |scope| pairs.add(&.{.{ .name = "scope", .value = scope }}),
        .token_exchange => |g| {
            if (g.requested_token_type) |t| pairs.add(&.{.{ .name = "requested_token_type", .value = t }});
            pairs.add(&.{
                .{ .name = "subject_token", .value = g.subject_token },
                .{ .name = "subject_token_type", .value = g.subject_token_type },
            });
            if (g.audience) |a| pairs.add(&.{.{ .name = "audience", .value = a }});
            if (g.scope) |scope| pairs.add(&.{.{ .name = "scope", .value = scope }});
        },
        .jwt_bearer => |g| {
            pairs.add(&.{.{ .name = "assertion", .value = g.assertion }});
            if (g.scope) |scope| pairs.add(&.{.{ .name = "scope", .value = scope }});
        },
        .device_code => |g| pairs.add(&.{.{ .name = "device_code", .value = g.device_code }}),
        .ciba => |g| pairs.add(&.{.{ .name = "auth_req_id", .value = g.auth_req_id }}),
        .other => |g| pairs.add(g.parameters),
    }
    for (options.resources) |resource| pairs.add(&.{.{ .name = "resource", .value = resource }});
    pairs.add(options.extra);
    return client_auth.formRequest(gpa, io, client, pairs.items(), context);
}

/// The token types clearance uses. A response naming another is refused: a
/// client must not use a token whose type it does not understand (RFC 6749
/// §7.1).
pub const TokenType = enum {
    bearer,
    /// Bound to the client's DPoP key (RFC 9449 §5): presented with a proof
    /// of it, `oauth.dpop.Session.headers`.
    dpop,

    pub fn name(t: TokenType) []const u8 {
        return switch (t) {
            .bearer => "Bearer",
            .dpop => "DPoP",
        };
    }

    /// The type a response names, compared without case (RFC 6749 §5.1):
    /// DPoP only when the request sent a proof.
    fn parse(text: []const u8, dpop: bool) ?TokenType {
        if (std.ascii.eqlIgnoreCase(text, "bearer")) return .bearer;
        if (dpop and std.ascii.eqlIgnoreCase(text, "dpop")) return .dpop;
        return null;
    }
};

/// The tokens a grant gave, owned. The tokens are secrets: they live in
/// memory `deinit` wipes.
pub const TokenSet = struct {
    access_token: []const u8,
    token_type: TokenType = .bearer,
    /// When the access token expires, in seconds since the epoch: the
    /// response's `expires_in` from the moment it was read.
    expires_at: ?i64 = null,
    refresh_token: ?[]const u8 = null,
    /// The granted scope, space-separated.
    scope: ?[]const u8 = null,
    /// An OpenID Connect ID token, not yet validated.
    id_token: ?[]const u8 = null,
    /// The client the grant gave the tokens to: the only one that refreshes
    /// them (RFC 6749 §6). Null when the grant was asked for with no client.
    client_id: ?[]const u8 = null,
    /// Private: holds every string above.
    storage: aegis.SecretBytes,
    /// What the secret bytes were allocated with, which frees them.
    gpa: std.mem.Allocator,

    /// The members, borrowed: what `init` copies.
    pub const Fields = struct {
        access_token: []const u8,
        token_type: TokenType = .bearer,
        expires_at: ?i64 = null,
        refresh_token: ?[]const u8 = null,
        scope: ?[]const u8 = null,
        id_token: ?[]const u8 = null,
        client_id: ?[]const u8 = null,
    };

    /// A set holding copies of `fields`' strings.
    pub fn init(gpa: std.mem.Allocator, values: Fields) std.mem.Allocator.Error!TokenSet {
        const strings = .{ "access_token", "refresh_token", "scope", "id_token", "client_id" };
        var total: usize = 0;
        inline for (strings) |s| {
            const value: ?[]const u8 = @field(values, s);
            if (value) |v| total += v.len;
        }
        var storage = aegis.SecretBytes.init(gpa, total) catch return error.OutOfMemory;
        // glint-ignore: Z026 -- the capacity was just allocated at this length
        storage.resizeWithinCapacity(total) catch unreachable;
        var set: TokenSet = .{ .access_token = undefined, .token_type = values.token_type, .expires_at = values.expires_at, .storage = storage, .gpa = gpa };
        var at: usize = 0;
        const bytes = set.storage.exposeMut();
        inline for (strings) |s| {
            const value: ?[]const u8 = @field(values, s);
            if (value) |v| {
                @memcpy(bytes[at..][0..v.len], v);
                @field(set, s) = bytes[at..][0..v.len];
                at += v.len;
            } else if (comptime !std.mem.eql(u8, s, "access_token")) {
                @field(set, s) = null;
            }
        }
        return set;
    }

    pub fn deinit(set: *TokenSet) void {
        set.storage.deinit(set.gpa);
        set.* = undefined;
    }

    /// The members, borrowed from the set.
    pub fn borrow(set: *const TokenSet) Fields {
        return .{
            .access_token = set.access_token,
            .token_type = set.token_type,
            .expires_at = set.expires_at,
            .refresh_token = set.refresh_token,
            .scope = set.scope,
            .id_token = set.id_token,
            .client_id = set.client_id,
        };
    }

    /// Whether the set names `client_id` as its client. A set that names
    /// none belongs to no client.
    pub fn belongsTo(set: *const TokenSet, client_id: []const u8) bool {
        return std.mem.eql(u8, set.client_id orelse return false, client_id);
    }

    /// Whether the access token expires before `margin` from `now` has
    /// passed: time to refresh. A part of a second in `margin` counts as a
    /// whole one. A token with no expiry never does.
    pub fn expiresWithin(set: *const TokenSet, now: std.Io.Timestamp, margin: std.Io.Duration) bool {
        const at = set.expires_at orelse return false;
        const today: time.NumericDate = .fromRaw(time.unixSeconds(now));
        return today.saturatingAdd(time.wholeSeconds(margin, .up)).compare(.fromRaw(at)) != .lt;
    }

    /// Writes the set as JSON, for a store that keeps it across runs. The
    /// output holds the tokens: the store keeps it as a secret. A string that
    /// is not UTF-8, which JSON cannot hold, is `WriteFailed`.
    pub fn write(set: *const TokenSet, w: *std.Io.Writer) std.Io.Writer.Error!void {
        strand.json.write(w, Stored{
            .access_token = set.access_token,
            .token_type = set.token_type.name(),
            .expires_at = set.expires_at,
            .refresh_token = set.refresh_token,
            .scope = set.scope,
            .id_token = set.id_token,
            .client_id = set.client_id,
        }, .{ .nulls = .omit }) catch return error.WriteFailed;
    }

    /// A set from what `write` wrote.
    pub fn read(gpa: std.mem.Allocator, json: []const u8) ReadError!TokenSet {
        var scratch: Scratch = undefined;
        try scratch.init(gpa, json.len);
        defer scratch.deinit();
        const stored = strand.json.parseLeaky(Stored, scratch.allocator(), json, .{ .limits = .{ .depth = 4 } }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidResponse,
        };
        const token_type = TokenType.parse(stored.token_type, true) orelse return error.UnsupportedTokenType;
        return init(gpa, .{
            .access_token = stored.access_token,
            .token_type = token_type,
            .expires_at = stored.expires_at,
            .refresh_token = stored.refresh_token,
            .scope = stored.scope,
            .id_token = stored.id_token,
            .client_id = stored.client_id,
        });
    }

    const Stored = struct {
        access_token: []const u8,
        token_type: []const u8,
        expires_at: ?i64 = null,
        refresh_token: ?[]const u8 = null,
        scope: ?[]const u8 = null,
        id_token: ?[]const u8 = null,
        client_id: ?[]const u8 = null,
    };
};

/// The token endpoint's answer.
pub const Response = union(enum) {
    tokens: TokenSet,
    refused: errors.ErrorResponse,
};

pub const ReadOptions = struct {
    /// The moment the response arrived: `expires_in` counts from it.
    now: std.Io.Timestamp,
    /// The scope the request asked for: the granted scope when the response
    /// names none (RFC 6749 §5.1).
    requested_scope: ?[]const u8 = null,
    /// The refresh token a refresh spent: kept when the response brings no
    /// new one (RFC 6749 §6).
    previous_refresh_token: ?[]const u8 = null,
    /// Whether the request carried a DPoP proof: a `DPoP` token type is
    /// accepted then (RFC 9449 §5), and refused otherwise.
    dpop: bool = false,
    /// The client that asked: the set's. Null when none did.
    client_id: ?[]const u8 = null,
    max_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
};

pub const ReadError = error{
    TooLarge,
    /// A success that is not a token response: not a JSON object, no
    /// `access_token` or `token_type`, a member of the wrong type, a member
    /// twice.
    InvalidResponse,
    /// `token_type` is not `Bearer`, or `DPoP` after a proof was sent.
    UnsupportedTokenType,
    /// Neither a success nor an OAuth error body.
    UnexpectedStatus,
} || std.mem.Allocator.Error;

const Wire = struct {
    access_token: []const u8,
    token_type: []const u8,
    expires_in: ?u63 = null,
    refresh_token: ?[]const u8 = null,
    scope: ?[]const u8 = null,
    id_token: ?[]const u8 = null,
};

/// Reads the token endpoint's answer: a 2xx as tokens (RFC 6749 §5.1), any
/// other status as the server's error (§5.2) when the body is one.
pub fn readResponse(gpa: std.mem.Allocator, status: u16, body: []const u8, options: ReadOptions) ReadError!Response {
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
    if (wire.access_token.len == 0) return error.InvalidResponse;
    const token_type = TokenType.parse(wire.token_type, options.dpop) orelse return error.UnsupportedTokenType;
    const now: i64 = time.unixSeconds(options.now);
    return .{ .tokens = try TokenSet.init(gpa, .{
        .access_token = wire.access_token,
        .token_type = token_type,
        .expires_at = if (wire.expires_in) |seconds| now +| @as(i64, seconds) else null,
        .refresh_token = wire.refresh_token orelse options.previous_refresh_token,
        .scope = wire.scope orelse options.requested_scope,
        .id_token = wire.id_token,
        .client_id = options.client_id,
    }) };
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const ctx: client_auth.Context = .{ .issuer = "https://as.example", .now = .zero };

test "each grant's request" {
    var code = try request(testing.allocator, testing.io, .{ .id = "c" }, .{ .authorization_code = .{ .code = "x y", .redirect_uri = "http://127.0.0.1/cb", .code_verifier = "v" } }, .{ .resources = &.{"https://rs.example/mcp"} }, ctx);
    defer code.deinit();
    try testing.expectEqualStrings("grant_type=authorization_code&code=x+y&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcb&code_verifier=v&resource=https%3A%2F%2Frs.example%2Fmcp&client_id=c", code.body.expose());
    var refresh = try request(testing.allocator, testing.io, .{ .id = "c" }, .{ .refresh_token = .{ .refresh_token = "r", .scope = "a" } }, .{}, ctx);
    defer refresh.deinit();
    try testing.expectEqualStrings("grant_type=refresh_token&refresh_token=r&scope=a&client_id=c", refresh.body.expose());
    var credentials = try request(testing.allocator, testing.io, .{ .id = "c", .credentials = .{ .client_secret_post = "s" } }, .{ .client_credentials = .{} }, .{}, ctx);
    defer credentials.deinit();
    try testing.expectEqualStrings("grant_type=client_credentials&client_id=c&client_secret=s", credentials.body.expose());
    var exchanged = try request(testing.allocator, testing.io, .{ .id = "idp-app" }, .{ .token_exchange = .{
        .subject_token = "eyJ.id.tok",
        .subject_token_type = exchange.token_type.id_token,
        .requested_token_type = exchange.token_type.id_jag,
        .audience = "https://as.example",
        .scope = "files:read",
    } }, .{ .resources = &.{"https://rs.example/mcp"} }, ctx);
    defer exchanged.deinit();
    try testing.expectEqualStrings("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid-jag&subject_token=eyJ.id.tok&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token&audience=https%3A%2F%2Fas.example&scope=files%3Aread&resource=https%3A%2F%2Frs.example%2Fmcp&client_id=idp-app", exchanged.body.expose());
    var bearer = try request(testing.allocator, testing.io, null, .{ .jwt_bearer = .{ .assertion = "eyJ.w.s" } }, .{}, ctx);
    defer bearer.deinit();
    try testing.expectEqualStrings("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=eyJ.w.s", bearer.body.expose());
    try expect.equal(@as(?aegis.SecretBytes, null), bearer.authorization);
}

test "a grant of any type is sent with its own parameters, the client's credentials and the resources" {
    // RFC 7522 §4's SAML assertion grant, its assertion shortened as there.
    var saml = try request(testing.allocator, testing.io, .{ .id = "c", .credentials = .{ .client_secret_post = "s" } }, .{ .other = .{
        .grant_type = "urn:ietf:params:oauth:grant-type:saml2-bearer",
        .parameters = &.{ .{ .name = "assertion", .value = "PHNhbWxwOl" }, .{ .name = "scope", .value = "a b" } },
    } }, .{ .resources = &.{"https://rs.example"}, .extra = &.{.{ .name = "x", .value = "1" }} }, ctx);
    defer saml.deinit();
    try testing.expectEqualStrings("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Asaml2-bearer&assertion=PHNhbWxwOl&scope=a+b&resource=https%3A%2F%2Frs.example&x=1&client_id=c&client_secret=s", saml.body.expose());
    // More than any grant of clearance's own has, and none at all.
    const many: [9]form.Pair = @splat(.{ .name = "p", .value = "v" });
    var long = try request(testing.allocator, testing.io, null, .{ .other = .{ .grant_type = "https://as.example/grant", .parameters = &many } }, .{}, ctx);
    defer long.deinit();
    try testing.expectEqualStrings("grant_type=https%3A%2F%2Fas.example%2Fgrant&p=v&p=v&p=v&p=v&p=v&p=v&p=v&p=v&p=v", long.body.expose());
    var bare = try request(testing.allocator, testing.io, null, .{ .other = .{ .grant_type = "g" } }, .{}, ctx);
    defer bare.deinit();
    try testing.expectEqualStrings("grant_type=g", bare.body.expose());
}

test "a token response is read into a set: expiry from now, Bearer in any case, scope and refresh token carried" {
    var response = try readResponse(testing.allocator, 200, "{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"bearer\",\"expires_in\":3600,\"refresh_token\":\"tGzv3JOkF0XG5Qx2TlKWIA\",\"example_parameter\":\"x\"}", .{ .now = .{ .nanoseconds = 10 * std.time.ns_per_s }, .requested_scope = "a b" });
    defer response.tokens.deinit();
    const set = &response.tokens;
    try testing.expectEqualStrings("2YotnFZFEjr1zCsicMWpAA", set.access_token);
    try expect.equal(@as(?i64, 3610), set.expires_at);
    try testing.expectEqualStrings("tGzv3JOkF0XG5Qx2TlKWIA", set.refresh_token.?);
    try testing.expectEqualStrings("a b", set.scope.?);
    try testing.expect(!set.expiresWithin(.{ .nanoseconds = 3000 * std.time.ns_per_s }, .fromSeconds(60)));
    try testing.expect(set.expiresWithin(.{ .nanoseconds = 3560 * std.time.ns_per_s }, .fromSeconds(60)));
    // Part of a second is a second more; no margin is too long.
    try testing.expect(!set.expiresWithin(.{ .nanoseconds = 3549 * std.time.ns_per_s }, .fromSeconds(60)));
    try testing.expect(set.expiresWithin(.{ .nanoseconds = 3549 * std.time.ns_per_s }, .fromMilliseconds(60_001)));
    try testing.expect(set.expiresWithin(.zero, .max));
    try testing.expect(!set.expiresWithin(.{ .nanoseconds = 3609 * std.time.ns_per_s }, .fromSeconds(-1)));

    var refreshed = try readResponse(testing.allocator, 200, "{\"access_token\":\"n\\u0065w\",\"token_type\":\"Bearer\",\"scope\":\"a\"}", .{ .now = .{ .nanoseconds = 0 }, .requested_scope = "a b", .previous_refresh_token = "old" });
    defer refreshed.tokens.deinit();
    try testing.expectEqualStrings("new", refreshed.tokens.access_token);
    try testing.expectEqualStrings("old", refreshed.tokens.refresh_token.?);
    try testing.expectEqualStrings("a", refreshed.tokens.scope.?);
    try expect.equal(@as(?i64, null), refreshed.tokens.expires_at);
}

test "a refusal with a long description is still a refusal" {
    const line: [1100]u8 = @splat('a');
    const body = "{\"error\":\"invalid_grant\",\"error_description\":\"" ++ line ++ "\\n\"}";
    const r = try readResponse(std.testing.allocator, 400, body, .{ .now = .{ .nanoseconds = 0 }, .client_id = "c" });
    try expect.equal(errors.Code.invalid_grant, r.refused.code);
}

test "a token response that is not one is refused" {
    const now: ReadOptions = .{ .now = .zero };
    try expect.failure(error.UnsupportedTokenType, readResponse(testing.allocator, 200, "{\"access_token\":\"a\",\"token_type\":\"DPoP\"}", now));
    var bound = try readResponse(testing.allocator, 200, "{\"access_token\":\"a\",\"token_type\":\"dpop\"}", .{ .now = now.now, .dpop = true });
    defer bound.tokens.deinit();
    try expect.equal(TokenType.dpop, bound.tokens.token_type);
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 200, "{\"access_token\":\"a\"}", now));
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 200, "{\"access_token\":\"\",\"token_type\":\"Bearer\"}", now));
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 200, "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":\"3600\"}", now));
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 200, "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":-1}", now));
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 200, "{\"access_token\":\"a\",\"access_token\":\"b\",\"token_type\":\"Bearer\"}", now));
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 200, "[]", now));
    try expect.failure(error.UnexpectedStatus, readResponse(testing.allocator, 500, "<html>", now));
    const refused = try readResponse(testing.allocator, 400, "{\"error\":\"invalid_grant\"}", now);
    try expect.equal(errors.Code.invalid_grant, refused.refused.code);
}

test "a set is written for a store and read back" {
    var set = try TokenSet.init(testing.allocator, .{ .access_token = "a\"b", .expires_at = 5, .scope = "s", .client_id = "app" });
    defer set.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try set.write(&out.writer);
    var back = try TokenSet.read(testing.allocator, out.written());
    defer back.deinit();
    try testing.expectEqualStrings("a\"b", back.access_token);
    try expect.equal(@as(?i64, 5), back.expires_at);
    try testing.expectEqualStrings("s", back.scope.?);
    try expect.equal(@as(?[]const u8, null), back.refresh_token);
    try testing.expect(back.belongsTo("app"));
}

test "a set belongs to the client it names, and to none when it names none" {
    var named = (try readResponse(testing.allocator, 200, "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"client_id\":\"other\"}", .{ .now = .zero, .client_id = "app" })).tokens;
    defer named.deinit();
    // The client that asked, whatever the answer says of one.
    try testing.expect(named.belongsTo("app"));
    try testing.expect(!named.belongsTo("other"));
    try testing.expect(!named.belongsTo("ap"));
    var copy = try TokenSet.init(testing.allocator, named.borrow());
    defer copy.deinit();
    try testing.expect(copy.belongsTo("app"));
    var unnamed = try TokenSet.read(testing.allocator, "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"refresh_token\":\"r\"}");
    defer unnamed.deinit();
    try testing.expect(!unnamed.belongsTo("app"));
    try testing.expect(!unnamed.belongsTo(""));
}

test "a set with a string JSON cannot hold is not written" {
    var set = try TokenSet.init(testing.allocator, .{ .access_token = "a\xff" });
    defer set.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try expect.failure(error.WriteFailed, set.write(&out.writer));
}

test "a response is parsed on the stack when small and in wiped heap memory when not; escapes are read either way" {
    const now: std.Io.Timestamp = .{ .nanoseconds = 0 };
    var small = (try readResponse(testing.allocator, 200, "{\"access_token\":\"a\\u0062c\\/d\",\"token_type\":\"Bearer\"}", .{ .now = now })).tokens;
    defer small.deinit();
    try testing.expectEqualStrings("abc/d", small.access_token);

    // Past what the stack holds: the scratch comes from the allocator.
    var body: std.Io.Writer.Allocating = .init(testing.allocator);
    defer body.deinit();
    try body.writer.writeAll("{\"access_token\":\"x\\u0079");
    try body.writer.splatByteAll('z', 4096);
    try body.writer.writeAll("\",\"token_type\":\"bearer\"}");
    var large = (try readResponse(testing.allocator, 200, body.written(), .{ .now = now })).tokens;
    defer large.deinit();
    try expect.equal(4098, large.access_token.len);
    try testing.expectEqualStrings("xyzz", large.access_token[0..4]);

    // Members nobody asked for cost no response: their names fit the scratch.
    var many: std.Io.Writer.Allocating = .init(testing.allocator);
    defer many.deinit();
    try many.writer.writeAll("{\"access_token\":\"a\",\"token_type\":\"Bearer\"");
    for (0..600) |i| try many.writer.print(",\"m{d}\":0", .{i});
    try many.writer.writeByte('}');
    var read = (try readResponse(testing.allocator, 200, many.written(), .{ .now = now })).tokens;
    defer read.deinit();
    try testing.expectEqualStrings("a", read.access_token);

    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try expect.failure(error.OutOfMemory, readResponse(failing.allocator(), 200, body.written(), .{ .now = now }));
}
