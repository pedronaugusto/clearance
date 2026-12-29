//! The flows performed: the authorization code flow with PKCE (begun as a
//! URL for the browser, finished from the redirect), refresh, client
//! credentials, a JWT as the grant, the ID-JAG's exchange and redemption,
//! and dynamic registration. Each takes the authorization server's metadata
//! as discovered, so every endpoint was checked when it was read.
const std = @import("std");
const time = @import("clearance").time;
const aegis = @import("aegis");
const uplink = @import("uplink");
const clearance = @import("clearance");
const form = @import("uplink.wire").form;
const metadata = @import("../metadata.zig");
const pkce = @import("../pkce.zig");
const authorize = @import("../authorize.zig");
const jarm = @import("../jarm.zig");
const client_auth = @import("../client_auth.zig");
const token = @import("../token.zig");
const registration = @import("../registration.zig");
const id_jag = @import("../id_jag.zig");
const ciba = @import("../ciba.zig");
const device = @import("../device.zig");
const revocation = @import("../revocation.zig");
const par = @import("../par.zig");
const userinfo_message = @import("../userinfo.zig");
const dpop = @import("../dpop.zig");
const request_object = @import("../request_object.zig");
const errors = @import("../errors.zig");
const challenge = @import("../challenge.zig");
const fetch = @import("fetch.zig");

const Server = metadata.AuthorizationServer;
const Client = client_auth.Client;
const TokenSet = token.TokenSet;

/// What a token request carries beside its grant, how it is sent, and the
/// longest answer read.
pub const TokenOptions = struct {
    /// RFC 8707's `resource`, once each: MCP names its server here.
    resources: []const []const u8 = &.{},
    /// Any further parameters, written last.
    extra: []const form.Pair = &.{},
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},
    /// The client's DPoP session: every token request carries a proof of its
    /// key, and the tokens come back bound to it (RFC 9449 §5).
    dpop: ?*dpop.Session = null,
};

/// What a flow's exchange needs beyond the parties the flow keeps.
pub const ExchangeOptions = struct {
    /// Any further parameters, written last.
    extra: []const form.Pair = &.{},
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},

    /// The exchange as one of a flow with this DPoP session, for these
    /// resources.
    fn of(options: ExchangeOptions, session: ?*dpop.Session, resources: []const []const u8) TokenOptions {
        return .{ .resources = resources, .extra = options.extra, .max_bytes = options.max_bytes, .fetch = options.fetch, .dpop = session };
    }
};

/// What a token request can fail with. A server that refuses the grant is no
/// error: that is the answer's `refused`.
pub const TokenError = fetch.Error || client_auth.Error || token.ReadError || error{
    /// The metadata names no token endpoint.
    NoTokenEndpoint,
};

/// Asks the token endpoint of `server` for `grant`, authenticated as
/// `client` says. `read` carries what the answer is read with beyond the
/// clock: the scope asked, the refresh token spent.
pub fn requestToken(
    gpa: std.mem.Allocator,
    io: std.Io,
    http: *uplink.Client,
    server: *const Server,
    client: ?Client,
    grant: token.Grant,
    read: struct { requested_scope: ?[]const u8 = null, previous_refresh_token: ?[]const u8 = null },
    options: TokenOptions,
) TokenError!token.Response {
    var sent = try send(gpa, io, http, server, client, grant, options);
    defer sent.answer.deinit();
    return token.readResponse(gpa, sent.answer.status, sent.answer.body.expose(), .{
        .now = sent.at,
        .requested_scope = read.requested_scope,
        .previous_refresh_token = read.previous_refresh_token,
        .dpop = options.dpop != null,
        .client_id = if (client) |c| c.id else null,
        .max_bytes = options.max_bytes,
    });
}

/// A grant sent to the token endpoint, its answer not yet read.
const Sent = struct {
    answer: fetch.SecretAnswer,
    /// When the request left: `expires_in` counts from it, so an expiry is
    /// never later than the server's.
    at: std.Io.Timestamp,
};

fn send(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: ?Client, grant: token.Grant, options: TokenOptions) (fetch.Error || client_auth.Error || error{NoTokenEndpoint})!Sent {
    const endpoint = server.endpoint(.token, if (client) |c| c.mutualTls() else false) orelse return error.NoTokenEndpoint;
    const Builder = struct {
        client: ?Client,
        grant: token.Grant,
        options: TokenOptions,
        issuer: []const u8,
        const BuildError = client_auth.Error;
        fn build(b: @This(), g: std.mem.Allocator, i: std.Io, now: std.Io.Timestamp) BuildError!client_auth.FormRequest {
            return token.request(g, i, b.client, b.grant, .{ .resources = b.options.resources, .extra = b.options.extra }, .{ .issuer = b.issuer, .now = now });
        }
    };
    return postProved(gpa, io, http, endpoint, options, Builder{ .client = client, .grant = grant, .options = options, .issuer = server.issuer });
}

/// POSTs the form request `builder` makes to `endpoint`, with a DPoP proof
/// when `options.dpop` is set: a nonce the server answers with is kept,
/// and a request it refused for want of one is made again, once, with it
/// (RFC 9449 §8). Each attempt is built again: a client assertion's `jti`
/// is spent by the first.
fn postProved(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, endpoint: []const u8, options: TokenOptions, builder: anytype) (fetch.Error || client_auth.Error || @TypeOf(builder).BuildError)!Sent {
    var attempt: u8 = 0;
    while (true) : (attempt += 1) {
        const now = std.Io.Clock.real.now(io);
        var request = try builder.build(gpa, io, now);
        defer request.deinit();
        var proof: std.Io.Writer.Allocating = .init(gpa);
        defer proof.deinit();
        // A target no proof can name is one fetch refuses too, as InvalidEndpoint.
        if (options.dpop) |session| session.proof(gpa, io, &proof.writer, "POST", endpoint, null) catch |err| return switch (err) {
            error.InvalidTarget => error.InvalidEndpoint,
            else => |e| e,
        };
        var answer = try fetch.postForm(gpa, io, http, endpoint, &request, if (options.dpop != null) proof.written() else null, options.max_bytes, options.fetch);
        const session = options.dpop orelse return .{ .answer = answer, .at = now };
        if (answer.dpop_nonce) |*n| session.remember(io, endpoint, n.slice());
        if (attempt == 0 and answer.dpop_nonce != null and answer.status == 400 and isNonceError(answer.body.expose())) {
            answer.deinit();
            continue;
        }
        return .{ .answer = answer, .at = now };
    }
}

/// Whether an error body is `use_dpop_nonce`.
fn isNonceError(body: []const u8) bool {
    const e = errors.readJson(body) orelse return false;
    return e.code == .use_dpop_nonce;
}

/// Tokens for a JWT presented as the grant (RFC 7523 §2.1): a workload's
/// identity token, its platform's word for who it is (MCP's workload
/// identity federation). `client` is null when the assertion is the only
/// credential the server asks for. A refusal is the server's answer, never
/// retried here: the same assertion would be refused again.
pub fn jwtBearer(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: ?Client, assertion: []const u8, scope: ?[]const u8, options: TokenOptions) TokenError!token.Response {
    return requestToken(gpa, io, http, server, client, .{ .jwt_bearer = .{ .assertion = assertion, .scope = scope } }, .{ .requested_scope = scope }, options);
}

/// What `requestIdJag` can fail with. `NoTokenEndpoint`: the identity
/// provider's metadata names none.
pub const IdJagError = fetch.Error || client_auth.Error || id_jag.RequestError || id_jag.ReadError || error{NoTokenEndpoint};

/// An ID-JAG from the identity provider `idp` (its metadata, discovered or
/// configured): the user's token there exchanged for an assertion to
/// `request.audience` (RFC 8693), checked against `request`. `client` is
/// the client as the identity provider knows it.
pub fn requestIdJag(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, idp: *const Server, client: Client, request: id_jag.Request, options: TokenOptions) IdJagError!id_jag.Response {
    // The provider's metadata and the request name one identity provider.
    if (!std.mem.eql(u8, idp.issuer, request.idp_issuer)) return error.InvalidRequest;
    const grant = try id_jag.exchangeGrant(request);
    var exchange = options;
    exchange.resources = &.{request.resource};
    var sent = try send(gpa, io, http, idp, client, grant, exchange);
    defer sent.answer.deinit();
    return id_jag.readIssued(gpa, sent.answer.status, sent.answer.body.expose(), request, .{ .now = sent.at, .max_bytes = options.max_bytes });
}

/// What `redeemIdJag` can fail with. `NoTokenEndpoint`: the authorization
/// server's metadata names none.
pub const RedeemError = fetch.Error || client_auth.Error || id_jag.RedemptionError || error{
    NoTokenEndpoint,
    /// The ID-JAG expired before it was sent: a new one is due.
    GrantExpired,
};

/// An access token for `grant`, redeemed at `server` (the authorization
/// server the ID-JAG names, RFC 7523 §2.1) by `client` as that server knows
/// it, for `resource`. Sent once: a refusal is the server's answer.
pub fn redeemIdJag(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, grant: *const id_jag.Grant, resource: []const u8, options: TokenOptions) RedeemError!token.Response {
    if (grant.expired(std.Io.Clock.real.now(io))) return error.GrantExpired;
    var redemption = options;
    // Only the assertion carries authority (`Grant.redemption`).
    redemption.resources = &.{};
    var sent = try send(gpa, io, http, server, client, grant.redemption(), redemption);
    defer sent.answer.deinit();
    return id_jag.readRedemption(gpa, sent.answer.status, sent.answer.body.expose(), grant, resource, .{ .now = sent.at, .client_id = client.id, .max_bytes = options.max_bytes });
}

/// What `refresh` can fail with: a token request's errors, and a set that
/// cannot be refreshed by this client, for which nothing is sent.
pub const RefreshError = TokenError || error{
    /// The set names no client, or another than the one asking: a refresh
    /// token is only ever sent for the client it was given to (RFC 6749 §6).
    WrongClient,
    /// The set has no refresh token.
    NoRefreshToken,
    /// The set's tokens are bound to a DPoP key and the options carry no
    /// session: the server would refuse the refresh (RFC 9449 §5).
    DpopRequired,
};

/// New tokens for `set`'s refresh token, asking for the scope it was
/// granted (RFC 6749 §6: a refresh keeps the grant's scope). `client` is
/// the one `set` names. An answer without a refresh token keeps `set`'s.
///
/// A cancel after the request has left loses the new refresh token, and a
/// server that retires a used one may then end the grant; `Refresher` keeps
/// that token.
pub fn refresh(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, set: *const TokenSet, options: TokenOptions) RefreshError!token.Response {
    if (!set.belongsTo(client.id)) return error.WrongClient;
    if (set.token_type == .dpop and options.dpop == null) return error.DpopRequired;
    const refresh_token = set.refresh_token orelse return error.NoRefreshToken;
    return requestToken(gpa, io, http, server, client, .{ .refresh_token = .{ .refresh_token = refresh_token } }, .{
        .requested_scope = set.scope,
        .previous_refresh_token = refresh_token,
    }, options);
}

/// Tokens for the client itself (OAuth 2.1 §4.2).
pub fn clientCredentials(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, scope: ?[]const u8, options: TokenOptions) TokenError!token.Response {
    return requestToken(gpa, io, http, server, client, .{ .client_credentials = .{ .scope = scope } }, .{ .requested_scope = scope }, options);
}

/// The authorization code flow with PKCE (OAuth 2.1 §4.1), one sign-in:
/// `begin` writes the URL to open and keeps the request's secrets and its
/// parties; `finish` reads the redirect it led to and spends the code, with
/// the server, the client and the DPoP key that asked for it.
pub const AuthorizationFlow = struct {
    /// Borrowed until the flow's last call, as `client`'s strings are.
    server: *const Server,
    client: Client,
    /// The session whose key the code is bound to, borrowed: the same one
    /// proves the token request.
    dpop: ?*dpop.Session,
    pkce: pkce.Pkce,
    state: [pkce.length]u8,
    /// OpenID Connect's, when an ID token was asked for.
    nonce: ?[pkce.length]u8,
    /// Borrowed from `Begin`, with `scope` and `resources`.
    redirect_uri: []const u8,
    scope: ?[]const u8,
    resources: []const []const u8,
    /// How the answer comes back, which says what `finish` is given.
    response_mode: ?authorize.ResponseMode,
    /// The `max_age` asked for, in seconds, and when: what the ID token's
    /// `auth_time` is held to.
    max_age: ?u32,
    begun: std.Io.Timestamp,

    pub const Begin = struct {
        /// Exactly as registered; a loopback one for a native app (RFC 8252).
        redirect_uri: []const u8,
        /// Space-separated; none asked when null.
        scope: ?[]const u8 = null,
        /// RFC 8707's `resource`, once each: repeated to the token endpoint.
        resources: []const []const u8 = &.{},
        /// Whether to send a `nonce`: an OpenID Connect sign-in.
        nonce: bool = false,
        /// Refuse a server whose metadata does not list S256 (MCP's rule;
        /// OAuth 2.1 lets a server leave the list out, and PKCE is sent
        /// either way).
        require_pkce_listed: bool = false,
        /// The client's DPoP session: the request carries its thumbprint
        /// (`dpop_jkt`, RFC 9449 §10), binding the code to its key, and
        /// `finish` redeems the code with a proof of it. Null asks for bearer
        /// tokens.
        dpop: ?*dpop.Session = null,
        /// How the answer comes back; null is the redirect's query. The
        /// metadata's `response_modes_supported` says what the server has.
        response_mode: ?authorize.ResponseMode = null,
        /// The authentication context classes asked for, space-separated: a
        /// resource's challenge names them (RFC 9470 §3). A server may sign
        /// the user in at another, which the ID token's `acr` says.
        acr_values: ?[]const u8 = null,
        /// Have the user sign in again when they last did more seconds ago
        /// than this. The ID token's `auth_time` is then required, and held
        /// to it.
        max_age: ?u32 = null,
        /// Origins the authorization endpoint may be at over plain HTTP
        /// (`url.Rules.plain_http`): where the browser is sent.
        plain_http: []const []const u8 = &.{},
        extra: []const form.Pair = &.{},
        /// Send the parameters as a signed request object (RFC 9101), and
        /// encrypted when its options say: by value from `begin`, pushed
        /// from `push`. Required by a server that lists
        /// `require_signed_request_object`.
        request_object: ?request_object.Options = null,
    };

    pub const BeginError = authorize.WriteError || request_object.Error || error{
        /// The metadata names no authorization endpoint.
        NoAuthorizationEndpoint,
        /// `require_pkce_listed`, and the metadata does not list S256.
        PkceNotSupported,
        /// The server requires pushed requests (RFC 9126 §5): `push`.
        PushRequired,
        /// The server requires signed request objects (RFC 9101 §10.5) and
        /// the request carries no `request_object`.
        SignedRequestRequired,
    };

    /// Draws the state, the verifier and the nonce from `io`, and writes the
    /// URL to open into `w`: the parameters, or the request object signed
    /// with `gpa` when the request carries one. `server`, `client`'s strings,
    /// and `request`'s `redirect_uri`, `scope`, `resources` and `dpop` are
    /// borrowed until the flow's last call.
    pub fn begin(gpa: std.mem.Allocator, io: std.Io, server: *const Server, client: Client, request: Begin, w: *std.Io.Writer) BeginError!AuthorizationFlow {
        const endpoint = server.authorization_endpoint orelse return error.NoAuthorizationEndpoint;
        if (server.require_pushed_authorization_requests) return error.PushRequired;
        if (server.require_signed_request_object and request.request_object == null) return error.SignedRequestRequired;
        var flow = try start(io, server, client, request);
        errdefer flow.deinit();
        var jkt: [43]u8 = undefined;
        const ask = flow.parameters(request, &jkt);
        const signing = request.request_object orelse {
            try authorize.writeUrl(w, endpoint, ask);
            return flow;
        };
        var object: std.Io.Writer.Allocating = .init(gpa);
        defer object.deinit();
        try request_object.write(gpa, io, &object.writer, server.issuer, ask, signing, std.Io.Clock.real.now(io));
        try authorize.writeSignedUrl(w, endpoint, ask, object.written());
        return flow;
    }

    pub const Pushed = union(enum) {
        flow: AuthorizationFlow,
        /// The server refused the pushed request (RFC 9126 §2.3).
        refused: errors.ErrorResponse,
    };

    pub const PushError = authorize.WriteError || fetch.Error || client_auth.Error || request_object.Error || par.ReadError || error{
        NoAuthorizationEndpoint,
        PkceNotSupported,
        /// The metadata names no pushed authorization request endpoint.
        NoPushEndpoint,
        SignedRequestRequired,
    };

    /// Pushes the request to `server` (RFC 9126), authenticated as `client`
    /// (with a DPoP proof when the request has a session), and writes the
    /// URL to open into `w`: the client and the `request_uri` the server
    /// answered with. `options.extra` follows `request.extra` among the
    /// parameters pushed. What it borrows, and `finish`, are as for `begin`.
    pub fn push(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, request: Begin, w: *std.Io.Writer, options: ExchangeOptions) PushError!Pushed {
        const endpoint = server.authorization_endpoint orelse return error.NoAuthorizationEndpoint;
        const push_endpoint = server.endpoint(.pushed_authorization_request, client.mutualTls()) orelse return error.NoPushEndpoint;
        if (server.require_signed_request_object and request.request_object == null) return error.SignedRequestRequired;
        var flow = start(io, server, client, request) catch |err| return switch (err) {
            error.PkceNotSupported => error.PkceNotSupported,
        };
        errdefer flow.deinit();
        var jkt: [43]u8 = undefined;
        var ask = flow.parameters(request, &jkt);
        const extra = try std.mem.concat(gpa, form.Pair, &.{ request.extra, options.extra });
        defer gpa.free(extra);
        ask.extra = extra;
        const Builder = struct {
            client: Client,
            ask: authorize.Request,
            issuer: []const u8,
            signing: ?request_object.Options,
            const BuildError = client_auth.Error || request_object.Error;
            /// A request object is signed anew for each send: a retry with
            /// the server's DPoP nonce carries a fresh `jti`.
            fn build(b: @This(), g: std.mem.Allocator, i: std.Io, now: std.Io.Timestamp) BuildError!client_auth.FormRequest {
                const signing = b.signing orelse return par.request(g, i, b.client, b.ask, .{ .issuer = b.issuer, .now = now });
                var object: std.Io.Writer.Allocating = .init(g);
                defer object.deinit();
                try request_object.write(g, i, &object.writer, b.issuer, b.ask, signing, now);
                return par.requestObject(g, i, b.client, object.written(), .{ .issuer = b.issuer, .now = now });
            }
        };
        var sent = try postProved(gpa, io, http, push_endpoint, options.of(flow.dpop, &.{}), Builder{ .client = client, .ask = ask, .issuer = server.issuer, .signing = request.request_object });
        defer sent.answer.deinit();
        switch (try par.readResponse(sent.answer.status, sent.answer.body.expose(), .{ .now = sent.at, .max_bytes = options.max_bytes })) {
            .refused => |e| {
                flow.deinit();
                return .{ .refused = e };
            },
            .pushed => |p| try authorize.writePushedUrl(w, endpoint, client.id, p.request_uri.slice(), request.plain_http),
        }
        return .{ .flow = flow };
    }

    /// The flow's secrets drawn, before any request is written.
    fn start(io: std.Io, server: *const Server, client: Client, request: Begin) error{PkceNotSupported}!AuthorizationFlow {
        if (request.require_pkce_listed and !server.supportsPkce()) return error.PkceNotSupported;
        var flow: AuthorizationFlow = .{
            .server = server,
            .client = client,
            .dpop = request.dpop,
            .pkce = .generate(io),
            .state = undefined,
            .nonce = null,
            .redirect_uri = request.redirect_uri,
            .scope = request.scope,
            .resources = request.resources,
            .response_mode = request.response_mode,
            .max_age = request.max_age,
            .begun = std.Io.Clock.real.now(io),
        };
        pkce.random(io, &flow.state);
        if (request.nonce) {
            var nonce: [pkce.length]u8 = undefined;
            pkce.random(io, &nonce);
            flow.nonce = nonce;
        }
        return flow;
    }

    /// The authorization request's parameters: borrowed from `flow`,
    /// `request` and `jkt`, which holds the DPoP thumbprint when there is one.
    fn parameters(flow: *const AuthorizationFlow, request: Begin, jkt: *[43]u8) authorize.Request {
        if (flow.dpop) |session| {
            _ = clearance.base64url.encodeInto(jkt, &session.thumbprint());
        }
        return .{
            .client_id = flow.client.id,
            .redirect_uri = request.redirect_uri,
            .state = &flow.state,
            .code_challenge = &flow.pkce.challenge,
            .scope = request.scope,
            .resources = request.resources,
            .nonce = if (flow.nonce) |*n| n else null,
            .dpop_jkt = if (flow.dpop != null) jkt else null,
            .response_mode = request.response_mode,
            .acr_values = request.acr_values,
            .max_age = request.max_age,
            .extra = request.extra,
            .plain_http = request.plain_http,
        };
    }

    pub const VerifyIdTokenError = clearance.id_token.VerifyError || error{
        /// The set holds no ID token.
        NoIdToken,
    };
    pub const VerifyNestedIdTokenError = clearance.id_token.NestedVerifyError || VerifyIdTokenError;

    /// Verifies the ID token `set` brought (`error.NoIdToken` when none):
    /// for this flow's client from its server, with its `nonce` and the set's
    /// access token for `at_hash`, signed by one of `keys` with one of
    /// `algorithms`. Strings borrow from `scratch` and the keys. A client
    /// that registered encrypted ID tokens verifies with `verifyNestedIdToken`.
    pub fn verifyIdToken(
        flow: *const AuthorizationFlow,
        comptime Extra: type,
        set: *const TokenSet,
        keys: []const clearance.Key,
        algorithms: []const clearance.Algorithm,
        now: std.Io.Timestamp,
        scratch: []u8,
    ) VerifyIdTokenError!clearance.id_token.Verified(Extra) {
        const token_text = set.id_token orelse return error.NoIdToken;
        return clearance.id_token.verify(Extra, token_text, keys, flow.expected(set, algorithms, now), now, scratch);
    }

    /// `verifyIdToken` for a client that registered encrypted ID tokens
    /// (`id_token_encrypted_response_alg`): the token is decrypted with
    /// `decryption` first, drawing on `io`, and a signed token alone is refused.
    pub fn verifyNestedIdToken(
        flow: *const AuthorizationFlow,
        comptime Extra: type,
        io: std.Io,
        set: *const TokenSet,
        decryption: clearance.jwt.Decryption,
        keys: []const clearance.Key,
        algorithms: []const clearance.Algorithm,
        now: std.Io.Timestamp,
        scratch: []u8,
    ) VerifyNestedIdTokenError!clearance.id_token.Verified(Extra) {
        const token_text = set.id_token orelse return error.NoIdToken;
        return clearance.id_token.verifyNested(Extra, io, token_text, decryption, keys, flow.expected(set, algorithms, now), now, scratch);
    }

    /// What this flow's ID token is held to.
    fn expected(flow: *const AuthorizationFlow, set: *const TokenSet, algorithms: []const clearance.Algorithm, now: std.Io.Timestamp) clearance.id_token.Expected {
        // Counted back from the request, not from now: with a `max_age` of 0
        // the user signs in after it, and the token is read later still. Both
        // moments are whole seconds, as `auth_time` is: a sign-in in the
        // request's own second is not before it.
        const max_age: ?std.Io.Duration = if (flow.max_age) |seconds| blk: {
            const begun: time.NumericDate = .fromRaw(time.unixSeconds(flow.begun));
            const since = begun.saturatingDurationTo(.fromRaw(time.unixSeconds(now)));
            break :blk .fromSeconds(since.saturatingAdd(.fromRaw(seconds)).raw());
        } else null;
        return .{
            .max_age = max_age,
            .algorithms = algorithms,
            .issuer = flow.server.issuer,
            .client_id = flow.client.id,
            .nonce = if (flow.nonce) |*n| n else null,
            .access_token = set.access_token,
        };
    }

    pub fn deinit(flow: *AuthorizationFlow) void {
        flow.pkce.deinit();
        flow.* = undefined;
    }

    pub const FinishError = TokenError || authorize.CallbackError || error{
        /// The request asked for a signed answer (`response_mode`), which
        /// `finishSigned` reads.
        SignedAnswerAsked,
    };

    pub const FinishSignedError = TokenError || jarm.ReadError;

    /// What a signed answer is verified with.
    pub const Signed = struct {
        /// The server's own, from its `jwks_uri`.
        keys: []const clearance.Key,
        /// The client's registered `authorization_signed_response_alg`.
        algorithms: []const clearance.Algorithm,
        /// Clock skew forgiven on the answer's `exp`; at most five minutes.
        leeway: std.Io.Duration = .zero,
        diagnostics: ?*clearance.jws.Diagnostics = null,
    };

    /// The answer's parameters in what `finish` is given.
    fn answerIn(flow: *const AuthorizationFlow, redirect: []const u8) []const u8 {
        // A body is all parameters, a `?` in one of them no start of a query.
        if (flow.response_mode) |mode| if (mode.posted()) return redirect;
        return if (std.mem.findScalar(u8, redirect, '?') != null) authorize.queryOf(redirect) else redirect;
    }

    /// Reads `redirect` (the URL the browser was sent back to, or its
    /// query; the body of the browser's POST where the request's
    /// `response_mode` asked for one, which the caller's server bounds):
    /// `state` checked, then `iss` against the flow's server (RFC
    /// 9207, required when the metadata advertises it), then the code
    /// exchanged with the verifier, by the client that asked for it. A
    /// refusal at either step is `.refused`.
    ///
    /// A cancel after the request has left loses the tokens, and the code is
    /// spent: a new sign-in is due.
    pub fn finish(flow: *const AuthorizationFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, redirect: []const u8, options: ExchangeOptions) FinishError!token.Response {
        if (flow.response_mode) |mode| if (mode.signed()) return error.SignedAnswerAsked;
        const query = flow.answerIn(redirect);
        // The code is a secret until spent: decoded into wiped memory.
        var scratch = aegis.SecretBytes.init(gpa, query.len) catch return error.OutOfMemory;
        defer scratch.deinit(gpa);
        // glint-ignore: Z026 -- the capacity was just allocated at this length
        scratch.resizeWithinCapacity(query.len) catch unreachable;
        const callback = try authorize.readCallback(query, .{
            .state = &flow.state,
            .issuer = flow.server.issuer,
            .issuer_required = flow.server.authorization_response_iss_parameter_supported,
        }, scratch.exposeMut());
        return flow.redeem(gpa, io, http, callback, options);
    }

    /// `finish` for a request that asked for a signed answer (JARM): `redirect`
    /// holds a JWT the server signed for this client (`jarm.read`), with the
    /// `state` and the code in it. An answer that came unsigned is refused
    /// (`MissingResponse`).
    pub fn finishSigned(flow: *const AuthorizationFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, redirect: []const u8, signed: Signed, options: ExchangeOptions) FinishSignedError!token.Response {
        const query = flow.answerIn(redirect);
        const length = jarm.scratchLength(query.len);
        // The code is a secret until spent: decoded into wiped memory.
        var scratch = aegis.SecretBytes.init(gpa, length) catch return error.OutOfMemory;
        defer scratch.deinit(gpa);
        // glint-ignore: Z026 -- the capacity was just allocated at this length
        scratch.resizeWithinCapacity(length) catch unreachable;
        const callback = try jarm.read(query, signed.keys, .{
            .state = &flow.state,
            .issuer = flow.server.issuer,
            .client_id = flow.client.id,
            .algorithms = signed.algorithms,
            .leeway = signed.leeway,
            .diagnostics = signed.diagnostics,
        }, std.Io.Clock.real.now(io), scratch.exposeMut());
        return flow.redeem(gpa, io, http, callback, options);
    }

    /// The code spent, or the server's refusal.
    fn redeem(flow: *const AuthorizationFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, callback: authorize.Callback, options: ExchangeOptions) TokenError!token.Response {
        const code = switch (callback) {
            .refused => |e| return .{ .refused = e },
            .code => |c| c,
        };
        return requestToken(gpa, io, http, flow.server, flow.client, .{ .authorization_code = .{
            .code = code,
            .redirect_uri = flow.redirect_uri,
            .code_verifier = flow.pkce.verifier.expose(),
        } }, .{ .requested_scope = flow.scope }, options.of(flow.dpop, flow.resources));
    }
};

/// Device authorization (RFC 8628): `begin` asks for the codes the person
/// is shown, `poll` makes one token request with the device code, and
/// `wait` polls at the server's interval until the person has finished. The
/// flow keeps the server and the client that asked, and the DPoP key the
/// tokens are bound to.
pub const DeviceFlow = struct {
    authorization: device.Authorization,
    /// Borrowed until the flow's last call, as `client`'s strings are.
    server: *const Server,
    client: Client,
    /// Borrowed: every token request carries a proof of its key.
    dpop: ?*dpop.Session,
    /// The scope asked: the granted one when the answer names none.
    /// Borrowed from `begin`'s request.
    scope: ?[]const u8,
    /// RFC 8707's resources, repeated to the token endpoint. Borrowed.
    resources: []const []const u8,

    pub const Begun = union(enum) {
        flow: DeviceFlow,
        refused: errors.ErrorResponse,
    };

    pub const BeginError = fetch.Error || client_auth.Error || device.ReadError || error{
        /// The metadata names no device authorization endpoint.
        NoDeviceEndpoint,
    };

    pub const BeginOptions = struct {
        /// The client's DPoP session: every poll carries a proof of its key,
        /// and the tokens come back bound to it (RFC 9449 §5). Null asks for
        /// bearer tokens.
        dpop: ?*dpop.Session = null,
        /// The request for the codes: its `extra` follows the request's own.
        exchange: ExchangeOptions = .{},
    };

    /// Asks `server` for a device's codes, for `client` (a public client
    /// sends its id; a confidential one authenticates as at the token
    /// endpoint). `server`, `client`'s strings, `request`'s `scope` and
    /// `resources` and the session are borrowed until the flow's last call.
    pub fn begin(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, request: device.Request, options: BeginOptions) BeginError!Begun {
        const endpoint = server.endpoint(.device_authorization, client.mutualTls()) orelse return error.NoDeviceEndpoint;
        const exchange = options.exchange;
        var ask = request;
        const extra = try std.mem.concat(gpa, form.Pair, &.{ request.extra, exchange.extra });
        defer gpa.free(extra);
        ask.extra = extra;
        const now = std.Io.Clock.real.now(io);
        var form_request = try device.request(gpa, io, client, ask, .{ .issuer = server.issuer, .now = now });
        defer form_request.deinit();
        var answer = try fetch.postForm(gpa, io, http, endpoint, &form_request, null, exchange.max_bytes, exchange.fetch);
        defer answer.deinit();
        return switch (try device.readAuthorization(gpa, answer.status, answer.body.expose(), .{ .now = now, .max_bytes = exchange.max_bytes, .plain_http = exchange.fetch.plain_http })) {
            .authorization => |a| .{ .flow = .{ .authorization = a, .server = server, .client = client, .dpop = options.dpop, .scope = request.scope, .resources = request.resources } },
            .refused => |e| .{ .refused = e },
        };
    }

    pub fn deinit(flow: *DeviceFlow) void {
        flow.authorization.deinit();
        flow.* = undefined;
    }

    pub const Poll = Polled;

    /// One token request with the device code. A cancel after the request has
    /// left loses the tokens it may have brought, and the device code is then
    /// spent: a new `begin` is due.
    pub fn poll(flow: *DeviceFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, options: ExchangeOptions) TokenError!Poll {
        const response = try requestToken(gpa, io, http, flow.server, flow.client, .{ .device_code = .{ .device_code = flow.authorization.device_code } }, .{ .requested_scope = flow.scope }, options.of(flow.dpop, flow.resources));
        return Polled.of(response, &flow.authorization.interval);
    }

    pub const WaitError = TokenError || error{
        /// The codes expired before the person finished: begin again.
        Expired,
        Canceled,
    };

    /// Polls at the interval until the person has finished: the tokens, or
    /// the server's refusal. At least the interval passes on the awake clock
    /// before each request (RFC 8628 §3.5). Each wait is `io`'s sleep, so
    /// canceling the task ends it, and costs nothing; a cancel during a
    /// request is as `poll` says.
    pub fn wait(flow: *DeviceFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, options: ExchangeOptions) WaitError!token.Response {
        while (true) {
            try untilDue(io, flow.authorization.interval, flow.authorization.expires_at);
            switch (try flow.poll(gpa, io, http, options)) {
                .tokens => |t| return .{ .tokens = t },
                .refused => |e| return .{ .refused = e },
                .pending, .slow_down => {},
            }
        }
    }
};

/// A token request made while someone has yet to approve (RFC 8628 §3.5,
/// CIBA Core §11), answered.
pub const Polled = union(enum) {
    tokens: TokenSet,
    /// The person has not finished: ask again after the interval.
    pending,
    /// Asked too soon: the interval has grown by five seconds, ask again
    /// after it.
    slow_down,
    /// Refused for good: `access_denied`, `expired_token`, or another
    /// error.
    refused: errors.ErrorResponse,

    /// What `response` says to a poller waiting `interval` seconds.
    fn of(response: token.Response, interval: *u32) Polled {
        return switch (response) {
            .tokens => |t| .{ .tokens = t },
            .refused => |e| switch (e.code) {
                .authorization_pending => .pending,
                .slow_down => blk: {
                    interval.* +|= 5;
                    break :blk .slow_down;
                },
                else => .{ .refused = e },
            },
        };
    }
};

/// Sleeps `interval` seconds on the awake clock, for a poll that is due
/// before `expires_at`: a request after it would only be refused.
fn untilDue(io: std.Io, interval: u32, expires_at: i64) error{ Expired, Canceled }!void {
    const seconds: i64 = time.unixSeconds(std.Io.Clock.real.now(io));
    if (seconds +| @as(i64, interval) >= expires_at) return error.Expired;
    const span = aegis.units.Duration(.second, u32).fromRaw(interval).toIoDuration();
    const due: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = span, .clock = .awake });
    // A timed wait may end before its deadline by a timer tick (Windows
    // times it on interrupt time, not on the awake clock), so the clock
    // decides when the interval has passed.
    while (std.Io.Clock.awake.now(io).compare(.lt, due.raw)) try due.wait(io);
}

/// Client-Initiated Backchannel Authentication (CIBA Core 1.0): `begin`
/// asks the server to have the user approve on their own device, `poll`
/// makes one token request, and `wait` polls at the server's interval until
/// the user has answered. A client in ping mode calls `poll` when the ping
/// comes (`ciba.readPing`, held to `authorization.auth_req_id`) in place of
/// `wait`. The answer has an ID token, which `clearance.id_token.verify`
/// checks. The flow keeps the server and the client that asked, and the DPoP
/// key the tokens are bound to.
pub const BackchannelFlow = struct {
    authorization: ciba.Authorization,
    /// Borrowed until the flow's last call, as `client`'s strings are.
    server: *const Server,
    client: Client,
    /// Borrowed: every token request carries a proof of its key.
    dpop: ?*dpop.Session,
    /// The scope asked: the granted one when the answer names none.
    /// Borrowed from `begin`'s request.
    scope: []const u8,

    pub const Begun = union(enum) {
        flow: BackchannelFlow,
        refused: errors.ErrorResponse,
    };

    pub const BeginError = fetch.Error || ciba.RequestError || ciba.ReadError || error{
        /// The metadata names no backchannel authentication endpoint.
        NoBackchannelEndpoint,
    };

    pub const BeginOptions = struct {
        /// The client's DPoP session: every token request carries a proof of
        /// its key, and the tokens come back bound to it (RFC 9449 §5). Null
        /// asks for bearer tokens.
        dpop: ?*dpop.Session = null,
        /// The authentication request: its `extra` follows the request's own.
        exchange: ExchangeOptions = .{},
    };

    /// Asks `server` to have the user of `request.hint` approve, for
    /// `client`, which must have credentials: the specification has no
    /// public clients (§7.1). `server`, `client`'s strings, `request.scope`
    /// and the session are borrowed until the flow's last call.
    pub fn begin(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, request: ciba.Request, options: BeginOptions) BeginError!Begun {
        const endpoint = server.endpoint(.backchannel_authentication, client.mutualTls()) orelse return error.NoBackchannelEndpoint;
        const exchange = options.exchange;
        var ask = request;
        const extra = try std.mem.concat(gpa, form.Pair, &.{ request.extra, exchange.extra });
        defer gpa.free(extra);
        ask.extra = extra;
        const now = std.Io.Clock.real.now(io);
        var form_request = try ciba.request(gpa, io, client, ask, .{ .issuer = server.issuer, .now = now });
        defer form_request.deinit();
        var answer = try fetch.postForm(gpa, io, http, endpoint, &form_request, null, exchange.max_bytes, exchange.fetch);
        defer answer.deinit();
        return switch (try ciba.readAuthorization(gpa, answer.status, answer.body.expose(), .{ .now = now, .max_bytes = exchange.max_bytes })) {
            .authorization => |a| .{ .flow = .{ .authorization = a, .server = server, .client = client, .dpop = options.dpop, .scope = request.scope } },
            .refused => |e| .{ .refused = e },
        };
    }

    pub fn deinit(flow: *BackchannelFlow) void {
        flow.authorization.deinit();
        flow.* = undefined;
    }

    pub const Poll = Polled;

    /// One token request. A cancel after the request has left loses the
    /// tokens it may have brought, and the approval is then spent: a new
    /// `begin` is due.
    pub fn poll(flow: *BackchannelFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, options: ExchangeOptions) TokenError!Poll {
        const response = try requestToken(gpa, io, http, flow.server, flow.client, .{ .ciba = .{ .auth_req_id = flow.authorization.auth_req_id } }, .{ .requested_scope = flow.scope }, options.of(flow.dpop, &.{}));
        return Polled.of(response, &flow.authorization.interval);
    }

    pub const WaitError = TokenError || error{
        /// The request expired before the user answered: begin again.
        Expired,
        Canceled,
    };

    /// Polls at the interval until the user has answered: the tokens, or the
    /// server's refusal. At least the interval passes on the awake clock
    /// before each request (§7.3). Canceling the task ends a wait at once; a
    /// cancel during a request is as `poll` says.
    pub fn wait(flow: *BackchannelFlow, gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, options: ExchangeOptions) WaitError!token.Response {
        while (true) {
            try untilDue(io, flow.authorization.interval, flow.authorization.expires_at);
            switch (try flow.poll(gpa, io, http, options)) {
                .tokens => |t| return .{ .tokens = t },
                .refused => |e| return .{ .refused = e },
                .pending, .slow_down => {},
            }
        }
    }
};

/// How a revocation is sent, and the longest answer read.
pub const RevokeOptions = struct {
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},
};

/// What `revoke` can fail with.
pub const RevokeError = fetch.Error || client_auth.Error || revocation.ReadError || error{
    /// The metadata names no revocation endpoint.
    NoRevocationEndpoint,
};

/// Revokes `token` at `server` (RFC 7009), authenticated as `client`. For a
/// sign-out, revoke the refresh token (the server ends the grant and its
/// access tokens with it, §2.1), then forget the store's entry. Sent once:
/// a refusal, a 503 among them, is the server's answer.
pub fn revoke(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client: Client, token_text: []const u8, hint: ?revocation.Hint, options: RevokeOptions) RevokeError!revocation.Response {
    const endpoint = server.endpoint(.revocation, client.mutualTls()) orelse return error.NoRevocationEndpoint;
    var request = try revocation.request(gpa, io, client, token_text, hint, .{ .issuer = server.issuer, .now = std.Io.Clock.real.now(io) });
    defer request.deinit();
    var answer = try fetch.postForm(gpa, io, http, endpoint, &request, null, options.max_bytes, options.fetch);
    defer answer.deinit();
    return revocation.readResponse(answer.status, answer.body.expose(), .{ .max_bytes = options.max_bytes });
}

/// How the user's claims are asked for, and how an answer that is signed or
/// encrypted is read.
pub const UserInfoOptions = struct {
    /// Set when the client registered signed answers: the keys and
    /// algorithms that verify them (the issuer and client come from the
    /// call).
    signed: ?struct { keys: []const clearance.Key, algorithms: []const clearance.Algorithm, client_id: []const u8 } = null,
    /// Set when the client registered encrypted answers: the keys and
    /// allowlists that decrypt them.
    encrypted: ?clearance.jwt.Decryption = null,
    /// The DPoP session a DPoP-bound set's token is presented with.
    dpop: ?*dpop.Session = null,
    /// The HTTP client presents the TLS certificate a certificate-bound
    /// token is bound to (RFC 8705 §3): the server's mutual TLS alias is
    /// used (§5).
    mutual_tls: bool = false,
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},
};

/// What fetching the user's claims can fail with.
pub const UserInfoError = fetch.Error || userinfo_message.ReadError || dpop.ProofError || error{
    /// The metadata names no UserInfo endpoint.
    NoUserInfoEndpoint,
    /// The set's token is DPoP-bound and the options carry no session.
    DpopRequired,
};

/// The claims about the user `set`'s access token speaks for, from
/// `server`'s UserInfo endpoint (OpenID Connect Core §5.3), read into
/// `Claims` (`userinfo.Standard` for OpenID Connect's own). `subject` is the
/// ID token's `sub`: an answer about anyone else is refused. A DPoP-bound
/// token is presented with a proof, sent once more with the resource's
/// nonce when it asks for one. Strings live in `arena`.
pub fn userinfo(comptime Claims: type, arena: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, set: *const TokenSet, subject: []const u8, options: UserInfoOptions) UserInfoError!userinfo_message.Response(Claims) {
    const endpoint = server.endpoint(.userinfo, options.mutual_tls) orelse return error.NoUserInfoEndpoint;
    if (set.token_type == .dpop and options.dpop == null) return error.DpopRequired;
    var attempt: u8 = 0;
    while (true) : (attempt += 1) {
        var answer = switch (set.token_type) {
            .bearer => blk: {
                var authorization = try fetch.bearerValue(arena, set.access_token);
                defer authorization.deinit(arena);
                break :blk try fetch.getProtected(arena, io, http, endpoint, authorization.expose(), null, options.max_bytes, options.fetch);
            },
            .dpop => blk: {
                var headers = options.dpop.?.headers(arena, io, "GET", endpoint, set) catch |err| return switch (err) {
                    error.NotBound => unreachable, // a DPoP set
                    else => |e| e,
                };
                defer headers.deinit();
                break :blk try fetch.getProtected(arena, io, http, endpoint, headers.authorization.expose(), headers.dpop, options.max_bytes, options.fetch);
            },
        };
        defer answer.deinit(arena);
        if (options.dpop) |session| if (answer.dpop_nonce) |*n| {
            session.remember(io, endpoint, n.slice());
            if (attempt == 0 and answer.status == 401 and set.token_type == .dpop) {
                const asked = challenge.readScheme(arena, answer.challenges, .dpop) catch null;
                if (asked) |c| if (c.@"error" == .use_dpop_nonce) continue;
            }
        };
        const signed: ?userinfo_message.Expected.Signed = if (options.signed) |s| .{ .keys = s.keys, .algorithms = s.algorithms, .issuer = server.issuer, .client_id = s.client_id, .now = std.Io.Clock.real.now(io) } else null;
        const expected: userinfo_message.Expected = .{ .subject = subject, .signed = signed };
        const read: userinfo_message.ReadOptions = .{ .max_bytes = options.max_bytes };
        if (options.encrypted) |decryption| return userinfo_message.readEncryptedResponse(Claims, io, arena, answer.status, answer.content_type.slice(), answer.challenges, answer.body, decryption, expected, read);
        return userinfo_message.readResponse(Claims, arena, answer.status, answer.content_type.slice(), answer.challenges, answer.body, expected, read);
    }
}

/// How a registration is sent, and the longest answer read.
pub const RegisterOptions = struct {
    /// RFC 7591 §3's initial access token, when the server asks for one.
    initial_access_token: ?[]const u8 = null,
    /// The HTTP client presents a TLS certificate: the server's mutual TLS
    /// alias is used (RFC 8705 §5).
    mutual_tls: bool = false,
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},
};

/// What `register` can fail with.
pub const RegisterError = fetch.Error || registration.WriteError || registration.ReadError || error{
    /// The metadata names no registration endpoint.
    NoRegistrationEndpoint,
};

/// Registers a client with `server` (RFC 7591). A cancel after the request
/// has left loses the client's id and secret, and the server may keep a
/// client nobody holds: registering again makes another.
pub fn register(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, server: *const Server, client_metadata: registration.ClientMetadata, options: RegisterOptions) RegisterError!registration.Response {
    const endpoint = server.endpoint(.registration, options.mutual_tls) orelse return error.NoRegistrationEndpoint;
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    registration.writeRequest(gpa, &body.writer, client_metadata) catch |err| return switch (err) {
        error.WriteFailed, error.OutOfMemory => error.OutOfMemory,
        error.InvalidMetadata => error.InvalidMetadata,
    };
    var answer = try fetch.postJson(gpa, io, http, endpoint, body.written(), options.initial_access_token, options.max_bytes, options.fetch);
    defer answer.deinit();
    return registration.readResponse(gpa, answer.status, answer.body.expose(), .{ .max_bytes = options.max_bytes });
}

/// How a registration is read, changed or deleted, and the longest answer read.
pub const ManageOptions = struct {
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},
};

pub const ReadRegistrationError = fetch.Error || registration.ReadError;
pub const UpdateRegistrationError = ReadRegistrationError || registration.WriteError;
pub const DeleteRegistrationError = fetch.Error || error{UnexpectedStatus};

/// The registration as the server has it now (RFC 7592 §2.1). The answer may
/// bring a new secret or a new token (§3), which end `managed`'s: keep what
/// this returns in its place. A cancel after the request has left may lose
/// them.
pub fn readRegistration(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, managed: registration.Managed, options: ManageOptions) ReadRegistrationError!registration.Response {
    var answer = try fetch.sendJson(gpa, io, http, .get, managed.client_uri, null, managed.access_token, options.max_bytes, options.fetch);
    defer answer.deinit();
    return registration.readManaged(gpa, answer.status, answer.body.expose(), .{ .max_bytes = options.max_bytes, .previous = managed });
}

/// Has the server replace the registration with `client_metadata` (RFC 7592
/// §2.2): all of it, for the server may take what is left out as deleted.
/// Start from `Registration.metadata` to change one member. The server may
/// register something else than was asked, and what it returns is as for
/// `readRegistration`.
pub fn updateRegistration(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, managed: registration.Managed, client_metadata: registration.ClientMetadata, options: ManageOptions) UpdateRegistrationError!registration.Response {
    // It holds the client's secret.
    var body = aegis.SecretBytes.init(gpa, 1024) catch return error.OutOfMemory;
    defer body.deinit(gpa);
    var w: aegis.SecretBytes.Writer = .init(&body, gpa);
    registration.writeUpdate(gpa, &w.interface, managed, client_metadata) catch |err| return switch (err) {
        error.WriteFailed, error.OutOfMemory => error.OutOfMemory,
        error.InvalidMetadata => error.InvalidMetadata,
    };
    w.interface.flush() catch return error.OutOfMemory;
    var answer = try fetch.sendJson(gpa, io, http, .put, managed.client_uri, body.expose(), managed.access_token, options.max_bytes, options.fetch);
    defer answer.deinit();
    return registration.readManaged(gpa, answer.status, answer.body.expose(), .{ .max_bytes = options.max_bytes, .previous = managed });
}

/// Deletes the client (RFC 7592 §2.3): its id, its secret and its tokens are
/// good no more. A server that does not let clients do so answers 405, which
/// is `UnexpectedStatus`.
pub fn deleteRegistration(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, managed: registration.Managed, options: ManageOptions) DeleteRegistrationError!registration.Deletion {
    var answer = try fetch.sendJson(gpa, io, http, .delete, managed.client_uri, null, managed.access_token, options.max_bytes, options.fetch);
    defer answer.deinit();
    return registration.readDeletion(answer.status, answer.body.expose(), .{ .max_bytes = options.max_bytes });
}
