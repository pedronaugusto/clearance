//! Requests to a protected resource with a store's token on them: each carries
//! the access token the store keeps, renewed first when it is about to expire
//! (`Refresher`), as Bearer (RFC 6750 §2.1) or with a DPoP proof (RFC 9449
//! §7.1). Any number of tasks send through one, and share its renewals.
//!
//! The token goes to one origin, fixed when the client is made: a request to
//! another is refused before a token is looked up, and no redirect is
//! followed with one.
//!
//! A resource that refuses the token (401) costs one renewal and one more
//! request. The answer to that one is the caller's, whatever it says.
const std = @import("std");
const aegis = @import("aegis");
const uplink = @import("uplink");
const wire = @import("uplink.wire");
const metadata = @import("../metadata.zig");
const client_auth = @import("../client_auth.zig");
const token = @import("../token.zig");
const dpop = @import("../dpop.zig");
const url = @import("../url.zig");
const challenge = @import("../challenge.zig");
const fetch = @import("fetch.zig");
const flow = @import("flow.zig");
const Refresher = @import("Refresher.zig");

const ResourceClient = @This();

pub const Options = struct {
    /// What the store keeps the resource's tokens under; null is the
    /// resource's URL.
    key: ?[]const u8 = null,
    /// How a renewal is asked for: the `resource` it is for among them (RFC
    /// 8707), and the DPoP session, which signs the requests to the resource
    /// too when the tokens are bound to its key.
    token: flow.TokenOptions = .{},
};

/// What a request can fail with: a renewal's errors, the connection's, and
/// what is refused before anything is sent.
pub const SendError = Refresher.FreshError || uplink.Client.SendError || dpop.ProofError || error{
    /// The store has no tokens the resource could take, and none can be had
    /// without the user, or without the grant they came by: a sign-in is due.
    SignInDue,
    /// The request is for another origin than the resource's.
    OtherOrigin,
    /// The request already has an `Authorization` or `DPoP` field, or `auth`.
    CredentialsGiven,
};

/// Renews the tokens and has the memory. It outlives the client, as does
/// everything below.
refresher: *Refresher,
key: []const u8,
server: *const metadata.AuthorizationServer,
client: client_auth.Client,
/// The resource's URL, of which the origin alone counts.
resource: url.Url,
token_options: flow.TokenOptions,

/// A client of the resource at `resource`, an HTTPS URL (HTTP to loopback,
/// or to an origin of `options.token.fetch.plain_http`), with the tokens
/// `server` gave `client`. The strings are borrowed.
pub fn init(refresher: *Refresher, resource: []const u8, server: *const metadata.AuthorizationServer, client: client_auth.Client, options: Options) url.Error!ResourceClient {
    return .{
        .refresher = refresher,
        .key = options.key orelse resource,
        .server = server,
        .client = client,
        .resource = try options.token.fetch.rules().endpoint(resource),
        .token_options = options.token,
    };
}

/// Sends `request` with the store's token, and gives the resource's answer,
/// the caller's to `deinit`.
///
/// `request.timeout` counts for all of it: the wait for another task's
/// renewal, both requests and the answer's body. A renewal this task makes
/// is not cut short by it, nor by a cancel, for the answer holds the only
/// refresh token still good: it takes `Refresher.Options.exchange` at most,
/// and the request is `TimedOut` after it.
///
/// Redirects are not followed, whatever `request.redirects` says: a 3xx is
/// the answer. With a DPoP token `request.retries` is not used either, since
/// a proof is good for one request (RFC 9449 §11.1).
///
/// A 401 is answered with a renewal unless its challenge names another reason
/// than the token (`invalid_token`, RFC 6750 §3.1). A body that can be sent
/// once only (`uplink.Request.Body.replayable`) is not sent again: the 401
/// is the answer, and the caller's next request carries the new token. A 401
/// that asks for a DPoP nonce (RFC 9449 §9) has the request sent again with
/// it, once.
pub fn send(rc: *const ResourceClient, io: std.Io, http: *uplink.Client, request: uplink.Request) SendError!uplink.Response {
    try rc.admit(&request);
    const deadline = aegis.units.clampTimeout(request.timeout).toDeadline(io);
    // The set the resource refused, once it has.
    var refused: ?token.TokenSet = null;
    defer if (refused) |*set| set.deinit();
    var nonce_sent = false;
    while (true) {
        var set = (try rc.fresh(io, http, deadline, if (refused) |*r| r.access_token else null)) orelse return error.SignInDue;
        var is_refused = false;
        defer if (!is_refused) set.deinit();
        var response = try rc.present(io, http, request, deadline, &set);
        errdefer response.deinit(io);
        switch (try refusal(rc.refresher.gpa, &response)) {
            .none => return response,
            .nonce => {
                if (nonce_sent or set.token_type != .dpop or !request.body.replayable()) return response;
                nonce_sent = true;
            },
            .token => {
                if (refused != null) return response;
                if (!request.body.replayable()) {
                    var renewed = try rc.fresh(io, http, deadline, set.access_token);
                    if (renewed) |*r| r.deinit();
                    return response;
                }
                refused = set;
                is_refused = true;
            },
        }
        // Its connection may be the one a renewal needs.
        response.deinit(io);
    }
}

fn fresh(rc: *const ResourceClient, io: std.Io, http: *uplink.Client, deadline: std.Io.Timeout, refused: ?[]const u8) Refresher.FreshError!?token.TokenSet {
    return rc.refresher.fresh(io, http, rc.key, rc.server, rc.client, .{ .token = rc.token_options, .wait = deadline, .refused = refused });
}

/// Refuses a request the token is not for, or that has credentials.
fn admit(rc: *const ResourceClient, request: *const uplink.Request) error{ InvalidUrl, OtherOrigin, CredentialsGiven }!void {
    const target = wire.url.parse(request.url) catch return error.InvalidUrl;
    if (!wire.url.sameOrigin(target, rc.resource)) return error.OtherOrigin;
    if (request.auth != null) return error.CredentialsGiven;
    for (request.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "authorization") or std.ascii.eqlIgnoreCase(h.name, "dpop")) return error.CredentialsGiven;
    }
}

/// `request` sent once, with `set`'s token.
fn present(rc: *const ResourceClient, io: std.Io, http: *uplink.Client, request: uplink.Request, deadline: std.Io.Timeout, set: *const token.TokenSet) SendError!uplink.Response {
    const gpa = rc.refresher.gpa;
    const given = request.headers.len;
    const headers = try gpa.alloc(uplink.Header, given + 2);
    defer gpa.free(headers);
    @memcpy(headers[0..given], request.headers);
    var sent = request;
    sent.redirects = .none;
    sent.timeout = deadline;
    switch (set.token_type) {
        .bearer => {
            var value = try fetch.bearerValue(gpa, set.access_token);
            defer value.deinit(gpa);
            headers[given] = .{ .name = "Authorization", .value = value.expose() };
            sent.headers = headers[0 .. given + 1];
            return http.send(io, sent);
        },
        .dpop => {
            const session = rc.token_options.dpop orelse return error.DpopRequired;
            var proved = session.headers(gpa, io, request.method.name, request.url, set) catch |err| switch (err) {
                error.NotBound => aegis.assert.never("the set is DPoP's"),
                else => |e| return e,
            };
            defer proved.deinit();
            headers[given] = .{ .name = "Authorization", .value = proved.authorization.expose() };
            headers[given + 1] = .{ .name = "DPoP", .value = proved.dpop };
            sent.headers = headers;
            sent.retries = uplink.Retries.none;
            const response = try http.send(io, sent);
            // RFC 9449 §8.2: on any answer, for the next request.
            if (response.headers.get("dpop-nonce")) |nonce| session.remember(io, request.url, nonce);
            return response;
        },
    }
}

/// What a 401 asks of the client.
const Refusal = enum {
    /// Nothing this client can do again.
    none,
    /// Another token.
    token,
    /// A proof with the nonce the answer brought.
    nonce,
};

fn refusal(gpa: std.mem.Allocator, response: *const uplink.Response) std.mem.Allocator.Error!Refusal {
    if (response.status != .unauthorized) return .none;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var values: std.ArrayList([]const u8) = .empty;
    var it = response.headers.iterator();
    while (it.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, "www-authenticate")) try values.append(arena, f.value);
    const said = challenge.readRefusal(arena, values.items) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // It says no reason, as a 401 with no challenge does.
        error.MalformedChallenge => return .token,
    };
    const why = if (said) |s| s.@"error" else null;
    return switch (why orelse return .token) {
        .invalid_token => .token,
        .use_dpop_nonce => .nonce,
        else => .none,
    };
}
