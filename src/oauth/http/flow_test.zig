//! What a flow keeps from its first call to its last, over loopback: a
//! server that writes down who asked, with which key, and for what.
const std = @import("std");
const uplink = @import("uplink");
const clearance = @import("clearance");
const oauth = @import("../../oauth.zig");

const testing = std.testing;
const expect = @import("shakedown").expect;
const Io = std.Io;
const form = uplink.wire.form;

const private_jwk = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\",\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\",\"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"}";

/// One request as the server saw it.
const Seen = struct {
    path: oauth.errors.Text(32) = .{},
    method: oauth.errors.Text(8) = .{},
    authorization: oauth.errors.Text(64) = .{},
    body: oauth.errors.Text(2048) = .{},
    /// The key the request's DPoP proof was made with; null without one.
    thumbprint: ?[32]u8 = null,

    /// Holds the request to its path, its client and its key.
    fn from(s: *const Seen, path: []const u8, client_id: []const u8, thumbprint: ?[32]u8) !void {
        try testing.expectEqualStrings(path, s.path.slice());
        try s.says("client_id", client_id);
        try expect.equal(thumbprint == null, s.thumbprint == null);
        if (thumbprint) |t| try expect.equalSlices(u8, &t, &s.thumbprint.?);
    }

    /// Holds the form's first `name` to `value`.
    fn says(s: *const Seen, name: []const u8, value: []const u8) !void {
        var it: form.Iterator = .init(s.body.slice());
        while (it.next()) |pair| {
            if (!std.mem.eql(u8, pair.name, name)) continue;
            var buffer: [256]u8 = undefined;
            const text = buffer[0..pair.value.len];
            @memcpy(text, pair.value);
            return testing.expectEqualStrings(value, form.decode(text));
        }
        return error.FieldMissing;
    }
};

/// An authorization server on 127.0.0.1 whose every grant is good: tokens
/// bound to the key of the request's proof, bearer ones without a proof.
const Recorder = struct {
    handler: uplink.server.Handler = .{ .handleFn = call },
    http: uplink.Server,
    listener: Io.net.Server,
    serving: Io.Future(uplink.Server.ServeError!void),
    base_buffer: [64]u8 = undefined,
    base: []const u8 = "",
    endpoints: [5][64]u8 = undefined,
    /// The metadata of the server: its endpoints here.
    metadata: oauth.metadata.AuthorizationServer = .{ .issuer = "" },

    mutex: Io.Mutex = .init,
    // Guarded by `mutex`.
    last: Seen = .{},
    /// What the token endpoint refuses its next requests with, in turn.
    refusals: []const []const u8 = &.{},

    fn start(r: *Recorder, io: Io) !void {
        r.* = .{ .http = undefined, .listener = undefined, .serving = undefined };
        r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        r.base = try std.mem.print(&r.base_buffer, "http://127.0.0.1:{d}", .{r.listener.socket.address.getPort()});
        r.metadata = .{
            .issuer = r.base,
            .authorization_endpoint = try std.mem.print(&r.endpoints[0], "{s}/authorize", .{r.base}),
            .token_endpoint = try std.mem.print(&r.endpoints[1], "{s}/token", .{r.base}),
            .device_authorization_endpoint = try std.mem.print(&r.endpoints[2], "{s}/device", .{r.base}),
            .pushed_authorization_request_endpoint = try std.mem.print(&r.endpoints[3], "{s}/par", .{r.base}),
            .backchannel_authentication_endpoint = try std.mem.print(&r.endpoints[4], "{s}/bc-authorize", .{r.base}),
        };
        r.http = .init(testing.allocator, &r.handler, .{});
        r.serving = io.concurrent(uplink.Server.serve, .{ &r.http, io, &r.listener }) catch return error.SkipZigTest;
    }

    fn stop(r: *Recorder, io: Io) void {
        r.http.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        r.serving.await(io) catch {};
        r.http.deinit(io);
        r.listener.deinit(io);
    }

    /// The last request, as it was seen.
    fn seen(r: *Recorder, io: Io) Seen {
        r.mutex.lockUncancelable(io);
        defer r.mutex.unlock(io);
        return r.last;
    }

    fn call(h: *uplink.server.Handler, io: Io, request: *uplink.server.Request, response: *uplink.server.Response) anyerror!void {
        const r: *Recorder = @alignCast(@fieldParentPtr("handler", h));
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var one: Seen = .{ .path = .init(request.path), .method = .init(request.method.name), .authorization = .init(request.headers.get("authorization") orelse ""), .body = .init(try request.collect(arena, io, .limited(2048))) };
        if (request.headers.get("dpop")) |proof| {
            const verified = try arena.create(clearance.dpop.Verified);
            const htu = try std.mem.concat(arena, u8, &.{ r.base, request.path });
            // The system may set its clock back between the client's proof and this check.
            try clearance.dpop.verifyProof(io, proof, .{ .algorithms = &.{.es256}, .htm = "POST", .htu = htu, .leeway = .fromSeconds(5) }, Io.Clock.real.now(io), try arena.alloc(u8, clearance.jws.scratchLength(proof.len)), verified);
            one.thumbprint = verified.thumbprint;
        }
        var refusal: ?[]const u8 = null;
        {
            r.mutex.lockUncancelable(io);
            defer r.mutex.unlock(io);
            r.last = one;
            if (r.refusals.len != 0 and std.mem.eql(u8, request.path, "/token")) {
                refusal = r.refusals[0];
                r.refusals = r.refusals[1..];
            }
        }
        try response.header("Content-Type", "application/json");
        if (refusal) |text| {
            response.status = .bad_request;
            return response.send(io, text);
        }
        if (std.mem.eql(u8, request.path, "/bc-authorize"))
            return response.send(io, "{\"auth_req_id\":\"r-1\",\"expires_in\":600,\"interval\":1}");
        if (std.mem.eql(u8, request.path, "/par")) {
            response.status = .created;
            return response.send(io, "{\"request_uri\":\"urn:ietf:params:oauth:request_uri:p1\",\"expires_in\":60}");
        }
        if (std.mem.eql(u8, request.path, "/register/c1")) {
            if (std.mem.eql(u8, request.method.name, "DELETE")) {
                response.status = .no_content;
                return response.send(io, "");
            }
            // A changed registration comes with a new token.
            return response.send(io, if (std.mem.eql(u8, request.method.name, "PUT")) "{\"client_id\":\"c1\",\"client_name\":\"New\",\"registration_access_token\":\"rt-2\"}" else "{\"client_id\":\"c1\",\"client_name\":\"Old\"}");
        }
        if (std.mem.eql(u8, request.path, "/device"))
            return response.send(io, "{\"device_code\":\"dc-1\",\"user_code\":\"WDJB-MJHT\",\"verification_uri\":\"https://as.example/activate\",\"expires_in\":600,\"interval\":1}");
        return response.send(io, if (one.thumbprint != null) "{\"access_token\":\"at\",\"token_type\":\"DPoP\",\"expires_in\":600}" else "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":600}");
    }
};

test "a flow finishes with the parties it began with" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var private = try clearance.jwk.PrivateKey.parse(gpa, private_jwk, .{});
    defer private.deinit();
    var session: oauth.dpop.Session = .init(try .fromJwk(&private, null));
    const key = session.thumbprint();
    var url: std.Io.Writer.Allocating = .init(gpa);
    defer url.deinit();
    var buffer: [128]u8 = undefined;

    // The code: asked for by a client with a key, redeemed by the same.
    {
        var flow = try oauth.AuthorizationFlow.begin(gpa, io, &r.metadata, .{ .id = "app" }, .{ .redirect_uri = "http://127.0.0.1:9/cb", .dpop = &session }, &url.writer);
        defer flow.deinit();
        try testing.expect(std.mem.find(u8, url.written(), "client_id=app") != null);
        try testing.expect(std.mem.find(u8, url.written(), "dpop_jkt=") != null);
        const redirect = try std.mem.print(&buffer, "code=c0de&state={s}", .{flow.state});
        var response = try flow.finish(gpa, io, &http, redirect, .{});
        defer response.tokens.deinit();
        try expect.equal(oauth.token.TokenType.dpop, response.tokens.token_type);
        try r.seen(io).from("/token", "app", key);
        try r.seen(io).says("code", "c0de");
    }
    // Pushed first: the push and the redemption are one client's, by one key.
    {
        var pushed = try oauth.AuthorizationFlow.push(gpa, io, &http, &r.metadata, .{ .id = "pushing-app" }, .{ .redirect_uri = "http://127.0.0.1:9/cb", .dpop = &session }, &url.writer, .{});
        defer pushed.flow.deinit();
        try r.seen(io).from("/par", "pushing-app", key);
        const redirect = try std.mem.print(&buffer, "code=c0de&state={s}", .{pushed.flow.state});
        var response = try pushed.flow.finish(gpa, io, &http, redirect, .{});
        defer response.tokens.deinit();
        try r.seen(io).from("/token", "pushing-app", key);
    }
    // A device's code: polled for by the client that asked, with its key.
    {
        var begun = try oauth.DeviceFlow.begin(gpa, io, &http, &r.metadata, .{ .id = "tv-app" }, .{}, .{ .dpop = &session });
        defer begun.flow.deinit();
        try r.seen(io).from("/device", "tv-app", null);
        var polled = try begun.flow.poll(gpa, io, &http, .{});
        defer polled.tokens.deinit();
        try expect.equal(oauth.token.TokenType.dpop, polled.tokens.token_type);
        try r.seen(io).from("/token", "tv-app", key);
    }
    // A flow begun without a key proves none.
    {
        var flow = try oauth.AuthorizationFlow.begin(gpa, io, &r.metadata, .{ .id = "app" }, .{ .redirect_uri = "http://127.0.0.1:9/cb" }, &url.writer);
        defer flow.deinit();
        const redirect = try std.mem.print(&buffer, "code=c0de&state={s}", .{flow.state});
        var response = try flow.finish(gpa, io, &http, redirect, .{});
        defer response.tokens.deinit();
        try expect.equal(oauth.token.TokenType.bearer, response.tokens.token_type);
        try r.seen(io).from("/token", "app", null);
    }
}

test "an exchange's further parameters are sent with it, beside the request's own" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var url: std.Io.Writer.Allocating = .init(gpa);
    defer url.deinit();
    const asked: []const form.Pair = &.{.{ .name = "prompt", .value = "login" }};
    const added: oauth.ExchangeOptions = .{ .extra = &.{.{ .name = "tenant", .value = "t 1" }} };

    var pushed = try oauth.AuthorizationFlow.push(gpa, io, &http, &r.metadata, .{ .id = "app" }, .{ .redirect_uri = "http://127.0.0.1:9/cb", .extra = asked }, &url.writer, added);
    defer pushed.flow.deinit();
    try r.seen(io).says("prompt", "login");
    try r.seen(io).says("tenant", "t 1");

    var buffer: [128]u8 = undefined;
    const redirect = try std.mem.print(&buffer, "code=c0de&state={s}", .{pushed.flow.state});
    var response = try pushed.flow.finish(gpa, io, &http, redirect, added);
    defer response.tokens.deinit();
    try r.seen(io).from("/token", "app", null);
    try r.seen(io).says("tenant", "t 1");

    var begun = try oauth.DeviceFlow.begin(gpa, io, &http, &r.metadata, .{ .id = "tv-app" }, .{ .extra = asked }, .{ .exchange = added });
    defer begun.flow.deinit();
    try r.seen(io).says("prompt", "login");
    try r.seen(io).says("tenant", "t 1");
}

test "an answer by form_post is read from the body, held to the same checks" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var url: std.Io.Writer.Allocating = .init(gpa);
    defer url.deinit();
    var flow = try oauth.AuthorizationFlow.begin(gpa, io, &r.metadata, .{ .id = "app" }, .{ .redirect_uri = "https://app.example/cb", .response_mode = .form_post }, &url.writer);
    defer flow.deinit();
    try testing.expect(std.mem.endsWith(u8, url.written(), "&response_mode=form_post"));
    // Form Post Response Mode 1.0, Appendix A's body, with this flow's state;
    // a `?` in it starts no query.
    var buffer: [256]u8 = undefined;
    const body = try std.mem.print(&buffer, "x=a?state=1&state={s}&code=c0de", .{&flow.state});
    var response = try flow.finish(gpa, io, &http, body, .{});
    defer response.tokens.deinit();
    try r.seen(io).says("code", "c0de");
    try expect.failure(error.StateMismatch, flow.finish(gpa, io, &http, "code=c0de&state=other", .{}));
    // The redirect's URL is no answer to this request.
    const redirect = try std.mem.print(&buffer, "https://app.example/cb?state={s}&code=c0de", .{&flow.state});
    try expect.failure(error.StateMismatch, flow.finish(gpa, io, &http, redirect, .{}));
}

test "a signed answer is asked for, verified, and its code spent; an unsigned one is not read" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var private = try clearance.jwk.PrivateKey.parse(gpa, private_jwk, .{});
    defer private.deinit();
    const signed: oauth.AuthorizationFlow.Signed = .{ .keys = &.{private.public}, .algorithms = &.{.es256} };
    var url: std.Io.Writer.Allocating = .init(gpa);
    defer url.deinit();
    for ([_]oauth.authorize.ResponseMode{ .jwt, .query_jwt, .form_post_jwt }, [_][]const u8{ "jwt", "query.jwt", "form_post.jwt" }) |mode, name| {
        url.clearRetainingCapacity();
        var flow = try oauth.AuthorizationFlow.begin(gpa, io, &r.metadata, .{ .id = "app" }, .{ .redirect_uri = "https://app.example/cb", .response_mode = mode }, &url.writer);
        defer flow.deinit();
        const asked = url.written();
        try testing.expect(std.mem.endsWith(u8, asked, name));
        try testing.expectEqualStrings("&response_mode=", asked[asked.len - name.len - 15 ..][0..15]);

        var answer: std.Io.Writer.Allocating = .init(gpa);
        defer answer.deinit();
        if (!mode.posted()) try answer.writer.writeAll("https://app.example/cb?");
        try answer.writer.writeAll("response=");
        const now: i64 = @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s)); // safe: the clock's seconds fit
        try clearance.jwt.sign(gpa, io, &answer.writer, .{}, .{ .iss = r.base, .aud = @as([]const u8, "app"), .exp = now + 600, .state = @as([]const u8, &flow.state), .code = @as([]const u8, "c0de") }, .{ .private = .{ .alg = .es256, .key = private.key } });
        try expect.failure(error.SignedAnswerAsked, flow.finish(gpa, io, &http, answer.written(), .{}));
        var response = try flow.finishSigned(gpa, io, &http, answer.written(), signed, .{});
        defer response.tokens.deinit();
        try r.seen(io).says("code", "c0de");

        var buffer: [256]u8 = undefined;
        const plain = try std.mem.print(&buffer, "{s}state={s}&code=c0de", .{ if (mode.posted()) "" else "https://app.example/cb?", &flow.state });
        try expect.failure(error.MissingResponse, flow.finishSigned(gpa, io, &http, plain, signed, .{}));
    }
}

test "a sign-in asked for with a max_age holds the ID token's auth_time to the request" {
    const gpa = testing.allocator;
    const io = testing.io;
    const server: oauth.metadata.AuthorizationServer = .{ .issuer = "https://as.example", .authorization_endpoint = "https://as.example/authorize" };
    var private = try clearance.jwk.PrivateKey.parse(gpa, private_jwk, .{});
    defer private.deinit();
    var url: std.Io.Writer.Allocating = .init(gpa);
    defer url.deinit();
    var flow = try oauth.AuthorizationFlow.begin(gpa, io, &server, .{ .id = "app" }, .{ .redirect_uri = "https://app.example/cb", .acr_values = "gold", .max_age = 0 }, &url.writer);
    defer flow.deinit();
    try testing.expect(std.mem.endsWith(u8, url.written(), "&acr_values=gold&max_age=0"));
    const begun: i64 = @intCast(@divFloor(flow.begun.nanoseconds, std.time.ns_per_s)); // safe: the clock's seconds fit
    // Late in its second, and the token read early in one.
    flow.begun = .{ .nanoseconds = @as(i96, begun) * std.time.ns_per_s + 900 * std.time.ns_per_ms };
    const Case = struct { auth_time: ?i64, err: ?anyerror };
    for ([_]Case{
        // Signed in after the request, the token read half a minute later.
        .{ .auth_time = begun + 10, .err = null },
        // In the same second as the request, and in the one before it.
        .{ .auth_time = begun, .err = null },
        .{ .auth_time = begun - 1, .err = error.AuthenticationTooOld },
        .{ .auth_time = null, .err = error.AuthenticationTooOld },
    }) |case| {
        var token: std.Io.Writer.Allocating = .init(gpa);
        defer token.deinit();
        try clearance.jwt.sign(gpa, io, &token.writer, .{}, .{ .iss = @as([]const u8, "https://as.example"), .sub = @as([]const u8, "u1"), .aud = @as([]const u8, "app"), .iat = begun + 11, .exp = begun + 600, .auth_time = case.auth_time }, .{ .private = .{ .alg = .es256, .key = private.key } });
        var set = try oauth.TokenSet.init(gpa, .{ .access_token = "at", .id_token = token.written() });
        defer set.deinit();
        var scratch: [8192]u8 = undefined;
        const now: Io.Timestamp = .{ .nanoseconds = @as(i96, begun + 30) * std.time.ns_per_s + 100 * std.time.ns_per_ms };
        const result = flow.verifyIdToken(void, &set, &.{private.public}, &.{.es256}, now, &scratch);
        if (case.err) |err| try expect.failure(err, result) else _ = try result;
    }
}

test "a registration is read, changed and deleted at its own URL, with its own token" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var buffer: [80]u8 = undefined;
    const managed: oauth.registration.Managed = .{ .client_id = "c1", .client_secret = "s1", .client_uri = try std.mem.print(&buffer, "{s}/register/c1", .{r.base}), .access_token = "rt-1" };

    var read = try oauth.readRegistration(gpa, io, &http, managed, .{});
    defer read.registered.deinit();
    var seen = r.seen(io);
    try testing.expectEqualStrings("GET", seen.method.slice());
    try testing.expectEqualStrings("Bearer rt-1", seen.authorization.slice());
    try testing.expectEqualStrings("", seen.body.slice());

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var change = try read.registered.metadata(arena.allocator());
    try testing.expectEqualStrings("Old", change.client_name.?);
    change.client_name = "New";
    var updated = try oauth.updateRegistration(gpa, io, &http, read.registered.managed().?, change, .{});
    defer updated.registered.deinit();
    seen = r.seen(io);
    try testing.expectEqualStrings("PUT", seen.method.slice());
    try testing.expectEqualStrings("{\"client_name\":\"New\",\"client_id\":\"c1\",\"client_secret\":\"s1\"}", seen.body.slice());

    // The new token is the one that is good now; the secret, unsaid, stayed.
    const now = updated.registered.managed().?;
    try testing.expectEqualStrings("s1", now.client_secret.?);
    try testing.expect(try oauth.deleteRegistration(gpa, io, &http, now, .{}) == .deleted);
    seen = r.seen(io);
    try testing.expectEqualStrings("DELETE", seen.method.slice());
    try testing.expectEqualStrings("Bearer rt-2", seen.authorization.slice());

    var elsewhere = managed;
    elsewhere.client_uri = "http://as.example/register/c1";
    try expect.failure(error.InvalidEndpoint, oauth.readRegistration(gpa, io, &http, elsewhere, .{}));
}

test "a user is asked through the backchannel, polled through pending and slow_down, then the tokens" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var private = try clearance.jwk.PrivateKey.parse(gpa, private_jwk, .{});
    defer private.deinit();
    var session: oauth.dpop.Session = .init(try .fromJwk(&private, null));
    const client: oauth.Client = .{ .id = "call-center", .credentials = .{ .client_secret_post = "s3cret" } };

    var begun = try oauth.BackchannelFlow.begin(gpa, io, &http, &r.metadata, client, .{ .hint = .{ .login_hint = "jane" }, .binding_message = "W4SCT" }, .{ .dpop = &session });
    const flow = &begun.flow;
    defer flow.deinit();
    try r.seen(io).from("/bc-authorize", "call-center", null);
    try r.seen(io).says("login_hint", "jane");
    try r.seen(io).says("client_secret", "s3cret");
    try testing.expectEqualStrings("r-1", flow.authorization.auth_req_id);

    // Set between requests: no request is on its way.
    r.refusals = &.{ "{\"error\":\"authorization_pending\"}", "{\"error\":\"slow_down\"}", "{\"error\":\"authorization_pending\"}" };
    try testing.expect(try flow.poll(gpa, io, &http, .{}) == .pending);
    try r.seen(io).from("/token", "call-center", session.thumbprint());
    try r.seen(io).says("grant_type", "urn:openid:params:grant-type:ciba");
    try r.seen(io).says("auth_req_id", "r-1");
    try testing.expect(try flow.poll(gpa, io, &http, .{}) == .slow_down);
    // Five seconds more (CIBA Core §11).
    try expect.equal(@as(u32, 6), flow.authorization.interval);

    flow.authorization.interval = 1;
    const started = Io.Clock.awake.now(io);
    var waited = try flow.wait(gpa, io, &http, .{});
    defer waited.tokens.deinit();
    try testing.expectEqualStrings("at", waited.tokens.access_token);
    try testing.expectEqualStrings("openid", waited.tokens.scope.?);
    try testing.expect(started.durationTo(Io.Clock.awake.now(io)).toMilliseconds() >= 2000);
}

test "a refusal ends the wait, and an approval about to expire is not asked for" {
    const gpa = testing.allocator;
    const io = testing.io;
    var r: Recorder = undefined;
    try r.start(io);
    defer r.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    const client: oauth.Client = .{ .id = "call-center", .credentials = .{ .client_secret_post = "s3cret" } };
    const ask: oauth.ciba.Request = .{ .hint = .{ .login_hint = "jane" } };
    var begun = try oauth.BackchannelFlow.begin(gpa, io, &http, &r.metadata, client, ask, .{});
    const flow = &begun.flow;
    defer flow.deinit();
    r.refusals = &.{"{\"error\":\"transaction_failed\"}"};
    const answer = try flow.wait(gpa, io, &http, .{});
    try expect.equal(oauth.errors.Code.transaction_failed, answer.refused.code);

    flow.authorization.interval = 600;
    try expect.failure(error.Expired, flow.wait(gpa, io, &http, .{}));

    r.metadata.backchannel_authentication_endpoint = null;
    try expect.failure(error.NoBackchannelEndpoint, oauth.BackchannelFlow.begin(gpa, io, &http, &r.metadata, client, ask, .{}));
}
