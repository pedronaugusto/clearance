//! Requests with a store's token on them, over loopback: one server that is
//! both the resource and the token endpoint, and counts what each is asked.
const std = @import("std");
const uplink = @import("uplink");
const clearance = @import("clearance");
const shakedown = @import("shakedown");
const oauth = @import("../../oauth.zig");

const testing = std.testing;
const expect = shakedown.expect;
const Io = std.Io;

const app: oauth.Client = .{ .id = "app" };

/// RFC 8037 A.1's key, for DPoP proofs.
const proof_key = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}";

/// `/token` gives the nth request `at-<n>` and `rt-<n>`; `/data` takes one
/// access token, and says why it takes no other; `/moved` is elsewhere.
const Site = struct {
    handler: uplink.server.Handler = .{ .handleFn = call },
    http: uplink.Server,
    listener: Io.net.Server,
    serving: Io.Future(uplink.Server.ServeError!void),
    base_buffer: [64]u8 = undefined,
    token_buffer: [64]u8 = undefined,
    data_buffer: [64]u8 = undefined,
    metadata: oauth.metadata.AuthorizationServer = .{ .issuer = "" },
    data: []const u8 = "",
    /// Set by the test before it asks.
    takes: []const u8 = "at-1",
    challenge: ?[]const u8 = "Bearer error=\"invalid_token\"",
    token_type: []const u8 = "Bearer",
    renewals: std.atomic.Value(u32) = .init(0),
    requests: std.atomic.Value(u32) = .init(0),

    fn start(s: *Site, io: Io) !void {
        s.* = .{ .http = undefined, .listener = undefined, .serving = undefined };
        s.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        const port = s.listener.socket.address.getPort();
        s.metadata = .{
            .issuer = try std.mem.print(&s.base_buffer, "http://127.0.0.1:{d}", .{port}),
            .token_endpoint = try std.mem.print(&s.token_buffer, "http://127.0.0.1:{d}/token", .{port}),
        };
        s.data = try std.mem.print(&s.data_buffer, "http://127.0.0.1:{d}/data", .{port});
        s.http = .init(testing.allocator, &s.handler, .{});
        s.serving = io.concurrent(uplink.Server.serve, .{ &s.http, io, &s.listener }) catch return error.SkipZigTest;
    }

    fn stop(s: *Site, io: Io) void {
        s.http.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        s.serving.await(io) catch {};
        s.http.deinit(io);
        s.listener.deinit(io);
    }

    fn call(h: *uplink.server.Handler, io: Io, request: *uplink.server.Request, response: *uplink.server.Response) anyerror!void {
        const s: *Site = @alignCast(@fieldParentPtr("handler", h)); // safe: the handler is a Site's field
        const body = try request.collect(testing.allocator, io, .limited(2048));
        defer testing.allocator.free(body);
        if (std.mem.eql(u8, request.path, "/token")) {
            const n = s.renewals.fetchAdd(1, .monotonic) + 1;
            try response.header("Content-Type", "application/json");
            var buffer: [160]u8 = undefined;
            return response.send(io, try std.mem.print(&buffer, "{{\"access_token\":\"at-{d}\",\"token_type\":\"{s}\",\"expires_in\":3600,\"refresh_token\":\"rt-{d}\"}}", .{ n, s.token_type, n }));
        }
        _ = s.requests.fetchAdd(1, .monotonic);
        if (std.mem.eql(u8, request.path, "/moved")) {
            response.status = .found;
            try response.header("Location", "/data");
            return response.send(io, "");
        }
        const authorization = request.headers.get("authorization") orelse "";
        const space = std.mem.findScalar(u8, authorization, ' ') orelse authorization.len;
        if (request.headers.get("dpop")) |proof| {
            try response.header("DPoP-Nonce", "n-1");
            if (!try proves(proof, s.data, authorization[@min(space + 1, authorization.len)..])) {
                response.status = .unauthorized;
                try response.header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"");
                return response.send(io, "");
            }
        }
        if (!std.mem.eql(u8, authorization[@min(space + 1, authorization.len)..], s.takes)) {
            response.status = .unauthorized;
            if (s.challenge) |c| try response.header("WWW-Authenticate", c);
            return response.send(io, "");
        }
        return response.send(io, body);
    }

    /// Whether the proof is for this request and has the server's nonce.
    fn proves(proof: []const u8, target: []const u8, access_token: []const u8) !bool {
        var scratch: [4096]u8 = undefined;
        var verified: clearance.dpop.Verified = undefined;
        clearance.dpop.verifyProof(testing.io, proof, .{ .algorithms = &.{.eddsa}, .htm = "POST", .htu = target, .access_token = access_token, .nonce = "n-1" }, Io.Clock.real.now(testing.io), &scratch, &verified) catch |err| switch (err) {
            error.UseNonce => return false,
            else => |e| return e,
        };
        return true;
    }

    fn expectAsked(s: *const Site, requests: u32, renewals: u32) !void {
        try expect.equal(requests, s.requests.load(.monotonic));
        try expect.equal(renewals, s.renewals.load(.monotonic));
    }
};

/// Keeps `at-0` and `rt-0` under `key`, good for `left` seconds.
fn keep(tokens: *oauth.TokenStore, io: Io, key: []const u8, left: i64, token_type: oauth.token.TokenType) !void {
    const now: i64 = @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s)); // safe: the clock's seconds fit
    var set = try oauth.TokenSet.init(testing.allocator, .{ .access_token = "at-0", .token_type = token_type, .refresh_token = "rt-0", .expires_at = now + left, .client_id = "app" });
    defer set.deinit();
    try tokens.save(io, key, &set);
}

fn expectAnswer(io: Io, response: *uplink.Response, status: std.http.Status, body: []const u8) !void {
    defer response.deinit(io);
    try expect.equal(status, response.status);
    const read = try response.collect(testing.allocator, io, .limited(1024));
    defer testing.allocator.free(read);
    try testing.expectEqualStrings(body, read);
}

test "a request carries the store's token, renewed when due or refused, and is sent again once" {
    const io = testing.io;
    const Case = struct {
        left: i64 = 3600,
        takes: []const u8,
        challenge: ?[]const u8 = "Bearer error=\"invalid_token\"",
        status: std.http.Status = .ok,
        requests: u32,
        renewals: u32,
    };
    for ([_]Case{
        .{ .takes = "at-0", .requests = 1, .renewals = 0 },
        .{ .takes = "at-1", .left = 10, .requests = 1, .renewals = 1 },
        .{ .takes = "at-1", .requests = 2, .renewals = 1 },
        // A 401 that says no reason, or none that can be read.
        .{ .takes = "at-1", .challenge = null, .requests = 2, .renewals = 1 },
        .{ .takes = "at-1", .challenge = "Bearer realm=\"r\"", .requests = 2, .renewals = 1 },
        .{ .takes = "at-1", .challenge = "Bearer error=\"", .requests = 2, .renewals = 1 },
        // One no token is good for: not a loop.
        .{ .takes = "none", .status = .unauthorized, .requests = 2, .renewals = 1 },
        // One another token would not help.
        .{ .takes = "at-1", .challenge = "Bearer error=\"insufficient_scope\"", .status = .unauthorized, .requests = 1, .renewals = 0 },
        // Not this client's scheme of nonce: the token is not DPoP's.
        .{ .takes = "at-1", .challenge = "DPoP error=\"use_dpop_nonce\"", .status = .unauthorized, .requests = 1, .renewals = 0 },
    }) |case| {
        var s: Site = undefined;
        try s.start(io);
        defer s.stop(io);
        s.takes = case.takes;
        s.challenge = case.challenge;
        var http: uplink.Client = .init(testing.allocator, .{});
        defer http.deinit(io);
        var memory: oauth.store.Memory = .init(testing.allocator);
        defer memory.deinit();
        try keep(&memory.store, io, s.data, case.left, .bearer);
        var refresher: oauth.Refresher = .init(testing.allocator, &memory.store, .{});
        defer refresher.deinit();
        const resource = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{});
        var response = try resource.send(io, &http, .{ .method = .post, .url = s.data, .body = .{ .bytes = "hello" } });
        try expectAnswer(io, &response, case.status, if (case.status == .ok) "hello" else "");
        try s.expectAsked(case.requests, case.renewals);
    }
}

test "tasks refused the same token renew it once" {
    const io = testing.io;
    var s: Site = undefined;
    try s.start(io);
    defer s.stop(io);
    var http: uplink.Client = .init(testing.allocator, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(testing.allocator);
    defer memory.deinit();
    try keep(&memory.store, io, "mine", 3600, .bearer);
    var refresher: oauth.Refresher = .init(testing.allocator, &memory.store, .{});
    defer refresher.deinit();
    const resource = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{ .key = "mine" });

    const Task = struct {
        status: ?std.http.Status = null,
        failure: ?oauth.ResourceClient.SendError = null,

        fn run(t: *@This(), rc: *const oauth.ResourceClient, on: Io, client: *uplink.Client, url: []const u8) void {
            var response = rc.send(on, client, .{ .url = url }) catch |err| {
                t.failure = err;
                return;
            };
            defer response.deinit(on);
            t.status = response.status;
        }
    };
    var tasks: [6]Task = @splat(.{});
    var group: Io.Group = .init;
    defer group.cancel(io);
    for (&tasks) |*task| group.concurrent(io, Task.run, .{ task, &resource, io, &http, s.data }) catch return error.SkipZigTest;
    try group.await(io);
    for (&tasks) |*task| {
        try expect.equal(@as(?oauth.ResourceClient.SendError, null), task.failure);
        try expect.equal(@as(?std.http.Status, .ok), task.status);
    }
    try expect.equal(@as(u32, 1), s.renewals.load(.monotonic));
}

test "a token goes to its resource's origin alone, and no redirect is followed with one" {
    const io = testing.io;
    var s: Site = undefined;
    try s.start(io);
    defer s.stop(io);
    s.takes = "at-0";
    var http: uplink.Client = .init(testing.allocator, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(testing.allocator);
    defer memory.deinit();
    var refresher: oauth.Refresher = .init(testing.allocator, &memory.store, .{});
    defer refresher.deinit();
    const resource = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{});
    try expect.failure(error.SignInDue, resource.send(io, &http, .{ .url = s.data }));
    try keep(&memory.store, io, s.data, 3600, .bearer);

    // Another port, host and scheme.
    for ([_][]const u8{ "http://127.0.0.1:1/data", "https://rs.example/data" }) |url| {
        try expect.failure(error.OtherOrigin, resource.send(io, &http, .{ .url = url }));
    }
    try expect.failure(error.InvalidUrl, resource.send(io, &http, .{ .url = "/data" }));
    for ([_][]const u8{ "authorization", "DPoP" }) |name| {
        try expect.failure(error.CredentialsGiven, resource.send(io, &http, .{ .url = s.data, .headers = &.{.{ .name = name, .value = "x" }} }));
    }
    try expect.failure(error.CredentialsGiven, resource.send(io, &http, .{ .url = s.data, .auth = .{ .bearer = "x" } }));
    try s.expectAsked(0, 0);

    var buffer: [80]u8 = undefined;
    const moved = try std.mem.print(&buffer, "{s}/moved", .{s.metadata.issuer});
    var response = try resource.send(io, &http, .{ .url = moved, .redirects = .default });
    try expectAnswer(io, &response, .found, "");
    try s.expectAsked(1, 0);

    try expect.failure(error.NotHttps, oauth.ResourceClient.init(&refresher, "http://rs.example/", &s.metadata, app, .{}));
    _ = try oauth.ResourceClient.init(&refresher, "http://rs.example/", &s.metadata, app, .{ .token = .{ .fetch = .{ .plain_http = &.{"http://rs.example"} } } });
}

test "a body that can be read once is not sent again, and the next request has the new token" {
    const io = testing.io;
    var s: Site = undefined;
    try s.start(io);
    defer s.stop(io);
    var http: uplink.Client = .init(testing.allocator, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(testing.allocator);
    defer memory.deinit();
    try keep(&memory.store, io, s.data, 3600, .bearer);
    var refresher: oauth.Refresher = .init(testing.allocator, &memory.store, .{});
    defer refresher.deinit();
    const resource = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{});
    for ([_]std.http.Status{ .unauthorized, .ok }) |status| {
        var reader: Io.Reader = .fixed("once");
        var response = try resource.send(io, &http, .{ .method = .post, .url = s.data, .body = .{ .reader = .{ .reader = &reader, .length = 4 } } });
        try expectAnswer(io, &response, status, if (status == .ok) "once" else "");
    }
    try s.expectAsked(2, 1);
}

test "a DPoP token goes with a proof of the request, sent again with the nonce the resource asks for" {
    const io = testing.io;
    const gpa = testing.allocator;
    var private = try clearance.jwk.PrivateKey.parse(gpa, proof_key, .{});
    defer private.deinit();
    var session: oauth.dpop.Session = .init(try .fromJwk(&private, null));
    var s: Site = undefined;
    try s.start(io);
    defer s.stop(io);
    s.token_type = "DPoP";
    s.takes = "at-0";
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(gpa);
    defer memory.deinit();
    try keep(&memory.store, io, s.data, 3600, .dpop);
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{});
    defer refresher.deinit();
    const bare = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{});
    try expect.failure(error.DpopRequired, bare.send(io, &http, .{ .method = .post, .url = s.data }));
    const resource = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{ .token = .{ .dpop = &session } });
    // Asked for a nonce once; the next request has it from the start.
    for ([_]u32{ 2, 3 }) |requests| {
        var response = try resource.send(io, &http, .{ .method = .post, .url = s.data, .body = .{ .bytes = "hi" } });
        try expectAnswer(io, &response, .ok, "hi");
        try s.expectAsked(requests, 0);
    }
}

test "an allocation that fails anywhere in a renewed request fails it, and nothing leaks" {
    const io = testing.io;
    var s: Site = undefined;
    try s.start(io);
    defer s.stop(io);
    s.challenge = null;
    var http: uplink.Client = .init(testing.allocator, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(testing.allocator);
    defer memory.deinit();
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        try keep(&memory.store, io, s.data, 3600, .bearer);
        s.renewals.store(0, .monotonic);
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
        var refresher: oauth.Refresher = .init(failing.allocator(), &memory.store, .{});
        defer refresher.deinit();
        const resource = try oauth.ResourceClient.init(&refresher, s.data, &s.metadata, app, .{});
        var response = resource.send(io, &http, .{ .url = s.data }) catch |err| {
            try expect.equal(error.OutOfMemory, err);
            continue;
        };
        try expectAnswer(io, &response, .ok, "");
        break;
    }
    try testing.expect(fail_index > 5);
}
