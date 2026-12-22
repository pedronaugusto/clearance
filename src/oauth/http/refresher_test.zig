//! A store's tokens kept fresh for many tasks, over loopback: a token
//! endpoint that counts what it is asked, and can keep its answers back.
const std = @import("std");
const uplink = @import("uplink");
const shakedown = @import("shakedown");
const oauth = @import("../../oauth.zig");

const testing = std.testing;
const expect = shakedown.expect;
const Io = std.Io;

const key = "https://rs.example/mcp";
const app: oauth.Client = .{ .id = "app" };

/// A token endpoint on 127.0.0.1 that gives the nth request it gets the
/// tokens `at-<n>` and `rt-<n>`, whatever the request presents.
const Endpoint = struct {
    handler: uplink.server.Handler = .{ .handleFn = call },
    http: uplink.Server,
    listener: Io.net.Server,
    serving: Io.Future(uplink.Server.ServeError!void),
    base_buffer: [64]u8 = undefined,
    token_buffer: [64]u8 = undefined,
    metadata: oauth.metadata.AuthorizationServer = .{ .issuer = "" },
    /// Set by the test before it asks.
    expires_in: u32 = 3600,
    /// Every request is answered with a 503.
    down: bool = false,
    /// Set when a request has come, which is answered once `go` is set.
    asked: Io.Event = .unset,
    go: Io.Event = .unset,
    requests: std.atomic.Value(u32) = .init(0),

    fn start(e: *Endpoint, io: Io) !void {
        e.* = .{ .http = undefined, .listener = undefined, .serving = undefined };
        e.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        const port = e.listener.socket.address.getPort();
        e.metadata = .{
            .issuer = try std.mem.print(&e.base_buffer, "http://127.0.0.1:{d}", .{port}),
            .token_endpoint = try std.mem.print(&e.token_buffer, "http://127.0.0.1:{d}/token", .{port}),
        };
        e.http = .init(testing.allocator, &e.handler, .{});
        e.serving = io.concurrent(uplink.Server.serve, .{ &e.http, io, &e.listener }) catch return error.SkipZigTest;
    }

    fn stop(e: *Endpoint, io: Io) void {
        // However the test ends, no answer is kept back from the server's end.
        e.go.set(io);
        e.http.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        e.serving.await(io) catch {};
        e.http.deinit(io);
        e.listener.deinit(io);
    }

    fn call(h: *uplink.server.Handler, io: Io, request: *uplink.server.Request, response: *uplink.server.Response) anyerror!void {
        const e: *Endpoint = @alignCast(@fieldParentPtr("handler", h));
        const body = try request.collect(testing.allocator, io, .limited(2048));
        defer testing.allocator.free(body);
        const n = e.requests.fetchAdd(1, .monotonic) + 1;
        e.asked.set(io);
        try e.go.wait(io);
        try response.header("Content-Type", "application/json");
        if (e.down) {
            response.status = .service_unavailable;
            return response.send(io, "");
        }
        var buffer: [160]u8 = undefined;
        return response.send(io, try std.mem.print(&buffer, "{{\"access_token\":\"at-{d}\",\"token_type\":\"Bearer\",\"expires_in\":{d},\"refresh_token\":\"rt-{d}\"}}", .{ n, e.expires_in, n }));
    }
};

/// What one call of `fresh` came to.
const Answer = struct {
    set: ?oauth.TokenSet = null,
    failure: ?oauth.FreshError = null,

    fn ask(a: *Answer, refresher: *oauth.Refresher, io: Io, http: *uplink.Client, server: *const oauth.metadata.AuthorizationServer) void {
        a.set = refresher.fresh(io, http, key, server, app, .{}) catch |err| {
            a.failure = err;
            return;
        };
    }

    fn deinit(a: *Answer) void {
        if (a.set) |*set| set.deinit();
    }
};

/// `Io` that says when the task it is given to first waits for another.
const Waits = struct {
    waiting: Io.Event = .unset,

    fn futexWait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        const layer = Waited.of(userdata);
        layer.state.waiting.set(layer.base);
        return layer.base.vtable.futexWait(layer.base.userdata, ptr, expected, timeout);
    }
};
const Waited = shakedown.Layer(Waits, .{ .futexWait = Waits.futexWait });

/// Keeps a set in `tokens` that expires `left` seconds from now, for
/// `client_id`.
fn keep(tokens: *oauth.TokenStore, io: Io, left: i64, client_id: ?[]const u8) !void {
    const now = @divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s);
    var set = try oauth.TokenSet.init(testing.allocator, .{ .access_token = "at-0", .refresh_token = "rt-0", .expires_at = @as(i64, @intCast(now)) + left, .client_id = client_id });
    defer set.deinit();
    try tokens.save(io, key, &set);
}

test "ten tasks on an expiring key send one refresh" {
    const gpa = testing.allocator;
    const io = testing.io;
    var e: Endpoint = undefined;
    try e.start(io);
    defer e.stop(io);
    // The renewed set is within the margin again: it is still the answer to
    // every task that waited for it.
    e.expires_in = 30;
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(gpa);
    defer memory.deinit();
    try keep(&memory.store, io, 10, "app");
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{});
    defer refresher.deinit();

    var answers: [10]Answer = @splat(.{});
    defer for (&answers) |*answer| answer.deinit();
    var layers: [9]Waited = undefined;
    var group: Io.Group = .init;
    defer group.cancel(io);
    // The first refreshes, and is not answered; each of the others waits for
    // it before the next asks: no lock is held by another task.
    group.concurrent(io, Answer.ask, .{ &answers[0], &refresher, io, &http, &e.metadata }) catch return error.SkipZigTest;
    try e.asked.wait(io);
    for (&layers, answers[1..]) |*layer, *answer| {
        layer.* = .init(io, .{});
        group.concurrent(io, Answer.ask, .{ answer, &refresher, layer.io(), &http, &e.metadata }) catch return error.SkipZigTest;
        try layer.state.waiting.wait(io);
    }
    e.go.set(io);
    try group.await(io);

    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
    for (&answers) |*answer| {
        try expect.equal(@as(?oauth.FreshError, null), answer.failure);
        try testing.expectEqualStrings("at-1", answer.set.?.access_token);
        try testing.expectEqualStrings("rt-1", answer.set.?.refresh_token.?);
        try testing.expect(answer.set.?.belongsTo("app"));
    }
}

test "a canceled refresher hands over" {
    const gpa = testing.allocator;
    const io = testing.io;
    var e: Endpoint = undefined;
    try e.start(io);
    defer e.stop(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(gpa);
    defer memory.deinit();
    try keep(&memory.store, io, 10, "app");
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{});
    defer refresher.deinit();

    var first: Answer = .{};
    defer first.deinit();
    var second: Answer = .{};
    defer second.deinit();
    var refreshing = io.concurrent(Answer.ask, .{ &first, &refresher, io, &http, &e.metadata }) catch return error.SkipZigTest;
    defer refreshing.cancel(io); // canceled below, unless the test ended before
    try e.asked.wait(io);
    var waited: Waited = .init(io, .{});
    var waiting = io.concurrent(Answer.ask, .{ &second, &refresher, waited.io(), &http, &e.metadata }) catch return error.SkipZigTest;
    defer waiting.cancel(io); // awaited below, unless the test ended before
    try waited.state.waiting.wait(io);
    refreshing.cancel(io);
    try expect.equal(@as(?oauth.FreshError, error.Canceled), first.failure);
    e.go.set(io);
    // The one that waited has no failure of the first's: it refreshes itself.
    waiting.await(io);
    try expect.equal(@as(?oauth.FreshError, null), second.failure);
    try testing.expectEqualStrings("at-2", second.set.?.access_token);
    try expect.equal(@as(u32, 2), e.requests.load(.monotonic));
    var kept = (try memory.store.load(gpa, io, key)).?;
    defer kept.deinit();
    try testing.expectEqualStrings("rt-2", kept.refresh_token.?);
}

test "a refresh that fails is the failure of every task that waited for it, and of no later one" {
    const gpa = testing.allocator;
    const io = testing.io;
    var e: Endpoint = undefined;
    try e.start(io);
    defer e.stop(io);
    e.down = true;
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(gpa);
    defer memory.deinit();
    try keep(&memory.store, io, 10, "app");
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{});
    defer refresher.deinit();

    var first: Answer = .{};
    defer first.deinit();
    var second: Answer = .{};
    defer second.deinit();
    var refreshing = io.concurrent(Answer.ask, .{ &first, &refresher, io, &http, &e.metadata }) catch return error.SkipZigTest;
    defer refreshing.cancel(io); // awaited below, unless the test ended before
    try e.asked.wait(io);
    var waited: Waited = .init(io, .{});
    var waiting = io.concurrent(Answer.ask, .{ &second, &refresher, waited.io(), &http, &e.metadata }) catch return error.SkipZigTest;
    defer waiting.cancel(io); // awaited below, unless the test ended before
    try waited.state.waiting.wait(io);
    e.go.set(io);
    refreshing.await(io);
    waiting.await(io);
    try expect.equal(@as(?oauth.FreshError, error.UnexpectedStatus), first.failure);
    try expect.equal(@as(?oauth.FreshError, error.UnexpectedStatus), second.failure);
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));

    try expect.failure(error.UnexpectedStatus, refresher.fresh(io, &http, key, &e.metadata, app, .{}));
    try expect.equal(@as(u32, 2), e.requests.load(.monotonic));
}

test "a stored set naming no client signs in" {
    const gpa = testing.allocator;
    const io = testing.io;
    var e: Endpoint = undefined;
    try e.start(io);
    defer e.stop(io);
    e.go.set(io);
    var http: uplink.Client = .init(gpa, .{});
    defer http.deinit(io);
    var memory: oauth.store.Memory = .init(gpa);
    defer memory.deinit();
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{});
    defer refresher.deinit();

    for ([_]?[]const u8{ null, "other" }) |client_id| {
        // Within the margin, and not expired: given as it is.
        try keep(&memory.store, io, 40, client_id);
        var usable = (try refresher.fresh(io, &http, key, &e.metadata, app, .{})).?;
        defer usable.deinit();
        try testing.expectEqualStrings("at-0", usable.access_token);
        try expect.failure(error.WrongClient, oauth.refresh(gpa, io, &http, &e.metadata, app, &usable, .{}));
        // Expired: a sign-in is due, and the set stays its own client's.
        try keep(&memory.store, io, 0, client_id);
        try expect.equal(@as(?oauth.TokenSet, null), try refresher.fresh(io, &http, key, &e.metadata, app, .{}));
        var kept = (try memory.store.load(gpa, io, key)).?;
        defer kept.deinit();
        try testing.expectEqualStrings("rt-0", kept.refresh_token.?);
    }
    // Its refresh token was never sent.
    try expect.equal(@as(u32, 0), e.requests.load(.monotonic));
}
