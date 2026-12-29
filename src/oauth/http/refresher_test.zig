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
    /// What it is called with.
    options: oauth.FreshOptions = .{},
    set: ?oauth.TokenSet = null,
    failure: ?oauth.FreshError = null,

    fn ask(a: *Answer, refresher: *oauth.Refresher, io: Io, http: *uplink.Client, server: *const oauth.metadata.AuthorizationServer) void {
        a.set = refresher.fresh(io, http, key, server, app, a.options) catch |err| {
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

/// Cancels a task from one of its own, which waits as long as the cancel does.
const Cancel = struct {
    over: Io.Event = .unset,

    fn run(c: *Cancel, io: Io, task: *Io.Future(void)) void {
        task.cancel(io);
        c.over.set(io);
    }

    /// Fails if the canceled task has ended: a cancel it met ends it well
    /// within this.
    fn expectWaiting(c: *Cancel, io: Io) !void {
        try expect.failure(error.Timeout, c.over.waitTimeout(io, .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } }));
    }
};

/// A store no cancel ends a read of: the second one, which a task makes with
/// the turn to renew, lasts until that task is canceled, and leaves the
/// cancel to be met after it.
const Unhurried = struct {
    store: oauth.TokenStore = .{ .loadFn = load, .saveFn = save, .forgetFn = forget },
    memory: *oauth.store.Memory,
    reads: std.atomic.Value(u32) = .init(0),
    /// Set when the second read has begun.
    reading: Io.Event = .unset,

    fn load(s: *oauth.TokenStore, gpa: std.mem.Allocator, io: Io, under: []const u8) oauth.store.LoadError!?oauth.TokenSet {
        const u: *Unhurried = @fieldParentPtr("store", s);
        const set = try u.memory.store.load(gpa, io, under);
        if (u.reads.fetchAdd(1, .monotonic) == 1) {
            u.reading.set(io);
            var never: Io.Event = .unset;
            never.wait(io) catch io.recancel();
        }
        return set;
    }

    fn save(s: *oauth.TokenStore, io: Io, under: []const u8, set: *const oauth.TokenSet) oauth.store.SaveError!void {
        const u: *Unhurried = @fieldParentPtr("store", s);
        return u.memory.store.save(io, under, set);
    }

    fn forget(s: *oauth.TokenStore, io: Io, under: []const u8) Io.Cancelable!void {
        const u: *Unhurried = @fieldParentPtr("store", s);
        return u.memory.store.forget(io, under);
    }
};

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

test "a cancel while the server answers waits until the new set is kept" {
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
    var cancel: Cancel = .{};
    var canceling: ?Io.Future(void) = null;
    defer if (canceling) |*task| task.await(io);
    defer e.go.set(io); // before the waits for both, however the test ends
    try e.asked.wait(io);
    var waited: Waited = .init(io, .{});
    var waiting = io.concurrent(Answer.ask, .{ &second, &refresher, waited.io(), &http, &e.metadata }) catch return error.SkipZigTest;
    defer waiting.cancel(io); // awaited below, unless the test ended before
    try waited.state.waiting.wait(io);
    canceling = io.concurrent(Cancel.run, .{ &cancel, io, &refreshing }) catch return error.SkipZigTest;
    try cancel.expectWaiting(io);
    e.go.set(io);
    canceling.?.await(io);
    waiting.await(io);
    // The canceled task has the set, and so has the one that waited for it.
    for ([_]*const Answer{ &first, &second }) |answer| {
        try expect.equal(@as(?oauth.FreshError, null), answer.failure);
        try testing.expectEqualStrings("at-1", answer.set.?.access_token);
    }
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
    var kept = (try memory.store.load(gpa, io, key)).?;
    defer kept.deinit();
    try testing.expectEqualStrings("rt-1", kept.refresh_token.?);
}

test "a refresher canceled before its request sends none, and hands over" {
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
    try keep(&memory.store, io, 10, "app");
    var unhurried: Unhurried = .{ .memory = &memory };
    var refresher: oauth.Refresher = .init(gpa, &unhurried.store, .{});
    defer refresher.deinit();

    var first: Answer = .{};
    defer first.deinit();
    var second: Answer = .{};
    defer second.deinit();
    var refreshing = io.concurrent(Answer.ask, .{ &first, &refresher, io, &http, &e.metadata }) catch return error.SkipZigTest;
    defer refreshing.cancel(io); // canceled below, unless the test ended before
    try unhurried.reading.wait(io);
    var waited: Waited = .init(io, .{});
    var waiting = io.concurrent(Answer.ask, .{ &second, &refresher, waited.io(), &http, &e.metadata }) catch return error.SkipZigTest;
    defer waiting.cancel(io); // awaited below, unless the test ended before
    try waited.state.waiting.wait(io);
    refreshing.cancel(io);
    try expect.equal(@as(?oauth.FreshError, error.Canceled), first.failure);
    // The one that waited has no failure of the first's: it refreshes itself,
    // with the one request the server gets.
    waiting.await(io);
    try expect.equal(@as(?oauth.FreshError, null), second.failure);
    try testing.expectEqualStrings("at-1", second.set.?.access_token);
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
    var kept = (try memory.store.load(gpa, io, key)).?;
    defer kept.deinit();
    try testing.expectEqualStrings("rt-1", kept.refresh_token.?);
}

test "a server that never answers costs one exchange, or the caller's shorter timeout, a cancel pending or not" {
    const gpa = testing.allocator;
    const io = testing.io;
    // In seconds: what the caller asks, and when the renewal ends.
    const cases = [_]struct { exchange: ?i64 = 20, asked: ?i64, canceled: bool, ends: i64 }{
        .{ .asked = null, .canceled = false, .ends = 20 },
        .{ .asked = null, .canceled = true, .ends = 20 },
        .{ .asked = 5, .canceled = true, .ends = 5 },
        .{ .asked = 60, .canceled = false, .ends = 20 },
        // With no limit of the refresher's own, the caller's stands alone.
        .{ .exchange = null, .asked = 60, .canceled = true, .ends = 60 },
    };
    for (cases) |case| {
        var e: Endpoint = undefined;
        try e.start(io);
        defer e.stop(io);
        // The refresher's time, which only this test moves.
        var clock: shakedown.Clock = .init(io, .{});
        const timed = clock.io();
        var http: uplink.Client = .init(gpa, .{});
        defer http.deinit(timed);
        var memory: oauth.store.Memory = .init(gpa);
        defer memory.deinit();
        try keep(&memory.store, timed, 10, "app");
        var refresher: oauth.Refresher = .init(gpa, &memory.store, .{ .exchange = if (case.exchange) |seconds| .fromSeconds(seconds) else null });
        defer refresher.deinit();

        var answer: Answer = .{};
        if (case.asked) |asked| answer.options.token.fetch.timeout = .{ .duration = .{ .raw = .fromSeconds(asked), .clock = .awake } };
        defer answer.deinit();
        var refreshing = io.concurrent(Answer.ask, .{ &answer, &refresher, timed, &http, &e.metadata }) catch return error.SkipZigTest;
        defer refreshing.cancel(io); // ended below, unless the test ended before
        var cancel: Cancel = .{};
        var canceling: ?Io.Future(void) = null;
        defer if (canceling) |*task| task.await(io);
        defer e.go.set(io); // before the waits for both, however the test ends
        try e.asked.wait(io);
        if (case.canceled) {
            canceling = io.concurrent(Cancel.run, .{ &cancel, io, &refreshing }) catch return error.SkipZigTest;
            try cancel.expectWaiting(io);
        }
        // A second short of its end the renewal still waits, with a timer set.
        clock.advance(.fromSeconds(case.ends - 1));
        try clock.awaitArmed(1, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
        clock.advance(.fromSeconds(1));
        if (canceling) |*task| task.await(io) else refreshing.await(io);

        try expect.equal(@as(?oauth.FreshError, error.TimedOut), answer.failure);
        try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
        var kept = (try memory.store.load(gpa, io, key)).?;
        defer kept.deinit();
        try testing.expectEqualStrings("rt-0", kept.refresh_token.?);
    }
}

test "a negative exchange is zero: a renewal sends nothing" {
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
    try keep(&memory.store, io, 10, "app");
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{ .exchange = .fromSeconds(-1) });
    defer refresher.deinit();
    try expect.failure(error.TimedOut, refresher.fresh(io, &http, key, &e.metadata, app, .{}));
    try expect.equal(@as(u32, 0), e.requests.load(.monotonic));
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

test "a task waits for another's renewal as long as it said, and the renewal goes on" {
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
    var second: Answer = .{ .options = .{ .wait = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } } } };
    defer second.deinit();
    var refreshing = io.concurrent(Answer.ask, .{ &first, &refresher, io, &http, &e.metadata }) catch return error.SkipZigTest;
    defer refreshing.cancel(io); // awaited below, unless the test ended before
    try e.asked.wait(io);
    // The second task's time, which only this test moves. It begins at the
    // server's: the set is about to expire for both tasks.
    var clock: shakedown.Clock = .init(io, .{ .real = Io.Clock.real.now(io) });
    var waiting = io.concurrent(Answer.ask, .{ &second, &refresher, clock.io(), &http, &e.metadata }) catch return error.SkipZigTest;
    defer waiting.cancel(io); // awaited below, unless the test ended before
    try clock.awaitArmed(1, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
    clock.advance(.fromSeconds(5));
    waiting.await(io);
    try expect.equal(@as(?oauth.FreshError, error.TimedOut), second.failure);
    e.go.set(io);
    refreshing.await(io);
    try expect.equal(@as(?oauth.FreshError, null), first.failure);
    try testing.expectEqualStrings("at-1", first.set.?.access_token);
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
}

/// A store whose second read, the one a task makes with the turn to renew,
/// is held back until `go`.
const Held = struct {
    store: oauth.TokenStore = .{ .loadFn = load, .saveFn = save, .forgetFn = forget },
    memory: *oauth.store.Memory,
    reads: std.atomic.Value(u32) = .init(0),
    /// Set when the second read has begun.
    reading: Io.Event = .unset,
    go: Io.Event = .unset,

    fn load(s: *oauth.TokenStore, gpa: std.mem.Allocator, io: Io, under: []const u8) oauth.store.LoadError!?oauth.TokenSet {
        const h: *Held = @fieldParentPtr("store", s);
        if (h.reads.fetchAdd(1, .monotonic) == 1) {
            h.reading.set(io);
            try h.go.wait(io);
        }
        return h.memory.store.load(gpa, io, under);
    }

    fn save(s: *oauth.TokenStore, io: Io, under: []const u8, set: *const oauth.TokenSet) oauth.store.SaveError!void {
        const h: *Held = @fieldParentPtr("store", s);
        return h.memory.store.save(io, under, set);
    }

    fn forget(s: *oauth.TokenStore, io: Io, under: []const u8) Io.Cancelable!void {
        const h: *Held = @fieldParentPtr("store", s);
        return h.memory.store.forget(io, under);
    }
};

test "a task refused a token renews it, though the one it waited for found the same token good" {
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
    try keep(&memory.store, io, 10, "app");
    var held: Held = .{ .memory = &memory };
    var refresher: oauth.Refresher = .init(gpa, &held.store, .{});
    defer refresher.deinit();

    var first: Answer = .{};
    defer first.deinit();
    var second: Answer = .{ .options = .{ .refused = "at-0" } };
    defer second.deinit();
    var refreshing = io.concurrent(Answer.ask, .{ &first, &refresher, io, &http, &e.metadata }) catch return error.SkipZigTest;
    defer refreshing.cancel(io); // awaited below, unless the test ended before
    try held.reading.wait(io);
    // The same token, now good for an hour: the first task has nothing to do.
    try keep(&memory.store, io, 3600, "app");
    var waited: Waited = .init(io, .{});
    var waiting = io.concurrent(Answer.ask, .{ &second, &refresher, waited.io(), &http, &e.metadata }) catch return error.SkipZigTest;
    defer waiting.cancel(io); // awaited below, unless the test ended before
    try waited.state.waiting.wait(io);
    held.go.set(io);
    refreshing.await(io);
    waiting.await(io);
    for ([_]*const Answer{ &first, &second }, [_][]const u8{ "at-0", "at-1" }) |answer, given| {
        try expect.equal(@as(?oauth.FreshError, null), answer.failure);
        try testing.expectEqualStrings(given, answer.set.?.access_token);
    }
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
}

test "a refused access token is renewed before its time, and once however many name it" {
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
    try keep(&memory.store, io, 3600, "app");
    var refresher: oauth.Refresher = .init(gpa, &memory.store, .{});
    defer refresher.deinit();
    for (0..3) |_| {
        var set = (try refresher.fresh(io, &http, key, &e.metadata, app, .{ .refused = "at-0" })).?;
        defer set.deinit();
        try testing.expectEqualStrings("at-1", set.access_token);
    }
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
    // One that cannot be renewed is no token at all, though it has not expired.
    try keep(&memory.store, io, 3600, "other");
    try expect.equal(@as(?oauth.TokenSet, null), try refresher.fresh(io, &http, key, &e.metadata, app, .{ .refused = "at-0" }));
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));
}

/// A store that fails to save for as long as it is full.
const Full = struct {
    store: oauth.TokenStore = .{ .loadFn = load, .saveFn = save, .forgetFn = forget },
    memory: *oauth.store.Memory,
    full: bool = true,

    fn load(s: *oauth.TokenStore, gpa: std.mem.Allocator, io: Io, under: []const u8) oauth.store.LoadError!?oauth.TokenSet {
        const f: *Full = @fieldParentPtr("store", s);
        return f.memory.store.load(gpa, io, under);
    }

    fn save(s: *oauth.TokenStore, io: Io, under: []const u8, set: *const oauth.TokenSet) oauth.store.SaveError!void {
        const f: *Full = @fieldParentPtr("store", s);
        if (f.full) return error.Unavailable;
        return f.memory.store.save(io, under, set);
    }

    fn forget(s: *oauth.TokenStore, io: Io, under: []const u8) Io.Cancelable!void {
        const f: *Full = @fieldParentPtr("store", s);
        return f.memory.store.forget(io, under);
    }
};

test "a renewed set the store did not take is saved by the next call, though the stored one has not expired" {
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
    try keep(&memory.store, io, 3600, "app");
    var full: Full = .{ .memory = &memory };
    var refresher: oauth.Refresher = .init(gpa, &full.store, .{});
    defer refresher.deinit();

    try expect.failure(error.Unavailable, refresher.fresh(io, &http, key, &e.metadata, app, .{ .refused = "at-0" }));
    // A call that names no refused token is told of the store too, and the
    // server is not asked again.
    try expect.failure(error.Unavailable, refresher.fresh(io, &http, key, &e.metadata, app, .{}));
    full.full = false;
    {
        var set = (try refresher.fresh(io, &http, key, &e.metadata, app, .{})).?;
        defer set.deinit();
        try testing.expectEqualStrings("at-1", set.access_token);
        var kept = (try memory.store.load(gpa, io, key)).?;
        defer kept.deinit();
        try testing.expectEqualStrings("rt-1", kept.refresh_token.?);
    }
    try expect.equal(@as(u32, 1), e.requests.load(.monotonic));

    // One saved over the set it came from is the one to use, though the server
    // left the refresh token as it was.
    try keep(&memory.store, io, 3600, "app");
    full.full = true;
    try expect.failure(error.Unavailable, refresher.fresh(io, &http, key, &e.metadata, app, .{ .refused = "at-0" }));
    full.full = false;
    {
        const now = @divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s);
        var other = try oauth.TokenSet.init(gpa, .{ .access_token = "at-other", .refresh_token = "rt-0", .expires_at = @as(i64, @intCast(now)) + 3600, .client_id = "app" });
        defer other.deinit();
        try memory.store.save(io, key, &other);
        var set = (try refresher.fresh(io, &http, key, &e.metadata, app, .{})).?;
        defer set.deinit();
        try testing.expectEqualStrings("at-other", set.access_token);
    }
    try expect.equal(@as(u32, 2), e.requests.load(.monotonic));
}
