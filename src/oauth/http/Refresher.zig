//! Keeps the tokens of a store fresh for any number of tasks: an access token
//! about to expire is renewed by one task per key, while the others that ask
//! for it wait and take what that task saved, or its failure. Tasks that ask
//! at once send a refresh token once, as a server that ends the grant when
//! one comes twice needs, and a server that does not answer costs them one
//! `Options.exchange`.
//!
//! A cancel ends a task at once until it sends the refresh token: its turn
//! passes to one that waits, and nothing was spent. From there until the
//! answer is in the store the cancel waits, `Options.exchange` and the
//! store's own time at most (the server's own where `exchange` is null), for
//! the answer holds the only refresh token that is still good. The task then
//! has its set, and meets the cancel at its next cancelation point.
//!
//! A store shared with other refreshers, in this process or another, is
//! read again when the server refuses a refresh token: what another saved
//! meanwhile is the set to use.
const std = @import("std");
const aegis = @import("aegis");
const uplink = @import("uplink");
const metadata = @import("../metadata.zig");
const client_auth = @import("../client_auth.zig");
const token = @import("../token.zig");
const store = @import("../store.zig");
const flow = @import("flow.zig");

/// The lock order, of one lock: the renewals under way.
const Locks = aegis.Order(&.{.{ .name = "renewals" }});

const Server = metadata.AuthorizationServer;
const Client = client_auth.Client;
const TokenSet = token.TokenSet;
const Refresher = @This();

pub const Options = struct {
    /// Renew when the access token expires within this: longer than a request
    /// in flight, so a token given out does not expire on its way. A part of
    /// a second counts as a whole one.
    margin: std.Io.Duration = .fromSeconds(60),
    /// How long one renewal may take from its request to its answer, and so
    /// how long a cancel waits for it, beside the store's own time. A
    /// negative one is zero. `FreshOptions.token`'s timeout ends a renewal
    /// sooner, never later.
    ///
    /// A renewal ended so is `TimedOut`, and the store keeps what it had.
    /// Nobody knows then whether the server took the refresh token: the next
    /// call sends it again, and a server that did take it may end the grant.
    ///
    /// Null is no limit of its own: `FreshOptions.token`'s timeout alone ends
    /// a renewal. It is for an `Io` with no task to spare, which cannot open
    /// a connection under a timeout: a renewal that has one and needs a new
    /// connection is refused with `ConcurrencyUnavailable`, nothing sent.
    /// With no timeout in either place a cancel waits for as long as the
    /// server takes, and so do the tasks that wait for the renewal.
    ///
    /// A name looked up by a libc that cannot be interrupted
    /// (`std.Io.Threaded` on macOS) is waited for past the limit, with
    /// nothing sent.
    exchange: ?std.Io.Duration = .fromSeconds(30),
};

/// How `fresh` renews a set, and who keeps the new tokens when the store
/// cannot.
pub const FreshOptions = struct {
    /// Its timeout counts for a renewal where it ends before
    /// `Options.exchange` does, or where that is null.
    token: flow.TokenOptions = .{},
    /// Given the renewed tokens, the caller's to save again and to free,
    /// when the store fails to save them (`fresh` returns the store's error);
    /// left as it is otherwise, and for a task that waited for another's
    /// renewal. The server has most often retired the refresh token still in
    /// the store, so with null here a failed save costs a sign-in.
    unsaved: ?*?TokenSet = null,
};

/// What `fresh` can fail with: the renewal's errors, whichever task made it,
/// and the store's.
pub const FreshError = flow.RefreshError || store.LoadError || store.SaveError || error{
    /// The refresh was refused for a reason other than the grant's end
    /// (`invalid_grant`): the server's error, not this client's tokens.
    RefreshRefused,
    /// Too many tasks wait for this key's renewal already.
    WaiterLimit,
};

gpa: std.mem.Allocator,
tokens: *store.TokenStore,
options: Options,
/// The renewals under way, by key. A key is borrowed from the task that
/// renews it, which takes the entry out before it returns.
renewals: Locks.Ordered(aegis.BlockingGuarded(Renewals), 0) = .init(.init(.empty)),

const Renewals = std.StringHashMapUnmanaged(*Renewal);

/// One task's renewal of one key, freed by the last task that leaves it.
const Renewal = struct {
    /// Broadcast when it ends.
    over: aegis.Condition = .init(),
    /// The task that renews and those that wait for it.
    tasks: usize = 1,
    end: ?End = null,

    const End = union(enum) {
        /// The answer is in the store: a set, or none.
        settled,
        failed: FreshError,
        /// Its task was canceled before it sent the refresh token: the turn
        /// is another's.
        canceled,
    };
};

/// `gpa` is shared between tasks, and every set `fresh` gives is allocated
/// with it; `tokens` outlives the refresher.
pub fn init(gpa: std.mem.Allocator, tokens: *store.TokenStore, options: Options) Refresher {
    return .{ .gpa = gpa, .tokens = tokens, .options = options };
}

/// Once no task is in `fresh`.
pub fn deinit(r: *Refresher) void {
    const renewals = r.renewals.teardown();
    aegis.assert.invariant(renewals.count() == 0, "renewals.count() == 0");
    renewals.deinit(r.gpa);
    r.* = undefined;
}

/// The tokens the store keeps under `key` for `client`, renewed at `server`
/// and saved first when the access token expires within the margin. The
/// caller's to `deinit`.
///
/// Null when a sign-in is due: none are kept, or the kept ones are spent.
/// Those refused by the server as `invalid_grant` are forgotten. Those that
/// expired with no refresh token, or as another client's or no named
/// client's, stay where they are: the sign-in saves over the first, and the
/// others are left for whoever they belong to. Until it expires, such a set
/// is given as it is.
///
/// One task at a time renews a key, with the server, the client and the
/// options it was called with. The others wait for it: they take the set it
/// saved, though it be within the margin again, or its failure.
///
/// After `error.Canceled` the store holds no refresh token this task sent. A
/// cancel that lands once the token is sent waits for the renewal to end,
/// and the renewed set is returned. After `error.TimedOut` the store keeps
/// the set it had, whose refresh token the server may have taken
/// (`Options.exchange`).
pub fn fresh(r: *Refresher, io: std.Io, http: *uplink.Client, key: []const u8, server: *const Server, client: Client, options: FreshOptions) FreshError!?TokenSet {
    var margin = r.options.margin;
    while (true) {
        switch (try r.look(io, key, client, margin)) {
            .answer => |answer| return answer,
            .due => |due| {
                // Read again by the task whose turn it is.
                var set = due;
                defer set.deinit();
                // This caller's lack, not to be shared by those who wait.
                if (set.token_type == .dpop and options.token.dpop == null) return error.DpopRequired;
            },
        }
        switch (try r.join(io, key)) {
            .renew => |renewal| {
                const result = r.renew(io, http, key, server, client, options);
                r.finish(io, key, renewal, if (result) |_| .settled else |err| switch (err) {
                    error.Canceled => .canceled,
                    else => .{ .failed = err },
                });
                return result;
            },
            .settled => margin = .zero,
            .canceled => {},
        }
    }
}

const Look = union(enum) {
    answer: ?TokenSet,
    /// A set to renew.
    due: TokenSet,
};

/// What the store says: the answer already, or that a renewal is due.
fn look(r: *Refresher, io: std.Io, key: []const u8, client: Client, margin: std.Io.Duration) FreshError!Look {
    var set = (try r.tokens.load(r.gpa, io, key)) orelse return .{ .answer = null };
    errdefer set.deinit();
    const now = std.Io.Clock.real.now(io);
    if (!set.expiresWithin(now, margin)) return .{ .answer = set };
    if (set.belongsTo(client.id) and set.refresh_token != null) return .{ .due = set };
    // Still usable for the margin's rest; spent once past its expiry.
    if (!set.expiresWithin(now, .zero)) return .{ .answer = set };
    // Not forgotten: a sign-in may have saved a new set since this one was read.
    set.deinit();
    return .{ .answer = null };
}

const Turn = union(enum) {
    /// This task renews, and calls `finish`.
    renew: *Renewal,
    /// Another did.
    settled,
    /// Another began to and was canceled before it sent the refresh token.
    canceled,
};

/// Takes the turn to renew `key`, or waits for the task that has it.
fn join(r: *Refresher, io: std.Io, key: []const u8) FreshError!Turn {
    var order: Locks.Context = .{};
    var guard = try r.renewals.acquireOrdered(io, &order);
    defer guard.deinit(io);
    const renewal = guard.value().get(key) orelse {
        const mine = try r.gpa.create(Renewal);
        errdefer r.gpa.destroy(mine);
        mine.* = .{};
        try guard.value().put(r.gpa, key, mine);
        return .{ .renew = mine };
    };
    renewal.tasks += 1;
    defer r.leave(renewal);
    while (renewal.end == null) guard.wait(&renewal.over, io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.WaiterLimit => return error.WaiterLimit,
        error.Timeout => unreachable, // unreachable: the wait has no timeout
    };
    switch (renewal.end.?) {
        .settled => return .settled,
        .failed => |err| return err,
        .canceled => return .canceled,
    }
}

/// Ends this task's renewal of `key`, and wakes those that wait for it.
fn finish(r: *Refresher, io: std.Io, key: []const u8, renewal: *Renewal, end: Renewal.End) void {
    var order: Locks.Context = .{};
    var guard = r.renewals.acquireOrderedUncancelable(io, &order);
    defer guard.deinit(io);
    _ = guard.value().remove(key);
    renewal.end = end;
    renewal.over.broadcast(io);
    r.leave(renewal);
}

/// Under the lock: one task fewer has `renewal`.
fn leave(r: *Refresher, renewal: *Renewal) void {
    renewal.tasks -= 1;
    if (renewal.tasks == 0) r.gpa.destroy(renewal);
}

/// `fresh` for the one task whose turn it is. The store is read first: the
/// task before may have renewed the set since this one read it.
fn renew(r: *Refresher, io: std.Io, http: *uplink.Client, key: []const u8, server: *const Server, client: Client, options: FreshOptions) FreshError!?TokenSet {
    while (true) {
        var set = switch (try r.look(io, key, client, r.options.margin)) {
            .answer => |answer| return answer,
            .due => |due| due,
        };
        defer set.deinit();
        // A cancel the store did not meet is met here, while it costs nothing.
        try io.checkCancel();
        switch (try r.spend(io, http, key, server, client, &set, options)) {
            .answer => |answer| return answer,
            .superseded => {},
        }
    }
}

const Spent = union(enum) {
    /// The renewed set, saved; null when the grant is over, and forgotten.
    answer: ?TokenSet,
    /// Refused, for another refresher spent the token since it was read: what
    /// that one saved is the set to use, or to renew in its turn.
    superseded,
};

/// Sends `set`'s refresh token and keeps what the server answers. A refresh
/// token sent is spent, and the answer alone holds the next one: no cancel
/// comes between the two, and the exchange's deadline, where it has one,
/// bounds the wait.
fn spend(r: *Refresher, io: std.Io, http: *uplink.Client, key: []const u8, server: *const Server, client: Client, set: *const TokenSet, options: FreshOptions) FreshError!Spent {
    var bounded = options.token;
    bounded.fetch.timeout = r.deadline(io, options.token.fetch.timeout);
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    switch (try flow.refresh(r.gpa, io, http, server, client, set, bounded)) {
        .refused => |e| {
            if (e.code != .invalid_grant) return error.RefreshRefused;
            if (!try r.keeps(io, key, set.refresh_token.?)) return .superseded;
            try r.tokens.forget(io, key);
            return .{ .answer = null };
        },
        .tokens => |renewed| {
            var kept = renewed;
            r.tokens.save(io, key, &kept) catch |err| {
                if (options.unsaved) |unsaved| unsaved.* = kept else kept.deinit();
                return err;
            };
            return .{ .answer = kept };
        },
    }
}

/// When a renewal that begins now is given up: `Options.exchange` from now,
/// or where `asked`, the caller's timeout, ends if that is earlier or the
/// only one; never with neither. A moment and not a span, for a request sent
/// again with a DPoP nonce shares it.
fn deadline(r: *const Refresher, io: std.Io, asked: std.Io.Timeout) std.Io.Timeout {
    const callers = aegis.units.clampTimeout(asked).toDeadline(io);
    const exchange = r.options.exchange orelse return callers;
    const own: std.Io.Clock.Timestamp = .fromNow(io, .{ .raw = aegis.units.clampSpan(exchange), .clock = .awake });
    const end = callers.toTimestamp(io) orelse return .{ .deadline = own };
    const sooner = end.toClock(io, .awake);
    return .{ .deadline = if (sooner.compare(.lt, own)) sooner else own };
}

/// Whether the store still holds `refresh_token` under `key`.
fn keeps(r: *Refresher, io: std.Io, key: []const u8, refresh_token: []const u8) store.LoadError!bool {
    var stored = (try r.tokens.load(r.gpa, io, key)) orelse return false;
    defer stored.deinit();
    return std.mem.eql(u8, stored.refresh_token orelse return false, refresh_token);
}
