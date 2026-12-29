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
//! A set the store fails to save is kept here, for the refresh token in the
//! store is spent: the next call for the key saves it before anything else.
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

/// How `fresh` renews a set, and how long it waits for another task that does.
pub const FreshOptions = struct {
    /// Its timeout counts for a renewal where it ends before
    /// `Options.exchange` does, or where that is null.
    token: flow.TokenOptions = .{},
    /// How long this task waits for the renewal of another, which goes on
    /// without it: `TimedOut` after that. It does not end a renewal this task
    /// makes, whose answer holds the only refresh token still good.
    wait: std.Io.Timeout = .none,
    /// An access token the resource refused (RFC 6750 §3.1's
    /// `invalid_token`): a set that still has it is renewed before its time.
    /// One that has another is not, for a task that was refused the same one
    /// has renewed it already.
    refused: ?[]const u8 = null,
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
/// The renewals under way, and the sets the store did not take.
renewals: Locks.Ordered(aegis.BlockingGuarded(Renewals), 0) = .init(.init(.{})),

const Renewals = struct {
    /// By key. A key is borrowed from the task that renews it, which takes
    /// the entry out before it returns.
    under_way: std.StringHashMapUnmanaged(*Renewal) = .empty,
    /// By the entry's own key. The task whose turn it is to renew a key alone
    /// changes its entry; the others look at it under the lock.
    unsaved: std.StringHashMapUnmanaged(*Unsaved) = .empty,
};

/// Where a renewed set is until the store has it. Made before the refresh
/// token is sent, so nothing can fail between the answer and its keeping.
const Unsaved = struct {
    key: []u8,
    /// `hash` of the set whose refresh token was spent for `set`.
    spent: [32]u8 = @splat(0),
    set: ?TokenSet = null,

    /// The SHA-256 of both tokens, for a server may leave the refresh token as
    /// it was: a set renewed since then has the same one. Neither has a NUL.
    fn hash(access_token: []const u8, refresh_token: []const u8) [32]u8 {
        var h: std.crypto.hash.sha2.Sha256 = .init(.{});
        h.update(access_token);
        h.update("\x00");
        h.update(refresh_token);
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }

    /// Whether `stored` is the set this one was renewed from.
    fn replaces(u: *const Unsaved, stored: *const TokenSet) bool {
        const refresh_token = stored.refresh_token orelse return false;
        return u.set != null and std.mem.eql(u8, &u.spent, &hash(stored.access_token, refresh_token));
    }

    fn destroy(u: *Unsaved, gpa: std.mem.Allocator) void {
        if (u.set) |*set| set.deinit();
        gpa.free(u.key);
        gpa.destroy(u);
    }
};

/// One task's renewal of one key, freed by the last task that leaves it.
const Renewal = struct {
    /// Broadcast when it ends.
    over: aegis.Condition = .init(),
    /// The task that renews and those that wait for it.
    tasks: usize = 1,
    end: ?End = null,

    const End = union(enum) {
        /// What came of the refresh token is in the store: a set, or none.
        settled,
        failed: FreshError,
        /// Its task sent nothing, canceled before it did, finding the set good
        /// enough for itself or without the key it is bound to: the turn is
        /// another's.
        passed,
    };
};

/// `gpa` is shared between tasks, and every set `fresh` gives is allocated
/// with it; `tokens` outlives the refresher.
pub fn init(gpa: std.mem.Allocator, tokens: *store.TokenStore, options: Options) Refresher {
    return .{ .gpa = gpa, .tokens = tokens, .options = options };
}

/// Once no task is in `fresh`. A set the store never took is wiped: a sign-in
/// is due for its key.
pub fn deinit(r: *Refresher) void {
    const renewals = r.renewals.teardown();
    aegis.assert.invariant(renewals.under_way.count() == 0, "renewals.under_way.count() == 0");
    renewals.under_way.deinit(r.gpa);
    var unsaved = renewals.unsaved.valueIterator();
    while (unsaved.next()) |entry| entry.*.destroy(r.gpa);
    renewals.unsaved.deinit(r.gpa);
    r.* = undefined;
}

/// The tokens the store keeps under `key` for `client`, renewed at `server`
/// and saved first when the access token expires within the margin or is
/// `options.refused`. The caller's to `deinit`.
///
/// Null when a sign-in is due: none are kept, or the kept ones are spent.
/// Those refused by the server as `invalid_grant` are forgotten. Those that
/// expired with no refresh token, or as another client's or no named
/// client's, stay where they are: the sign-in saves over the first, and the
/// others are left for whoever they belong to. Until it expires, such a set
/// is given as it is, unless its access token is the refused one.
///
/// One task at a time renews a key, with the server, the client and the
/// options it was called with. The others wait for it: they take the set it
/// saved, though it be within the margin again, or its failure.
///
/// When the store fails to save a renewed set, its error is what this returns
/// and the refresher keeps the set: the next call for `key` saves it, though
/// the one in the store has not expired, and asks nothing of the server,
/// unless a sign-in or another refresher has saved over the set it was renewed
/// from. That call fails as the store does where it fails again.
///
/// After `error.Canceled` the store holds no refresh token this task sent. A
/// cancel that lands once the token is sent waits for the renewal to end,
/// and the renewed set is returned. After `error.TimedOut` the store keeps
/// the set it had, whose refresh token the server may have taken
/// (`Options.exchange`).
pub fn fresh(r: *Refresher, io: std.Io, http: *uplink.Client, key: []const u8, server: *const Server, client: Client, options: FreshOptions) FreshError!?TokenSet {
    var margin = r.options.margin;
    var refused = options.refused;
    const wait = aegis.units.clampTimeout(options.wait).toDeadline(io);
    while (true) {
        switch (try r.look(io, key, client, margin, refused)) {
            .answer => |answer| return answer,
            .due => |due| {
                // Read again by the task whose turn it is.
                var set = due;
                defer set.deinit();
                // This caller's lack, not to be shared by those who wait.
                if (set.token_type == .dpop and options.token.dpop == null) return error.DpopRequired;
            },
            .unsaved => {},
        }
        switch (try r.join(io, key, wait)) {
            .renew => |renewal| {
                const result = r.renew(io, http, key, server, client, options);
                r.finish(io, key, renewal, if (result) |given| given.end else |err| switch (err) {
                    error.Canceled, error.DpopRequired => .passed,
                    else => .{ .failed = err },
                });
                return (try result).set;
            },
            .settled => {
                margin = .zero;
                refused = null;
            },
            .passed => {},
        }
    }
}

const Look = union(enum) {
    answer: ?TokenSet,
    /// A set to renew.
    due: TokenSet,
    /// The set was renewed, and the store is still to take what came for it.
    unsaved,
};

/// What the store says: the answer already, or that a renewal is due, or a
/// save. The last goes before all else, for the refresh token in the store is
/// spent and its access token may be the refused one.
fn look(r: *Refresher, io: std.Io, key: []const u8, client: Client, margin: std.Io.Duration, refused: ?[]const u8) FreshError!Look {
    var set = (try r.tokens.load(r.gpa, io, key)) orelse return .{ .answer = null };
    errdefer set.deinit();
    if (try r.replaced(io, key, &set)) {
        set.deinit();
        return .unsaved;
    }
    const now = std.Io.Clock.real.now(io);
    const usable = if (refused) |token_refused| !std.mem.eql(u8, token_refused, set.access_token) else true;
    if (usable and !set.expiresWithin(now, margin)) return .{ .answer = set };
    if (set.belongsTo(client.id) and set.refresh_token != null) return .{ .due = set };
    // Still usable for the margin's rest; spent once past its expiry.
    if (usable and !set.expiresWithin(now, .zero)) return .{ .answer = set };
    // Not forgotten: a sign-in may have saved a new set since this one was read.
    set.deinit();
    return .{ .answer = null };
}

const Turn = union(enum) {
    /// This task renews, and calls `finish`.
    renew: *Renewal,
    /// Another did.
    settled,
    /// Another had it and sent nothing.
    passed,
};

/// Takes the turn to renew `key`, or waits for the task that has it until
/// `wait` is over.
fn join(r: *Refresher, io: std.Io, key: []const u8, wait: std.Io.Timeout) FreshError!Turn {
    var order: Locks.Context = .{};
    var guard = try r.renewals.acquireOrdered(io, &order);
    defer guard.deinit(io);
    const renewal = guard.value().under_way.get(key) orelse {
        const mine = try r.gpa.create(Renewal);
        errdefer r.gpa.destroy(mine);
        mine.* = .{};
        try guard.value().under_way.put(r.gpa, key, mine);
        return .{ .renew = mine };
    };
    renewal.tasks += 1;
    defer r.leave(renewal);
    while (renewal.end == null) guard.wait(&renewal.over, io, wait) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.WaiterLimit => return error.WaiterLimit,
        // It may have ended while this task took the lock again.
        error.Timeout => if (renewal.end == null) return error.TimedOut,
    };
    switch (renewal.end.?) {
        .settled => return .settled,
        .failed => |err| return err,
        .passed => return .passed,
    }
}

/// Ends this task's renewal of `key`, and wakes those that wait for it.
fn finish(r: *Refresher, io: std.Io, key: []const u8, renewal: *Renewal, end: Renewal.End) void {
    var order: Locks.Context = .{};
    var guard = r.renewals.acquireOrderedUncancelable(io, &order);
    defer guard.deinit(io);
    _ = guard.value().under_way.remove(key);
    renewal.end = end;
    renewal.over.broadcast(io);
    r.leave(renewal);
}

/// Under the lock: one task fewer has `renewal`.
fn leave(r: *Refresher, renewal: *Renewal) void {
    renewal.tasks -= 1;
    if (renewal.tasks == 0) r.gpa.destroy(renewal);
}

/// What the task whose turn it was has, and how its turn ended.
const Renewed = struct { set: ?TokenSet, end: Renewal.End };

/// `fresh` for the one task whose turn it is. The store is read first: the
/// task before may have renewed the set since this one read it. A set that
/// was good already is this task's answer alone: one that waits may have been
/// refused its access token.
fn renew(r: *Refresher, io: std.Io, http: *uplink.Client, key: []const u8, server: *const Server, client: Client, options: FreshOptions) FreshError!Renewed {
    while (true) {
        var set = switch (try r.look(io, key, client, r.options.margin, options.refused)) {
            .answer => |answer| return .{ .set = answer, .end = .passed },
            .due => |due| due,
            .unsaved => {
                const unsaved = (try r.unsavedOf(io, key)) orelse aegis.assert.never("the task whose turn it is alone takes an entry out");
                // Read again as any set is: it may be due itself by now.
                var saved = try r.save(io, unsaved);
                saved.deinit();
                continue;
            },
        };
        defer set.deinit();
        // A cancel the store did not meet is met here, while it costs nothing.
        try io.checkCancel();
        // Renewed from a set somebody has saved over.
        if (try r.unsavedOf(io, key)) |unsaved| r.drop(io, unsaved);
        switch (try r.spend(io, http, key, server, client, &set, options)) {
            .answer => |answer| return .{ .set = answer, .end = .settled },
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
    const unsaved = try r.reserve(io, key);
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const response = flow.refresh(r.gpa, io, http, server, client, set, bounded) catch |err| {
        r.drop(io, unsaved);
        return err;
    };
    switch (response) {
        .refused => |e| {
            r.drop(io, unsaved);
            if (e.code != .invalid_grant) return error.RefreshRefused;
            if (!try r.keeps(io, key, set.refresh_token.?)) return .superseded;
            try r.tokens.forget(io, key);
            return .{ .answer = null };
        },
        .tokens => |renewed| {
            r.hold(io, unsaved, set, renewed);
            return .{ .answer = try r.save(io, unsaved) };
        },
    }
}

/// Whether a set renewed from `stored`, the store's under `key`, is still to
/// be saved.
fn replaced(r: *Refresher, io: std.Io, key: []const u8, stored: *const TokenSet) std.Io.Cancelable!bool {
    var order: Locks.Context = .{};
    var guard = try r.renewals.acquireOrdered(io, &order);
    defer guard.deinit(io);
    const unsaved = guard.value().unsaved.get(key) orelse return false;
    return unsaved.replaces(stored);
}

/// Has the entry keep `renewed`, which came for `spent`, until it is saved.
fn hold(r: *Refresher, io: std.Io, unsaved: *Unsaved, spent: *const TokenSet, renewed: TokenSet) void {
    var order: Locks.Context = .{};
    var guard = r.renewals.acquireOrderedUncancelable(io, &order);
    defer guard.deinit(io);
    unsaved.spent = Unsaved.hash(spent.access_token, spent.refresh_token.?);
    unsaved.set = renewed;
}

/// The set the store did not take for `key`, if there is one.
fn unsavedOf(r: *Refresher, io: std.Io, key: []const u8) std.Io.Cancelable!?*Unsaved {
    var order: Locks.Context = .{};
    var guard = try r.renewals.acquireOrdered(io, &order);
    defer guard.deinit(io);
    return guard.value().unsaved.get(key);
}

/// An entry for the set a renewal of `key` is about to bring. There is none
/// yet: the task whose turn it is has saved or dropped the one before.
fn reserve(r: *Refresher, io: std.Io, key: []const u8) (std.Io.Cancelable || std.mem.Allocator.Error)!*Unsaved {
    const mine = blk: {
        const own_key = try r.gpa.dupe(u8, key);
        errdefer r.gpa.free(own_key);
        const entry = try r.gpa.create(Unsaved);
        entry.* = .{ .key = own_key };
        break :blk entry;
    };
    errdefer mine.destroy(r.gpa);
    var order: Locks.Context = .{};
    var guard = try r.renewals.acquireOrdered(io, &order);
    defer guard.deinit(io);
    try guard.value().unsaved.put(r.gpa, mine.key, mine);
    return mine;
}

/// Saves the entry's set, which is the caller's then; the entry keeps it when
/// the store fails.
fn save(r: *Refresher, io: std.Io, unsaved: *Unsaved) store.SaveError!TokenSet {
    try r.tokens.save(io, unsaved.key, &unsaved.set.?);
    r.takeOut(io, unsaved);
    const saved = unsaved.set.?;
    unsaved.set = null;
    unsaved.destroy(r.gpa);
    return saved;
}

/// Takes the entry out and frees it, with the set it still has.
fn drop(r: *Refresher, io: std.Io, unsaved: *Unsaved) void {
    r.takeOut(io, unsaved);
    unsaved.destroy(r.gpa);
}

/// Takes the entry out: no other task looks at it from here on.
fn takeOut(r: *Refresher, io: std.Io, unsaved: *const Unsaved) void {
    var order: Locks.Context = .{};
    var guard = r.renewals.acquireOrderedUncancelable(io, &order);
    defer guard.deinit(io);
    _ = guard.value().unsaved.remove(unsaved.key);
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
