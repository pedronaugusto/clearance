//! A JWK set kept from a `jwks_uri`: fetched when first asked for, kept for
//! as long as its answer's caching allows (clamped to a range), fetched again
//! when a token names a key it lacks, at most once per cooldown, and by one
//! task at a time. While it fetches, the old set serves every other asking
//! for a grace past its expiry; one with no set to use, or with a key the
//! set lacks, waits for that fetch. A failed fetch keeps the old set for the
//! same grace, so a key server that fails costs no tokens while it lasts,
//! and a flood of unknown `kid`s costs one fetch per cooldown.
//!
//! The keys are handed out as a `Lease` on the set as it was: a fetch
//! replaces the set, and the old one is freed when its last lease is
//! released, never under a verification that holds it.
const std = @import("std");
const aegis = @import("aegis");

/// The lock order, of one lock: the key set fetched and its refresh.
const Locks = aegis.Order(&.{.{ .name = "keys" }});
const uplink = @import("uplink");
const clearance = @import("clearance");
const fetch = @import("fetch.zig");

const jwk = clearance.jwk;
const jwt = clearance.jwt;
const time = clearance.time;
const Key = clearance.Key;
const RemoteKeySet = @This();

/// Spans are counted in whole seconds: a part of one is dropped from a
/// lifetime, and is one more in `cooldown`.
pub const Options = struct {
    /// How the set is read: `secrets` is always off, a published set holds
    /// public keys.
    keys: jwk.Options = .{},
    /// The lifetime when the answer says none.
    lifetime: std.Io.Duration = .fromSeconds(60 * 60),
    /// What the answer's lifetime is clamped to: a set is kept at least
    /// `min_lifetime` (a `no-store` key server is not asked per token) and at
    /// most `max_lifetime` (a rotation is seen within it), which holds where
    /// the two cross.
    min_lifetime: std.Io.Duration = .fromSeconds(5 * 60),
    max_lifetime: std.Io.Duration = .fromSeconds(24 * 60 * 60),
    /// The least time between two fetches: what an unknown `kid`, or a
    /// failing key server, costs at most.
    cooldown: std.Io.Duration = .fromSeconds(60),
    /// How long past its expiry a set is still used while it is fetched
    /// again and while fetches fail (.NET's last known good). Zero refuses
    /// every token once the set has expired and its key server does not
    /// answer.
    stale_if_error: std.Io.Duration = .fromSeconds(60 * 60),
    /// A fetch is done within ten seconds, or it has failed. An `Io` with no
    /// task to spare cannot open a connection under a timeout: there a fetch
    /// that needs one is refused with `ConcurrencyUnavailable`, before it
    /// runs. On such an `Io` write
    /// `.fetch = .{}`, and the task that fetches waits for as long as the key
    /// server takes, with every task that waits for that fetch: one with no
    /// set to use, or with a key the set lacks.
    fetch: fetch.Options = .{ .timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } } },
};

pub const FetchError = fetch.Error || jwk.ParseError || error{
    /// The key server answered with a status other than a success.
    UnexpectedStatus,
};

pub const LeaseError = FetchError || error{
    /// No set is held and the last fetch failed less than a cooldown ago.
    Unavailable,
};

/// A set as it was fetched, shared by its leases.
pub const Snapshot = struct {
    gpa: std.mem.Allocator,
    set: jwk.KeySet,
    /// One for the key set holding it as its current one, one per lease.
    refs: aegis.Atomic(Refs),
    /// When it is to be fetched again.
    fresh_until: time.Uptime,
    /// When it is used no more, fetched or not.
    usable_until: time.Uptime,

    const Refs = aegis.units.Count(Snapshot, u32);

    fn unref(s: *Snapshot) void {
        if (!s.refs.fetchSubWrapping(.fromRaw(1), .acq_rel).eql(.fromRaw(1))) return;
        const gpa = s.gpa;
        s.set.deinit();
        gpa.destroy(s);
    }
};

/// The keys of a set, held until `release`.
pub const Lease = struct {
    keys: []const Key,
    snapshot: *Snapshot,

    pub fn release(l: *Lease) void {
        l.snapshot.unref();
        l.* = undefined;
    }
};

gpa: std.mem.Allocator,
/// Owned.
uri: []const u8,
options: Options,
/// The set held and how its fetches went.
state: Locks.Ordered(aegis.BlockingGuarded(State), 0) = .init(.init(.{})),
/// Broadcast when a fetch ends.
fetched: aegis.Condition = .init(),

const State = struct {
    /// The set held, one ref of it ours.
    current: ?*Snapshot = null,
    /// A task is fetching.
    fetching: bool = false,
    /// When the last fetch began.
    last_attempt: ?time.Uptime = null,
    /// Why the last fetch failed, null after a success.
    last_error: ?FetchError = null,
    /// Fetches that ended with an outcome, a set or a failure, counted. A fetch
    /// whose task was canceled says nothing of the key server and is not one:
    /// a task that waited on it sees this unchanged, and fetches or waits again.
    outcomes: u64 = 0,
};

/// A key set for `uri`, an HTTPS URL (or HTTP to loopback, or to
/// an origin of `Options.fetch.plain_http`), fetched when
/// first asked for. `gpa` must be safe to share between the tasks that
/// lease from it.
pub fn init(gpa: std.mem.Allocator, uri: []const u8, options: Options) error{ OutOfMemory, InvalidEndpoint }!RemoteKeySet {
    _ = options.fetch.rules().endpoint(uri) catch return error.InvalidEndpoint;
    var o = options;
    o.keys.secrets = false;
    return .{ .gpa = gpa, .uri = try gpa.dupe(u8, uri), .options = o };
}

/// Drops the set held. Leases still out keep theirs until released.
pub fn deinit(r: *RemoteKeySet) void {
    if (r.state.teardown().current) |c| c.unref();
    r.gpa.free(r.uri);
    r.* = undefined;
}

/// Which set a lease wants.
pub const Want = enum {
    /// The set held while it is fresh; fetched when none is or it expired.
    current,
    /// A token named a key the held set lacks: fetched again unless the last
    /// fetch was less than a cooldown ago.
    missing_key,
};

/// The keys to verify with now, as `want` says.
pub fn lease(r: *RemoteKeySet, io: std.Io, http: *uplink.Client, want: Want) (LeaseError || std.Io.Cancelable)!Lease {
    var waited = false;
    while (true) {
        const now = time.uptime(io);
        // Under the lock: the set held, a wait for a fetch, or this task's own fetch.
        const previous_attempt = plan: {
            var order: Locks.Context = .{};
            var guard = try r.state.acquireOrdered(io, &order);
            defer guard.deinit(io);
            const state = guard.value();
            const held = state.current;
            const stale = if (held) |c| now.compare(c.fresh_until) != .lt else true;
            if (!stale and (want == .current or waited)) return take(held.?);
            if (waited) return usableOr(state, now);
            if (state.fetching) {
                // Another task sees to the refresh: the set held serves meanwhile.
                if (want == .current) if (held) |c| if (now.compare(c.usable_until) == .lt) return take(c);
                const before = state.outcomes;
                guard.wait(&r.fetched, io, .none) catch |err| switch (err) {
                    error.Canceled => |e| return e,
                    // Too many tasks wait already: the set held serves, as when a fetch failed.
                    error.WaiterLimit => return usableOr(guard.value(), now),
                    error.Timeout => unreachable, // unreachable: the wait has no timeout
                };
                // Woken by a fetch that ended with an outcome; by a canceled one, not:
                // then another task fetches, or this one does, on the next pass.
                waited = guard.value().outcomes != before;
                continue;
            }
            const cooling = if (state.last_attempt) |at| at.saturatingDurationTo(now).compare(time.wholeSeconds(r.options.cooldown, .up)) == .lt else false;
            if (cooling) return usableOr(state, now);
            state.fetching = true;
            defer state.last_attempt = now;
            break :plan state.last_attempt;
        };
        const result = r.fetchSet(io, http, now);
        var order: Locks.Context = .{};
        var guard = r.state.acquireOrderedUncancelable(io, &order);
        defer guard.deinit(io);
        const after = guard.value();
        after.fetching = false;
        r.fetched.broadcast(io);
        if (result) |snapshot| {
            if (after.current) |old| old.unref();
            after.current = snapshot;
            after.last_error = null;
            after.outcomes +%= 1;
        } else |err| switch (err) {
            // A canceled fetch says nothing of the key server.
            error.Canceled => {
                after.last_attempt = previous_attempt;
                return error.Canceled;
            },
            else => |e| {
                after.last_error = e;
                after.outcomes +%= 1;
            },
        }
        waited = true;
    }
}

/// The set held while still usable, else why there is none.
fn usableOr(state: *const State, now: time.Uptime) LeaseError!Lease {
    if (state.current) |c| if (now.compare(c.usable_until) == .lt) return take(c);
    return state.last_error orelse error.Unavailable;
}

fn take(s: *Snapshot) Lease {
    _ = s.refs.fetchAddWrapping(.fromRaw(1), .monotonic);
    return .{ .keys = s.set.keys, .snapshot = s };
}

fn fetchSet(r: *RemoteKeySet, io: std.Io, http: *uplink.Client, now: time.Uptime) FetchError!*Snapshot {
    var answer = try fetch.get(r.gpa, io, http, r.uri, r.options.keys.max_bytes, r.options.fetch);
    defer answer.deinit(r.gpa);
    if (answer.status < 200 or answer.status > 299) return error.UnexpectedStatus;
    var set = try jwk.KeySet.parse(r.gpa, answer.body, r.options.keys);
    errdefer set.deinit();
    const given: i64 = answer.fresh_for orelse time.wholeSeconds(r.options.lifetime, .down).raw();
    const least = time.wholeSeconds(r.options.min_lifetime, .down).raw();
    const most = time.wholeSeconds(r.options.max_lifetime, .down).raw();
    const lifetime = @min(@max(given, least), most);
    const fresh_until = now.saturatingAdd(.fromRaw(lifetime));
    const s = try r.gpa.create(Snapshot);
    s.* = .{
        .gpa = r.gpa,
        .set = set,
        .refs = .init(.fromRaw(1)),
        .fresh_until = fresh_until,
        .usable_until = fresh_until.saturatingAdd(time.wholeSeconds(r.options.stale_if_error, .down)),
    };
    return s;
}

/// A JWT verified with the keys of a lease the caller releases once done
/// with `verified`, whose key and strings may live in the set.
pub fn Verification(comptime Claims: type) type {
    return struct {
        verified: jwt.Verified(Claims),
        lease: Lease,

        pub fn release(v: *@This()) void {
            v.lease.release();
        }
    };
}

pub const VerifyError = jwt.VerifyError || LeaseError || std.Io.Cancelable;

/// Verifies `token` with the set: the set held first, and when no key of
/// it fits, the set fetched again (as the cooldown allows) and tried once
/// more. `now` is the time the claims are checked at.
pub fn verify(r: *RemoteKeySet, comptime Claims: type, io: std.Io, http: *uplink.Client, token: []const u8, validation: jwt.Validation, now: std.Io.Timestamp, scratch: []u8) VerifyError!Verification(Claims) {
    var l = try r.lease(io, http, .current);
    if (jwt.verify(Claims, token, l.keys, validation, now, scratch)) |verified| {
        return .{ .verified = verified, .lease = l };
    } else |err| {
        l.release();
        if (err != error.NoKey) return err;
    }
    var again = try r.lease(io, http, .missing_key);
    errdefer again.release();
    return .{ .verified = try jwt.verify(Claims, token, again.keys, validation, now, scratch), .lease = again };
}
