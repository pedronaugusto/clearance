//! Token introspection (RFC 7662) for a resource server, its answers kept:
//! an answer is reused until the earlier of the token's `exp` and a bound
//! (RFC 7662 §4: a cached answer is a revocation not yet seen, so the bound
//! is short), keyed by the token's SHA-256, never the token itself. The
//! cache holds at most a count of answers; when full, expired ones go first,
//! then the one closest to expiry.
const std = @import("std");
const time = @import("clearance").time;
const aegis = @import("aegis");

/// The lock order, of one lock: the cached introspection answers.
pub const Locks = aegis.Order(&.{.{ .name = "answers" }});
const uplink = @import("uplink");
const client_auth = @import("../client_auth.zig");
const introspection = @import("../introspection.zig");
const errors = @import("../errors.zig");
const url = @import("../url.zig");
const clearance = @import("clearance");
const fetch = @import("fetch.zig");
const RemoteKeySet = @import("RemoteKeySet.zig");

const Introspection = introspection.Introspection;
const Introspector = @This();

pub const Options = struct {
    /// The longest an answer is kept, in whole seconds. Zero keeps none.
    max_lifetime: std.Io.Duration = .fromSeconds(60),
    /// The most answers kept.
    max_entries: u32 = 1024,
    max_bytes: fetch.Bytes = .literal("64KiB"),
    fetch: fetch.Options = .{},
    /// Ask for signed answers (RFC 9701) and take no others: for a resource
    /// server that registered `introspection_signed_response_alg`.
    signed: ?Signed = null,
};

/// What signed answers are verified with. Borrowed.
pub const Signed = struct {
    /// The authorization server's own keys.
    keys: *RemoteKeySet,
    /// What it signs its answers with.
    algorithms: []const clearance.Algorithm,
    /// This resource server, as the authorization server knows it.
    audience: []const u8,
    /// Clock skew forgiven; at most five minutes.
    leeway: std.Io.Duration = .zero,
};

pub const Error = fetch.Error || client_auth.Error || introspection.SignedReadError || RemoteKeySet.LeaseError || std.Io.Cancelable;

/// The authorization server's answer.
pub const Result = union(enum) {
    introspected: Introspection,
    /// The endpoint refused the request (the resource server's credentials,
    /// most often): not an answer about the token.
    refused: errors.ErrorResponse,
};

const Entry = struct {
    arena: *std.heap.ArenaAllocator,
    value: Introspection,
    /// When it is kept no more.
    until: time.Uptime,

    /// Whether the entry answers at `at`, `today` (seconds
    /// since the epoch) before the token's own end.
    fn holds(e: Entry, at: time.Uptime, today: i64) bool {
        return at.compare(e.until) == .lt and (if (e.value.exp) |exp| today < exp else true);
    }
};

gpa: std.mem.Allocator,
/// Owned.
endpoint: []const u8,
/// Owned: the audience of a `private_key_jwt` assertion.
issuer: []const u8,
/// The resource server's credentials, borrowed.
client: client_auth.Client,
options: Options,
/// The answers kept, by the token's hash.
entries: Locks.Ordered(aegis.BlockingGuarded(Entries), 0) = .init(.init(.empty)),

const Entries = std.AutoHashMapUnmanaged([32]u8, Entry);

/// An introspector asking `endpoint` (the metadata's
/// `introspection_endpoint`) of the server `issuer`, as `client`. `gpa`
/// must be safe to share between the tasks that use it.
pub fn init(gpa: std.mem.Allocator, endpoint: []const u8, issuer: []const u8, client: client_auth.Client, options: Options) error{ OutOfMemory, InvalidEndpoint }!Introspector {
    _ = url.endpoint(endpoint) catch return error.InvalidEndpoint;
    const e = try gpa.dupe(u8, endpoint);
    errdefer gpa.free(e);
    return .{ .gpa = gpa, .endpoint = e, .issuer = try gpa.dupe(u8, issuer), .client = client, .options = options };
}

pub fn deinit(i: *Introspector) void {
    const entries = i.entries.teardown();
    var it = entries.valueIterator();
    while (it.next()) |e| drop(i.gpa, e);
    entries.deinit(i.gpa);
    i.gpa.free(i.endpoint);
    i.gpa.free(i.issuer);
    i.* = undefined;
}

fn drop(gpa: std.mem.Allocator, e: *Entry) void {
    e.arena.deinit();
    gpa.destroy(e.arena);
}

/// What the server says of `token`, from the cache while it holds an
/// answer. Strings live in `arena`.
pub fn introspect(i: *Introspector, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, token: []const u8) Error!Result {
    var key: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &key, .{});
    const now = std.Io.Clock.real.now(io);
    const today: i64 = time.unixSeconds(now);
    const uptime = time.uptime(io);
    {
        var order: Locks.Context = .{};
        var held = try i.entries.acquireOrdered(io, &order);
        defer held.deinit(io);
        if (held.value().get(key)) |e| if (e.holds(uptime, today)) return .{ .introspected = try clone(arena, e.value) };
    }

    var request = try introspection.request(i.gpa, io, i.client, token, .{ .issuer = i.issuer, .now = now });
    defer request.deinit();
    const accept = if (i.options.signed != null) introspection.signed_media_type else "application/json";
    var answer = try fetch.postFormFor(i.gpa, io, http, i.endpoint, &request, accept, null, i.options.max_bytes, i.options.fetch);
    defer answer.deinit();

    const entry_arena = try i.gpa.create(std.heap.ArenaAllocator);
    entry_arena.* = .init(i.gpa);
    var entry: Entry = .{ .arena = entry_arena, .value = undefined, .until = undefined };
    var kept = false;
    defer if (!kept) drop(i.gpa, &entry);
    const read = if (i.options.signed) |*signed|
        try i.readSigned(io, http, entry_arena.allocator(), &answer, signed, now)
    else
        try introspection.readResponse(entry_arena.allocator(), answer.status, answer.body.expose(), .{ .max_bytes = i.options.max_bytes });
    const value = switch (read) {
        .refused => |e| return .{ .refused = e },
        .introspected => |v| v,
    };
    const out = try clone(arena, value);
    const longest: i64 = time.wholeSeconds(i.options.max_lifetime, .down).raw();
    const lifetime = if (value.active and value.exp != null) @min(longest, value.exp.? -| today) else longest;
    entry.value = value;
    entry.until = uptime.saturatingAdd(.fromRaw(lifetime));
    if (lifetime <= 0 or i.options.max_entries == 0) return .{ .introspected = out };

    var order: Locks.Context = .{};
    var held = try i.entries.acquireOrdered(io, &order);
    defer held.deinit(io);
    const entries = held.value();
    if (entries.count() >= i.options.max_entries) evict(i.gpa, entries, uptime);
    const slot = try entries.getOrPut(i.gpa, key);
    if (slot.found_existing) drop(i.gpa, slot.value_ptr);
    slot.value_ptr.* = entry;
    kept = true;
    return .{ .introspected = out };
}

/// A signed answer read with the keys held, and once more with the set
/// fetched again when none of them fits.
fn readSigned(i: *const Introspector, io: std.Io, http: *uplink.Client, arena: std.mem.Allocator, answer: *const fetch.SecretAnswer, signed: *const Signed, now: std.Io.Timestamp) Error!introspection.Response {
    const expected: introspection.Signed = .{ .algorithms = signed.algorithms, .issuer = i.issuer, .audience = signed.audience, .leeway = signed.leeway };
    for ([_]RemoteKeySet.Want{ .current, .missing_key }) |want| {
        var lease = try signed.keys.lease(io, http, want);
        defer lease.release();
        return introspection.readSignedResponse(arena, answer.status, answer.content_type.slice(), answer.body.expose(), lease.keys, expected, now, .{ .max_bytes = i.options.max_bytes }) catch |err| switch (err) {
            error.NoKey => continue,
            else => |e| return e,
        };
    }
    return error.NoKey;
}

/// Makes room for one: every expired answer dropped, else the one closest
/// to its expiry.
fn evict(gpa: std.mem.Allocator, entries: *Entries, now: time.Uptime) void {
    var soonest: ?[32]u8 = null;
    var soonest_until: time.Uptime = .fromRaw(std.math.maxInt(i64));
    // Room for every entry, so each expired one is listed; without that
    // room, none is, and the soonest to expire is dropped.
    var none: [0][32]u8 = .{};
    const room: [][32]u8 = gpa.alloc([32]u8, entries.count()) catch &none;
    defer gpa.free(room);
    var expired: usize = 0;
    var it = entries.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.until.compare(now) != .gt) {
            if (expired < room.len) {
                room[expired] = e.key_ptr.*;
                expired += 1;
            }
        } else if (e.value_ptr.until.compare(soonest_until) == .lt) {
            soonest_until = e.value_ptr.until;
            soonest = e.key_ptr.*;
        }
    }
    for (room[0..expired]) |k| if (entries.fetchRemove(k)) |kv| {
        var e = kv.value;
        drop(gpa, &e);
    };
    if (expired != 0) return;
    if (soonest) |k| if (entries.fetchRemove(k)) |kv| {
        var e = kv.value;
        drop(gpa, &e);
    };
}

fn clone(arena: std.mem.Allocator, v: Introspection) std.mem.Allocator.Error!Introspection {
    var out = v;
    inline for (.{ "scope", "client_id", "username", "token_type", "sub", "iss", "jti", "acr" }) |name| {
        if (@field(v, name)) |s| @field(out, name) = try arena.dupe(u8, s);
    }
    const aud = try arena.alloc([]const u8, v.aud.len);
    for (v.aud, aud) |a, *o| o.* = try arena.dupe(u8, a);
    out.aud = aud;
    out.json = try arena.dupe(u8, v.json);
    return out;
}
