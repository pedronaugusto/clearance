//! DPoP for a client (RFC 9449): a session holds the key every proof is
//! signed with and the nonce each server last gave, so a token request, a
//! refresh and every resource request carry a proof the server accepts.
//! The proofs themselves are `clearance.dpop`'s.
const std = @import("std");
const aegis = @import("aegis");

/// The lock order, of one lock: the nonces each origin asked for.
const Locks = aegis.Order(&.{.{ .name = "nonces" }});
const clearance = @import("clearance");
const errors = @import("errors.zig");
const url = @import("url.zig");
const token = @import("token.zig");

const proofs = clearance.dpop;

/// Why a proof could not be written.
/// `InvalidTarget`: the target is no request URI a proof can name as its `htu` (RFC 9449 section 4.2):
/// not an absolute https URL (http to this machine's loopback or an origin of `Session.plain_http` alone),
/// or one with a fragment.
pub const ProofError = error{ OutOfMemory, SigningFailed, InvalidKey, InvalidTarget };

/// How many servers' nonces a session keeps; the oldest goes first.
pub const max_origins = 8;

/// One client's DPoP key and the nonces its servers gave. Its tokens are
/// bound to the key: keep the session (or its key) as long as them. Safe to
/// share between tasks.
pub const Session = struct {
    key: proofs.Key,
    /// Origins proofs are made for over plain HTTP (`url.Rules.plain_http`):
    /// those the requests go to. Set before the session is shared.
    plain_http: []const []const u8 = &.{},
    /// The nonces each origin gave.
    origins: Locks.Ordered(aegis.BlockingGuarded(Origins), 0) = .init(.init(.{})),

    const Origins = struct {
        slots: [max_origins]Slot = @splat(.{}),
        /// The slot the next new origin takes.
        next: u8 = 0,

        fn find(o: *Origins, origin: []const u8) ?*Slot {
            for (&o.slots) |*slot| if (slot.used and std.mem.eql(u8, slot.origin.slice(), origin)) return slot;
            return null;
        }

        /// The next slot, in turn, given to `origin`.
        fn claim(o: *Origins, origin: []const u8) *Slot {
            const taken = &o.slots[o.next];
            o.next = (o.next + 1) % max_origins;
            taken.* = .{ .origin = .init(origin), .used = true };
            return taken;
        }
    };

    const Slot = struct {
        origin: errors.Text(256) = .{},
        nonce: errors.Text(256) = .{},
        used: bool = false,
    };

    pub fn init(key: proofs.Key) Session {
        return .{ .key = key };
    }

    fn rules(s: *const Session) url.Rules {
        return .{ .plain_http = s.plain_http };
    }

    /// The thumbprint tokens bound to this session name (`cnf.jkt`), and
    /// the authorization request's `dpop_jkt` (RFC 9449 §10).
    pub fn thumbprint(s: *const Session) [32]u8 {
        return s.key.thumbprint();
    }

    /// Keeps `nonce` (a `DPoP-Nonce` answer) for the server `target` is on.
    /// A nonce that is longer than 256 bytes or not printable is not kept:
    /// it could not be sent back.
    pub fn remember(s: *Session, io: std.Io, target: []const u8, nonce: []const u8) void {
        // A target with no origin has no nonce to keep: none could be sent back to it.
        const origin = (s.rules().originOf(target) catch null) orelse return;
        if (nonce.len == 0 or nonce.len > 256 or origin.len > 256) return;
        for (nonce) |c| if (c < 0x21 or c > 0x7e) return;
        var order: Locks.Context = .{};
        var held = s.origins.acquireOrderedUncancelable(io, &order);
        defer held.deinit(io);
        const o = held.value();
        const slot = o.find(origin) orelse o.claim(origin);
        slot.nonce.set(nonce);
    }

    /// Writes a proof for `method` to `target`, with `access_token`'s hash
    /// when the request presents one and the server's last nonce when it
    /// gave one.
    pub fn proof(s: *Session, gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, method: []const u8, target: []const u8, access_token: ?[]const u8) ProofError!void {
        var nonce: errors.Text(256) = .{};
        const origin = s.rules().originOf(target) catch return error.InvalidTarget;
        {
            var order: Locks.Context = .{};
            var held = s.origins.acquireOrderedUncancelable(io, &order);
            defer held.deinit(io);
            if (held.value().find(origin)) |slot| nonce = slot.nonce;
        }
        proofs.writeProof(gpa, io, out, &s.key, .{
            .htm = method,
            .htu = target,
            .access_token = access_token,
            .nonce = if (nonce.len == 0) null else nonce.slice(),
        }, std.Io.Clock.real.now(io)) catch |err| return switch (err) {
            error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
            error.InvalidKey => error.InvalidKey,
            // A proof's claims are strings and a number, its header clearance's
            // own and its payload encoded: they always write.
            error.SigningFailed, error.InvalidClaims, error.InvalidHeader, error.InvalidPayload => error.SigningFailed,
        };
    }

    /// The two fields of a request to a resource server presenting `set`'s
    /// access token (RFC 9449 §7.1): `Authorization: DPoP <token>` and its
    /// proof. After a 401 whose DPoP challenge says `use_dpop_nonce`,
    /// `remember` its `DPoP-Nonce` and send the request again.
    pub fn headers(s: *Session, gpa: std.mem.Allocator, io: std.Io, method: []const u8, target: []const u8, set: *const token.TokenSet) (ProofError || error{NotBound})!Headers {
        if (set.token_type != .dpop) return error.NotBound;
        var out: std.Io.Writer.Allocating = .init(gpa);
        errdefer out.deinit();
        try s.proof(gpa, io, &out.writer, method, target, set.access_token);
        const prefix = "DPoP ";
        var authorization = aegis.SecretBytes.init(gpa, prefix.len + set.access_token.len) catch return error.OutOfMemory;
        // glint-ignore: Z026 -- the capacity was just allocated at this length
        authorization.resizeWithinCapacity(prefix.len + set.access_token.len) catch unreachable;
        @memcpy(authorization.exposeMut()[0..prefix.len], prefix);
        @memcpy(authorization.exposeMut()[prefix.len..], set.access_token);
        errdefer authorization.deinit(gpa);
        return .{ .authorization = authorization, .dpop = try out.toOwnedSlice(), .gpa = gpa };
    }
};

/// A resource request's `Authorization` and `DPoP` values.
pub const Headers = struct {
    /// `DPoP <token>`, in wiped memory.
    authorization: aegis.SecretBytes,
    /// The proof.
    dpop: []u8,
    gpa: std.mem.Allocator,

    pub fn deinit(h: *Headers) void {
        h.authorization.deinit(h.gpa);
        h.gpa.free(h.dpop);
        h.* = undefined;
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a proof is refused for a target that is no request URI it can name as htu" {
    const gpa = testing.allocator;
    var private = try clearance.jwk.PrivateKey.parse(gpa, "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}", .{});
    defer private.deinit();
    var session: Session = .init(try .fromJwk(&private, null));
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    for ([_][]const u8{ "http://as.example/token", "https://as.example/token#f", "as.example/token" }) |target| {
        try expect.failure(error.InvalidTarget, session.proof(gpa, testing.io, &out.writer, "POST", target, null));
    }
    try expect.equal(@as(usize, 0), out.written().len);
    // A server spoken to over plain HTTP is named to the session too.
    session.plain_http = &.{"http://as.example"};
    try session.proof(gpa, testing.io, &out.writer, "POST", "http://as.example/token", null);
    try testing.expect(out.written().len != 0);
    try expect.failure(error.InvalidTarget, session.proof(gpa, testing.io, &out.writer, "POST", "http://rs.example/token", null));
}

test "the headers of a request free what they hold when an allocation fails" {
    const gpa = testing.allocator;
    var private = try clearance.jwk.PrivateKey.parse(gpa, "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}", .{});
    defer private.deinit();
    var session: Session = .init(try .fromJwk(&private, null));
    var set = try token.TokenSet.init(gpa, .{ .access_token = "at-1", .token_type = .dpop });
    defer set.deinit();
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        // No buffer grows or shrinks in place, so the proof's copy is an allocation too.
        var failing: testing.FailingAllocator = .init(gpa, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        var h = session.headers(failing.allocator(), testing.io, "GET", "https://rs.example/mcp", &set) catch |err| {
            try expect.equal(error.OutOfMemory, err);
            continue;
        };
        h.deinit();
        break;
    }
    try testing.expect(fail_index > 1);
}

test "a session keeps each server's nonce and signs proofs the server verifies" {
    const gpa = testing.allocator;
    var private = try clearance.jwk.PrivateKey.parse(gpa, "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}", .{});
    defer private.deinit();
    var session: Session = .init(try .fromJwk(&private, null));
    const io = testing.io;
    session.remember(io, "https://as.example/token", "n-1");
    session.remember(io, "https://as.example/par", "n-2");
    session.remember(io, "https://rs.example/mcp", "n-rs");
    session.remember(io, "https://rs.example/mcp", "bad nonce");
    var set = try token.TokenSet.init(gpa, .{ .access_token = "at-1", .token_type = .dpop });
    defer set.deinit();
    var h = try session.headers(gpa, io, "GET", "https://rs.example/mcp?x", &set);
    defer h.deinit();
    try testing.expectEqualStrings("DPoP at-1", h.authorization.expose());
    var scratch: [4096]u8 = undefined;
    var verified: proofs.Verified = undefined;
    // The system may set its clock back between a proof and its check.
    try proofs.verifyProof(io, h.dpop, .{ .algorithms = &.{.eddsa}, .htm = "GET", .htu = "https://rs.example/mcp", .access_token = "at-1", .nonce = "n-rs", .leeway = .fromSeconds(5) }, std.Io.Clock.real.now(io), &scratch, &verified);
    try expect.equalSlices(u8, &session.thumbprint(), &verified.thumbprint);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try session.proof(gpa, io, &out.writer, "POST", "https://as.example/token", null);
    try proofs.verifyProof(io, out.written(), .{ .algorithms = &.{.eddsa}, .htm = "POST", .htu = "https://as.example/token", .nonce = "n-2", .leeway = .fromSeconds(5) }, std.Io.Clock.real.now(io), &scratch, &verified);
    var bearer = try token.TokenSet.init(gpa, .{ .access_token = "at-2" });
    defer bearer.deinit();
    try expect.failure(error.NotBound, session.headers(gpa, io, "GET", "https://rs.example/mcp", &bearer));
}
