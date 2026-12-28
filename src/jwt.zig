//! JSON Web Tokens (RFC 7519) as JWS, checked as RFC 8725 asks: the
//! registered claims by type before value, the type header when the profile
//! has one, the time claims against a clock the caller gives.
const std = @import("std");
const expect = @import("shakedown").expect;
const time = @import("time.zig");
const aegis = @import("aegis");

/// The lock order, of one lock: a replay cache's entries.
pub const Locks = aegis.Order(&.{.{ .name = "replay" }});
const strand = @import("strand");
const jws = @import("jws.zig");
const jwe = @import("jwe.zig");
const Algorithm = @import("Algorithm.zig").Algorithm;
const Key = @import("Key.zig");

/// The registered claims (RFC 7519 §4.1), as a token carries them.
pub const Registered = struct {
    iss: ?[]const u8 = null,
    sub: ?[]const u8 = null,
    /// One audience or several: a string or an array of strings.
    aud: Audience = .{},
    exp: ?i64 = null,
    nbf: ?i64 = null,
    iat: ?i64 = null,
    jti: ?[]const u8 = null,
};

/// `aud` as read: absent, one value, or several.
pub const Audience = struct {
    values: []const []const u8 = &.{},
    present: bool = false,

    pub fn contains(a: Audience, value: []const u8) bool {
        for (a.values) |v| if (std.mem.eql(u8, v, value)) return true;
        return false;
    }
};

/// The registered claims as JSON has them: each read as raw JSON first, so a
/// claim of the wrong type is refused rather than taken as absent.
/// An absent claim keeps the empty default; a present `null` is a claim of
/// the wrong type.
const absent: strand.json.Raw = .{ .bytes = "" };
const WireRegistered = struct {
    iss: strand.json.Raw = absent,
    sub: strand.json.Raw = absent,
    aud: strand.json.Raw = absent,
    exp: strand.json.Raw = absent,
    nbf: strand.json.Raw = absent,
    iat: strand.json.Raw = absent,
    jti: strand.json.Raw = absent,
};

/// Which registered claims a token must carry.
pub const Required = packed struct {
    iss: bool = false,
    sub: bool = false,
    aud: bool = false,
    exp: bool = true,
    nbf: bool = false,
    iat: bool = false,
    jti: bool = false,
};

/// What a token must be to be accepted. `algorithms` is the verifier's; the
/// rest are checked when set.
pub const Validation = struct {
    algorithms: []const Algorithm,
    /// `iss` must equal it, byte for byte.
    issuer: ?[]const u8 = null,
    /// `aud` must contain it. A token with an `aud` is refused when this is
    /// null: its audience was not asked about (RFC 7519 §4.1.3).
    audience: ?[]const u8 = null,
    /// More names this verifier goes by: `aud` naming one of them does as
    /// well as naming `audience`.
    other_audiences: []const []const u8 = &.{},
    /// `sub` must equal it.
    subject: ?[]const u8 = null,
    /// The header's `typ` must name this media type, compared without case
    /// and with or without `application/` (RFC 7515 §4.1.9): `at+jwt` for
    /// access tokens (RFC 9068). Null accepts any.
    typ: ?[]const u8 = null,
    required: Required = .{},
    /// Clock skew forgiven on `exp`, `nbf` and `iat`; at most five minutes.
    /// Counted in whole seconds, as NumericDate is: a part of one forgives
    /// nothing.
    leeway: std.Io.Duration = .zero,
    /// When set, `iat` is required and no older than this, in whole seconds.
    max_age: ?std.Io.Duration = null,
    /// Read the claims type with unknown members passed over (the default) or
    /// refused.
    ignore_unknown_claims: bool = true,
    max_bytes: aegis.units.Bytes(usize) = .literal("16KiB"),
    min_rsa_bits: u16 = 2048,
    diagnostics: ?*jws.Diagnostics = null,
};

/// What a nested JWT is decrypted with: the recipient's keys and the JWE
/// allowlists, as `jwe.decrypt` takes them. The `io` a decryption draws from
/// is the call's (`verifyNested`, `decryptNested`).
pub const Decryption = struct {
    keys: []const jwe.DecryptionKey,
    options: jwe.Options,
};

pub fn Verified(comptime Claims: type) type {
    return struct {
        header: jws.Header,
        registered: Registered,
        /// The claims as the caller's type; `void` reads none.
        claims: Claims,
        key: *const Key,
        payload: []const u8,
        /// What of the scratch buffer is still free: room for a profile to
        /// read more of the payload.
        rest: []u8,
    };
}

pub const VerifyError = jws.VerifyError || error{
    /// The payload is not a JSON object, a registered claim has the wrong
    /// type, or, every other check passed, the claims do not decode into the
    /// caller's type: `Diagnostics.claim` names the one.
    InvalidClaims,
    /// The header's `typ` is not the one the validation names.
    WrongType,
    WrongIssuer,
    WrongAudience,
    WrongSubject,
    Expired,
    NotYetValid,
    /// With a `max_age`: `iat` is older than that, or in the future.
    TooOld,
    /// A claim the validation requires is absent; `Diagnostics.claim` names it.
    MissingClaim,
    /// The token is a compact JWE, a nested JWT (RFC 7519 §5.2): `verifyNested`
    /// decrypts and verifies it, with the keys the caller registered for it.
    Encrypted,
};

pub const NestedError = jwe.DecryptError || error{
    /// A nested JWT was expected and the token is signed, not encrypted: a
    /// token that should have come encrypted is not taken signed alone.
    NotEncrypted,
};

pub const NestedVerifyError = VerifyError || NestedError;

/// Verifies a JWT and reads its claims into `Claims` (a struct, or `void`).
/// `now` is the time the checks are made at. Strings borrow from `scratch`
/// and from the keys. `jws.scratchLength(token.len)` bytes of scratch hold any
/// token's claims read into numbers, strings and arrays of strings; a claims
/// type that takes more for its text (a slice of records) needs a longer
/// buffer, and one that ran out is `ScratchTooSmall`. A compact JWE is
/// refused (`Encrypted`): a nested JWT is `verifyNested`'s.
pub fn verify(comptime Claims: type, token: []const u8, keys: []const Key, validation: Validation, now: std.Io.Timestamp, scratch: []u8) VerifyError!Verified(Claims) {
    var diagnostics: jws.Diagnostics = .{};
    defer if (validation.diagnostics) |d| {
        d.* = diagnostics;
    };
    if (std.mem.count(u8, token, ".") == 4) {
        diagnostics.check = .shape;
        return error.Encrypted;
    }
    return verifySigned(Claims, token, keys, validation, now, scratch, &diagnostics);
}

/// Verifies a nested JWT (RFC 7519 §5.2), the token a client that registered
/// an encryption algorithm receives (OpenID Connect Registration §2): a compact
/// JWE `decryption` decrypts, whose content (`cty` `JWT` or none) `verify`'s
/// checks then take. A signed token alone is refused (`NotEncrypted`), so an
/// answer that should have come encrypted is never taken without it. `io` is
/// what the decryption draws from. `scratch` holds at least
/// `jwe.scratchLength(token.len)` bytes.
pub fn verifyNested(comptime Claims: type, io: std.Io, token: []const u8, decryption: Decryption, keys: []const Key, validation: Validation, now: std.Io.Timestamp, scratch: []u8) NestedVerifyError!Verified(Claims) {
    var diagnostics: jws.Diagnostics = .{};
    defer if (validation.diagnostics) |d| {
        d.* = diagnostics;
    };
    const nested = try decryptNested(io, token, decryption, scratch, &diagnostics);
    if (nested.content_type == .other) {
        diagnostics.check = .type;
        return error.WrongType;
    }
    return verifySigned(Claims, nested.content, keys, validation, now, nested.rest, &diagnostics);
}

/// `verify`'s checks of a compact JWS: its signature, then its type and claims.
fn verifySigned(comptime Claims: type, signed: []const u8, keys: []const Key, validation: Validation, now: std.Io.Timestamp, scratch: []u8, diagnostics: *jws.Diagnostics) VerifyError!Verified(Claims) {
    aegis.assert.invariant(time.wholeSeconds(validation.leeway, .down).compare(.literal("300s")) != .gt, "the leeway is at most 300s");
    const verified = try jws.verify(signed, keys, .{
        .algorithms = validation.algorithms,
        .max_bytes = validation.max_bytes,
        .min_rsa_bits = validation.min_rsa_bits,
        .diagnostics = diagnostics,
    }, scratch);
    const read = readClaims(Claims, verified.header.typ, verified.payload, verified.rest, inspectionOf(validation), now, &diagnostics.claim) catch |err| {
        diagnostics.check = switch (err) {
            error.InvalidClaims => .claims,
            error.WrongType => .type,
            error.WrongIssuer => .issuer,
            error.WrongAudience => .audience,
            error.WrongSubject => .subject,
            error.Expired => .expired,
            error.NotYetValid => .not_yet_valid,
            error.TooOld => .too_old,
            error.MissingClaim => .required,
            error.ScratchTooSmall => .scratch,
        };
        return err;
    };
    return .{ .header = verified.header, .registered = read.registered, .claims = read.claims, .key = verified.key, .payload = verified.payload, .rest = read.rest };
}

/// One issuer among several whose tokens a verifier takes, with all that is
/// its own. Keys, algorithms and audiences belong to an issuer and are never
/// pooled: a key of one that verified a token naming another would let either
/// speak for both (RFC 8725 §3.8).
pub const Issuer = struct {
    /// Its identifier: a token's `iss`, byte for byte.
    issuer: []const u8,
    /// The keys it signs with, and no other issuer's.
    keys: []const Key,
    algorithms: []const Algorithm,
    /// What its tokens name this verifier as. Every one of them must: with
    /// several issuers an audience is what stops a token made for another
    /// service (RFC 8725 §3.9).
    audience: []const u8,
    other_audiences: []const []const u8 = &.{},

    /// What a token of this issuer is held to: its algorithms, its name and
    /// its audiences. The caller adds the rest (`typ`, `leeway`, `required`).
    pub fn validation(i: *const Issuer) Validation {
        return .{ .algorithms = i.algorithms, .issuer = i.issuer, .audience = i.audience, .other_audiences = i.other_audiences };
    }
};

pub const IssuerError = jws.InspectError || error{
    /// The payload is not a JSON object, or its `iss` is not a string.
    InvalidClaims,
    /// The token names no issuer.
    MissingClaim,
    /// It names one that is not among the caller's.
    WrongIssuer,
    /// A compact JWE, whose issuer is read once it is decrypted
    /// (`decryptNested`).
    Encrypted,
};

/// The caller's own entry for the issuer `token` names, the first of
/// `issuers` with that name. Nothing is verified: the token has only said
/// which entry to try. Then `verify` with that entry's keys and its
/// `validation()` decides, and checks `iss` again:
///
///     const from = try jwt.issuerIn(token, &issuers, .literal("16KiB"), &scratch);
///     const verified = try jwt.verify(Claims, token, from.keys, from.validation(), now, &scratch);
///
/// `scratch` holds at least `jws.scratchLength(token.len)` bytes, free again
/// when this returns.
pub fn issuerIn(token: []const u8, issuers: []const Issuer, max_bytes: jws.Bytes, scratch: []u8) IssuerError!*const Issuer {
    const named = try claimedIssuer(token, max_bytes, scratch);
    for (issuers) |*issuer| if (std.mem.eql(u8, issuer.issuer, named)) return issuer;
    return error.WrongIssuer;
}

/// What a compact JWS says its issuer is, unverified: only to look up which
/// issuer's keys to verify it with, as `issuerIn` does, by a caller that keeps
/// its issuers another way. Never a reason to believe it. Lives in `scratch`.
pub fn claimedIssuer(token: []const u8, max_bytes: jws.Bytes, scratch: []u8) (jws.InspectError || error{ InvalidClaims, MissingClaim, Encrypted })![]const u8 {
    if (std.mem.count(u8, token, ".") == 4) return error.Encrypted;
    const read = try jws.inspect(token, max_bytes, scratch);
    var fixed: std.heap.FixedBufferAllocator = .init(read.rest);
    const Claimed = struct { iss: ?strand.json.Raw = null };
    const options: strand.json.ParseOptions = .{ .ignore_unknown_fields = true, .limits = .{ .depth = 32 } };
    const claimed = strand.json.parseLeaky(Claimed, fixed.allocator(), read.payload, options) catch |err| return switch (err) {
        error.OutOfMemory => error.ScratchTooSmall,
        else => error.InvalidClaims,
    };
    const iss = claimed.iss orelse return error.MissingClaim;
    return iss.parse([]const u8, fixed.allocator(), .{}) catch |err| return switch (err) {
        error.OutOfMemory => error.ScratchTooSmall,
        else => error.InvalidClaims,
    };
}

/// A compact JWE's content, decrypted.
pub const Nested = struct {
    alg: jwe.KeyManagement,
    enc: jwe.ContentEncryption,
    /// What the header's `cty` says the content is.
    content_type: ContentType,
    /// The content, at the front of the scratch buffer.
    content: []const u8,
    /// The scratch buffer after the content, wiped: room for the next step.
    rest: []u8,
};

/// Decrypts the compact JWE a nested JWT or an encrypted answer is (JWTs
/// are compact, RFC 7519 §1: a JSON document is `Malformed`); a compact JWS
/// is `NotEncrypted`. The content is moved to the front of `scratch`
/// (`jwe.scratchLength(token.len)` bytes) and the rest wiped; the caller
/// erases the content when done.
pub fn decryptNested(io: std.Io, token: []const u8, decryption: Decryption, scratch: []u8, diagnostics: *jws.Diagnostics) NestedError!Nested {
    if (std.mem.count(u8, token, ".") == 2) {
        diagnostics.check = .shape;
        return error.NotEncrypted;
    }
    if (token.len > 0 and token[0] == '{') {
        diagnostics.check = .shape;
        return error.Malformed;
    }
    var options = decryption.options;
    options.diagnostics = diagnostics;
    const d = try jwe.decrypt(io, token, decryption.keys, options, scratch);
    // Read before the header's strings, which live past the content, are wiped.
    const content_type: ContentType = if (d.header.cty) |cty| (if (mediaTypeIs(cty, "JWT")) .jwt else .other) else .none;
    @memmove(scratch[0..d.plaintext.len], d.plaintext);
    // glint-ignore: A008 -- the caller's scratch, borrowed: what decryption left past the content is wiped before it is handed back
    std.crypto.secureZero(u8, scratch[d.plaintext.len..]);
    return .{ .alg = d.header.alg, .enc = d.header.enc, .content_type = content_type, .content = scratch[0..d.plaintext.len], .rest = scratch[d.plaintext.len..] };
}

/// A JWE header's `cty`: absent, `JWT` (a nested token), or another.
pub const ContentType = enum { none, jwt, other };

/// The checks of a token's type and claims: a `Validation` without the
/// signature's part, for `inspect`.
pub const Inspection = struct {
    issuer: ?[]const u8 = null,
    audience: ?[]const u8 = null,
    other_audiences: []const []const u8 = &.{},
    subject: ?[]const u8 = null,
    typ: ?[]const u8 = null,
    required: Required = .{},
    leeway: std.Io.Duration = .zero,
    max_age: ?std.Io.Duration = null,
    ignore_unknown_claims: bool = true,
    max_bytes: aegis.units.Bytes(usize) = .literal("16KiB"),
    /// Where the name of a claim that is absent or of the wrong type is put.
    claim: ?*jws.Diagnostics.ClaimName = null,
};

fn inspectionOf(v: Validation) Inspection {
    return .{
        .issuer = v.issuer,
        .audience = v.audience,
        .other_audiences = v.other_audiences,
        .subject = v.subject,
        .typ = v.typ,
        .required = v.required,
        .leeway = v.leeway,
        .max_age = v.max_age,
        .ignore_unknown_claims = v.ignore_unknown_claims,
        .max_bytes = v.max_bytes,
    };
}

pub fn Inspected(comptime Claims: type) type {
    return struct {
        header: jws.Inspected,
        registered: Registered,
        claims: Claims,
        /// What of the scratch buffer is still free.
        rest: []u8,
    };
}

pub const InspectError = jws.InspectError || error{
    InvalidClaims,
    WrongType,
    WrongIssuer,
    WrongAudience,
    WrongSubject,
    Expired,
    NotYetValid,
    TooOld,
    MissingClaim,
};

/// Reads a JWT without verifying its signature (`jws.inspect`), its type and
/// claims checked as `verify` checks them. For a token on its way to the
/// party that verifies it, whose holder checks it is what it asked for;
/// never a reason to trust its content. Strings borrow from `scratch` (at
/// least `jws.scratchLength(token.len)` bytes).
pub fn inspect(comptime Claims: type, token: []const u8, inspection: Inspection, now: std.Io.Timestamp, scratch: []u8) InspectError!Inspected(Claims) {
    aegis.assert.invariant(time.wholeSeconds(inspection.leeway, .down).compare(.literal("300s")) != .gt, "the leeway is at most 300s");
    const header = try jws.inspect(token, inspection.max_bytes, scratch);
    var claim: jws.Diagnostics.ClaimName = .{};
    const read = readClaims(Claims, header.typ, header.payload, header.rest, inspection, now, &claim) catch |err| {
        if (inspection.claim) |out| out.* = claim;
        return err;
    };
    return .{ .header = header, .registered = read.registered, .claims = read.claims, .rest = read.rest };
}

const ClaimsError = error{ InvalidClaims, WrongType, WrongIssuer, WrongAudience, WrongSubject, Expired, NotYetValid, TooOld, MissingClaim, ScratchTooSmall };

fn ReadClaims(comptime Claims: type) type {
    return struct { registered: Registered, claims: Claims, rest: []u8 };
}

fn readClaims(comptime Claims: type, typ: ?[]const u8, payload: []const u8, rest: []u8, inspection: Inspection, now: std.Io.Timestamp, claim: *jws.Diagnostics.ClaimName) ClaimsError!ReadClaims(Claims) {
    if (inspection.typ) |expected| {
        const named = typ orelse return error.WrongType;
        if (!mediaTypeIs(named, expected)) return error.WrongType;
    }
    var fixed: std.heap.FixedBufferAllocator = .init(rest);
    const arena = fixed.allocator();
    const wire = strand.json.parseLeaky(WireRegistered, arena, payload, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 32 } }) catch |err| return switch (err) {
        error.OutOfMemory => error.ScratchTooSmall,
        else => error.InvalidClaims,
    };
    // Each raw claim is the payload's own text: what the parse kept beside
    // them, the other members' names, is not needed again.
    fixed.reset();
    const registered = try readRegistered(arena, wire, claim);
    try checkRegistered(registered, inspection, now, claim);
    const claims = decode(Claims, arena, payload, inspection.ignore_unknown_claims, claim) catch |err| return switch (err) {
        error.OutOfMemory => error.ScratchTooSmall,
        error.InvalidClaims => error.InvalidClaims,
    };
    return .{ .registered = registered, .claims = claims, .rest = rest[fixed.end_index..] };
}

/// The claims of `json`, a JSON object, as `Claims` (a struct, or `void` for
/// none), for a profile or a caller that has checked everything else about
/// the token: claims are what the token says, worth reading once it may
/// speak. Strings borrow `json` and `arena`. One that is absent and has no
/// default, or is of another type, is `InvalidClaims`, its name in `claim`.
pub fn decode(comptime Claims: type, arena: std.mem.Allocator, json: []const u8, ignore_unknown: bool, claim: *jws.Diagnostics.ClaimName) error{ InvalidClaims, OutOfMemory }!Claims {
    if (Claims == void) return;
    var detail: strand.core.Diagnostics = .{};
    return strand.json.parseLeaky(Claims, arena, json, .{
        .ignore_unknown_fields = ignore_unknown,
        .limits = .{ .depth = 32 },
        .diagnostics = &detail,
    }) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        // The outermost step is the claim, whatever inside it did not fit.
        const steps = detail.path.frames();
        if (steps.len != 0 and steps[0].kind == .field) claim.* = steps[0].name;
        return error.InvalidClaims;
    };
}

fn present(raw: strand.json.Raw) bool {
    return raw.bytes.len != 0;
}

fn readRegistered(arena: std.mem.Allocator, wire: WireRegistered, claim: *jws.Diagnostics.ClaimName) ClaimsError!Registered {
    var r: Registered = .{};
    inline for (.{ "iss", "sub", "jti" }) |name| {
        if (present(@field(wire, name))) @field(r, name) = @field(wire, name).parse([]const u8, arena, .{}) catch |err| {
            if (err == error.OutOfMemory) return error.ScratchTooSmall;
            claim.* = .literal(name);
            return error.InvalidClaims;
        };
    }
    inline for (.{ "exp", "nbf", "iat" }) |name| {
        if (present(@field(wire, name))) @field(r, name) = numericDate(@field(wire, name).bytes) catch |err| switch (err) {
            error.InvalidClaims => {
                claim.* = .literal(name);
                return error.InvalidClaims;
            },
        };
    }
    if (present(wire.aud)) {
        const raw = wire.aud;
        r.aud.present = true;
        if (raw.parse([]const u8, arena, .{})) |one| {
            const values = arena.alloc([]const u8, 1) catch return error.ScratchTooSmall;
            values[0] = one;
            r.aud.values = values;
        } else |not_one| {
            if (not_one == error.OutOfMemory) return error.ScratchTooSmall;
            r.aud.values = raw.parse([]const []const u8, arena, .{}) catch |err| {
                if (err == error.OutOfMemory) return error.ScratchTooSmall;
                claim.* = .literal("aud");
                return error.InvalidClaims;
            };
        }
    }
    return r;
}

/// A NumericDate (RFC 7519 §2): a JSON number of seconds, a fraction allowed
/// and dropped toward the past. Anything else, or a value no clock reaches,
/// refuses the token.
pub fn numericDate(bytes: []const u8) error{InvalidClaims}!i64 {
    const text = std.mem.trim(u8, bytes, " \t\r\n");
    if (text.len == 0 or text.len > 32) return error.InvalidClaims;
    if (text[0] != '-' and !std.ascii.isDigit(text[0])) return error.InvalidClaims;
    // A value that is no integer is read as a JSON number below.
    if (std.fmt.parseInt(i64, text, 10) catch null) |seconds| return seconds;
    const value = std.fmt.parseFloat(f64, text) catch return error.InvalidClaims;
    if (!std.math.isFinite(value) or @abs(value) > 1e15) return error.InvalidClaims;
    return @intFromFloat(@floor(value));
}

/// `MissingClaim`, and which.
fn missing(claim: *jws.Diagnostics.ClaimName, comptime name: []const u8) error{MissingClaim} {
    claim.* = .literal(name);
    return error.MissingClaim;
}

fn checkRegistered(r: Registered, v: Inspection, now: std.Io.Timestamp, claim: *jws.Diagnostics.ClaimName) ClaimsError!void {
    const today = time.NumericDate.fromRaw(time.unixSeconds(now));
    const leeway = time.wholeSeconds(v.leeway, .down);
    inline for (.{ "iss", "sub", "exp", "nbf", "iat", "jti" }) |name| {
        if (@field(v.required, name) and @field(r, name) == null) return missing(claim, name);
    }
    if (v.required.aud and !r.aud.present) return missing(claim, "aud");
    if (v.max_age != null and r.iat == null) return missing(claim, "iat");
    if (v.issuer) |issuer| {
        const iss = r.iss orelse return missing(claim, "iss");
        if (!std.mem.eql(u8, iss, issuer)) return error.WrongIssuer;
    }
    if (v.subject) |subject| {
        const sub = r.sub orelse return missing(claim, "sub");
        if (!std.mem.eql(u8, sub, subject)) return error.WrongSubject;
    }
    if (v.audience != null or v.other_audiences.len != 0) {
        if (!r.aud.present) return missing(claim, "aud");
        const named = (if (v.audience) |audience| r.aud.contains(audience) else false) or
            for (v.other_audiences) |other| {
                if (r.aud.contains(other)) break true;
            } else false;
        if (!named) return error.WrongAudience;
    } else if (r.aud.present) return error.WrongAudience;
    if (r.exp) |exp| if (today.compare(time.NumericDate.fromRaw(exp).saturatingAdd(leeway)) != .lt) return error.Expired;
    if (r.nbf) |nbf| if (today.saturatingAdd(leeway).compare(.fromRaw(nbf)) == .lt) return error.NotYetValid;
    if (v.max_age) |max_age| {
        const iat: time.NumericDate = .fromRaw(r.iat.?);
        if (iat.compare(today.saturatingAdd(leeway)) == .gt) return error.TooOld;
        if (iat.saturatingDurationTo(today).compare(time.wholeSeconds(max_age, .down).saturatingAdd(leeway)) == .gt) return error.TooOld;
    }
}

/// Whether a `typ` value names `expected`: compared without case, the
/// `application/` prefix optional on either (RFC 7515 §4.1.9).
pub fn mediaTypeIs(typ: []const u8, expected: []const u8) bool {
    return std.ascii.eqlIgnoreCase(strip(typ), strip(expected));
}

fn strip(media: []const u8) []const u8 {
    const prefix = "application/";
    if (media.len > prefix.len and std.ascii.eqlIgnoreCase(media[0..prefix.len], prefix)) return media[prefix.len..];
    return media;
}

/// Where the identifiers of tokens meant to be used once (a DPoP proof's
/// `jti`, a logout token's) are kept while those tokens could still be
/// accepted, so a token replayed within its life is refused. The caller
/// names an identifier by a hash (`replayId`), never the token's text. A
/// set embeds one and finds itself from it by `@fieldParentPtr`
/// (`MemoryReplay.replay`).
pub const Replay = struct {
    recordFn: *const fn (r: *Replay, io: std.Io, id: [32]u8, until: i64, now: i64) RecordError!bool,

    /// `Full`: every place is held by an identifier still in its life, and
    /// refusing is the only safe answer (forgetting one would let it be
    /// replayed). `Canceled`: a set kept on a disk or over the network was
    /// waiting when the task was canceled.
    pub const RecordError = error{Full} || std.Io.Cancelable;

    /// Records `id` as seen until `until` (seconds since the epoch): true
    /// the first time, false when it is already held and `now` is before
    /// its end.
    pub fn record(r: *Replay, io: std.Io, id: [32]u8, until: i64, now: i64) RecordError!bool {
        return r.recordFn(r, io, id, until, now);
    }
};

/// The identifier a replay set keeps for a token: SHA-256 over the scope it
/// is unique in (the key that signed it, its issuer) and its own id, so one
/// party's identifiers never collide with another's.
pub fn replayId(scope: []const u8, id: []const u8) [32]u8 {
    var h: std.crypto.hash.sha2.Sha256 = .init(.{});
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, scope.len, .big);
    h.update(&length);
    h.update(scope);
    h.update(id);
    return h.finalResult();
}

/// A replay set in memory, of a fixed number of places taken when it is
/// made: recording never allocates. Safe to share between tasks.
pub const MemoryReplay = struct {
    gpa: std.mem.Allocator,
    /// Each identifier and the second its life ends.
    entries: Locks.Ordered(aegis.BlockingGuarded(Entries), 0),
    capacity: u32,
    /// The set as verification takes it.
    replay: Replay = .{ .recordFn = record },

    const Entries = std.array_hash_map.Auto([32]u8, i64);

    pub fn init(gpa: std.mem.Allocator, capacity: u32) std.mem.Allocator.Error!MemoryReplay {
        var entries: Entries = .empty;
        try entries.ensureTotalCapacity(gpa, capacity);
        return .{ .gpa = gpa, .entries = .init(.init(entries)), .capacity = capacity };
    }

    pub fn deinit(m: *MemoryReplay) void {
        m.entries.teardown().deinit(m.gpa);
        m.* = undefined;
    }

    fn record(r: *Replay, io: std.Io, id: [32]u8, until: i64, now: i64) Replay.RecordError!bool {
        const m: *MemoryReplay = @fieldParentPtr("replay", r);
        var order: Locks.Context = .{};
        var held = m.entries.acquireOrderedUncancelable(io, &order);
        defer held.deinit(io);
        const entries = held.value();
        if (entries.getPtr(id)) |end| {
            if (now < end.*) return false;
            end.* = until;
            return true;
        }
        if (entries.count() >= m.capacity) {
            var i: usize = 0;
            while (i < entries.count()) {
                if (entries.values()[i] <= now) entries.swapRemoveAt(i) else i += 1;
            }
            if (entries.count() >= m.capacity) return error.Full;
        }
        // Within the capacity taken at `init`: no allocation.
        entries.putAssumeCapacity(id, until);
        return true;
    }
};

pub const SignError = jws.SignError || error{InvalidClaims};

/// Writes `claims` (any value strand writes as a JSON object) as a JWT signed
/// by `signer`, with `typ` `JWT` unless the header says otherwise.
pub fn sign(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, header: jws.SignHeader, claims: anytype, signer: jws.Signer) SignError!void {
    var payload: std.Io.Writer.Allocating = .init(gpa);
    defer payload.deinit();
    strand.json.write(&payload.writer, claims, .{ .gpa = gpa, .nulls = .omit }) catch |err| return switch (err) {
        error.WriteFailed, error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidClaims,
    };
    var with_type = header;
    if (with_type.typ == null) with_type.typ = "JWT";
    try jws.sign(gpa, io, out, with_type, payload.written(), signer);
}

test "a replay set refuses an identifier within its life, takes it again after, and refuses when full" {
    var m: MemoryReplay = try .init(std.testing.allocator, 2);
    defer m.deinit();
    const r = &m.replay;
    const io = std.testing.io;
    const a = replayId("key-a", "j1");
    try std.testing.expect(!std.mem.eql(u8, &a, &replayId("key-b", "j1")));
    try std.testing.expect(!std.mem.eql(u8, &replayId("ab", "c"), &replayId("a", "bc")));
    try std.testing.expect(try r.record(io, a, 100, 10));
    try std.testing.expect(!try r.record(io, a, 100, 99));
    try std.testing.expect(try r.record(io, a, 200, 100));
    try std.testing.expect(try r.record(io, replayId("key-a", "j2"), 150, 100));
    try expect.failure(error.Full, r.record(io, replayId("key-a", "j3"), 150, 120));
    // Past the second identifier's end its place is free.
    try std.testing.expect(try r.record(io, replayId("key-a", "j3"), 300, 150));
}

test {
    _ = @import("jwt_test.zig");
}
