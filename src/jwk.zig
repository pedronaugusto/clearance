//! JSON Web Keys (RFC 7517, 7518 §6, RFC 8037, RFC 9964): a key or a set read into
//! `Key`s, each checked as it is read, for signatures or for encryption, a
//! private key read for signing or decrypting, and thumbprints (RFC 7638,
//! RFC 9278). A key that comes another way is described by its holder
//! (`About`) and held to the same checks.
const std = @import("std");
const aegis = @import("aegis");
const strand = @import("strand");
const cloak = @import("cloak");
const base64url = @import("base64url.zig");
const Algorithm = @import("Algorithm.zig").Algorithm;
const KeyManagement = @import("Algorithm.zig").KeyManagement;
const ContentEncryption = @import("Algorithm.zig").ContentEncryption;
const Key = @import("Key.zig");

/// Sizes in options: `.literal("16KiB")`.
pub const Bytes = aegis.units.Bytes(usize);

/// A JWK's members as JSON has them. Members clearance does not read are
/// passed over. The secret ones (`k` and the private members) stay raw: they
/// are read in place from the wiped copy of the document (`rawText`), never
/// copied by the parser.
const Wire = struct {
    kty: []const u8,
    kid: ?[]const u8 = null,
    alg: ?[]const u8 = null,
    use: ?[]const u8 = null,
    key_ops: ?[]const []const u8 = null,
    // RSA
    n: ?[]const u8 = null,
    e: ?[]const u8 = null,
    // EC and OKP
    crv: ?[]const u8 = null,
    x: ?[]const u8 = null,
    y: ?[]const u8 = null,
    // oct
    k: ?strand.json.Raw = null,
    // AKP (RFC 9964): the public key, and the private one (ML-DSA's seed)
    @"pub": ?[]const u8 = null,
    priv: ?strand.json.Raw = null,
    // private members of RSA, EC and OKP keys
    d: ?strand.json.Raw = null,
    p: ?strand.json.Raw = null,
    q: ?strand.json.Raw = null,
    dp: ?strand.json.Raw = null,
    dq: ?strand.json.Raw = null,
    qi: ?strand.json.Raw = null,
    oth: ?strand.json.Raw = null,
};

/// What keys are read for. A key is read for one: a JWK's `use` and
/// `key_ops` name signatures or encryption (RFC 7517 §4.2-4.3), and a key
/// read for one is never used for the other.
pub const Purpose = enum {
    /// JWS: verifying or signing. RSA, EC, Ed25519, ML-DSA and HMAC keys.
    signatures,
    /// JWE: encrypting to the key or decrypting with it. RSA and EC keys,
    /// X25519 keys, and AES or content keys (`oct`).
    encryption,
};

/// Why a key was left out of a set.
pub const Skip = enum {
    /// `kty` or `crv` names a kind clearance does not use for the purpose
    /// (for signatures X25519, for encryption Ed25519 and ML-DSA; secp256k1,
    /// Ed448, an AKP key of an algorithm other than ML-DSA...).
    unsupported,
    /// Read for signatures: `use` is `enc`, or `key_ops` allows neither
    /// signing nor verifying.
    not_for_signatures,
    /// Read for encryption: `use` is `sig`, or `key_ops` allows neither
    /// encrypting nor decrypting.
    not_for_encryption,
    /// `alg` names an algorithm clearance does not have, or one the key's
    /// kind cannot use.
    algorithm,
    /// The members do not make a valid key: bad base64url, a point off the
    /// curve, a modulus out of range, members missing or of the wrong size.
    invalid,
    /// An `oct` key in a set read for public keys only.
    secret,
    /// A private key's members in a set read for public keys only.
    private,
    /// Another key in the set has the same `kid` and `kty`: a token naming it
    /// could mean either, so neither is kept.
    duplicate,
};

pub const Options = struct {
    purpose: Purpose = .signatures,
    /// Whether `oct` (HMAC) keys are taken. Off for a set fetched from a
    /// server: a published key set holds public keys.
    secrets: bool = false,
    /// The largest document read.
    max_bytes: Bytes = .literal("1MiB"),
    /// The most keys a set may hold.
    max_keys: u16 = 256,
    /// RSA moduli shorter than this are left out (and any shorter than 2048
    /// or longer than 4096 bits, which cloak refuses).
    min_rsa_bits: u16 = 2048,

    fn read(options: Options) Reading {
        return .{ .purpose = options.purpose, .secrets = options.secrets, .min_rsa_bits = options.min_rsa_bits };
    }
};

pub const ParseError = error{
    /// Not a JSON object, or a set whose `keys` is not an array of objects.
    InvalidDocument,
    TooLarge,
    /// More keys than `max_keys`.
    TooManyKeys,
    /// Secret (`oct`) keys beside public ones: a set holds one or the other,
    /// and a mixed one suggests secrets published by mistake.
    MixedKeySet,
} || std.mem.Allocator.Error;

/// Keys read from a JWK set (or one JWK), with their bytes. Keys that cannot
/// be used are left out and counted in `skipped`, so a set with one key of a
/// kind clearance does not verify with still serves the others.
pub const KeySet = struct {
    keys: []const Key,
    skipped: std.EnumArray(Skip, u16),
    /// Private: owns `keys` and their bytes but secrets.
    arena: std.heap.ArenaAllocator,
    /// Private: the `oct` keys' bytes, wiped by `deinit`.
    secrets: ?aegis.SecretBytes,
    /// Private: the copy of the document the keys' strings borrow, wiped by
    /// `deinit`: it holds every secret member the document had, the ones
    /// left out among them.
    document: aegis.SecretBytes,
    /// What the secret bytes were allocated with, which frees them.
    gpa: std.mem.Allocator,

    /// Reads `{"keys":[...]}`, or a single JWK as a set of one.
    pub fn parse(gpa: std.mem.Allocator, document: []const u8, options: Options) ParseError!KeySet {
        if (options.max_bytes.compare(.fromRaw(document.len)) == .lt) return error.TooLarge;
        var set: KeySet = .{ .keys = &.{}, .skipped = .initFill(0), .arena = .init(gpa), .secrets = null, .document = try .init(gpa, document.len), .gpa = gpa };
        errdefer set.deinit();
        const arena = set.arena.allocator();
        // The keys outlive the caller's document: strings read from it borrow the copy.
        // glint-ignore: Z026 -- the copy is a fresh allocation of the document's length
        set.document.replace(document) catch unreachable;
        const json = set.document.expose();
        const parse_options: strand.json.ParseOptions = .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } };
        const wires: []const Wire = blk: {
            const Set = struct { keys: []const strand.json.Raw };
            if (strand.json.parseLeaky(Set, arena, json, parse_options)) |doc| {
                if (doc.keys.len > options.max_keys) return error.TooManyKeys;
                const out = try arena.alloc(Wire, doc.keys.len);
                var kept: usize = 0;
                for (doc.keys) |raw| {
                    out[kept] = raw.parse(Wire, arena, parse_options) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            set.skipped.getPtr(.invalid).* += 1;
                            continue;
                        },
                    };
                    kept += 1;
                }
                break :blk out[0..kept];
            } else |err| if (err == error.OutOfMemory) return error.OutOfMemory;
            const one = strand.json.parseLeaky(Wire, arena, json, parse_options) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.InvalidDocument,
            };
            break :blk try arena.dupe(Wire, &.{one});
        };
        var has_secret = false;
        var has_public = false;
        for (wires) |w| {
            if (std.mem.eql(u8, w.kty, "oct")) has_secret = true else has_public = true;
        }
        if (options.secrets and has_secret and has_public) return error.MixedKeySet;
        var secret_length: usize = 0;
        for (wires) |w| if (w.k) |k| {
            secret_length += base64url.decodedLength(rawText(k) orelse continue) catch 0;
        };
        if (options.secrets and secret_length > 0) {
            set.secrets = try aegis.SecretBytes.init(gpa, secret_length);
            // glint-ignore: Z026 -- the length is the capacity just allocated
            set.secrets.?.resizeWithinCapacity(secret_length) catch unreachable;
        }
        var secrets: Secrets = .{ .storage = if (set.secrets) |*s| s.exposeMut() else &.{} };
        const keys = try arena.alloc(Key, wires.len);
        var count: usize = 0;
        for (wires, 0..) |w, i| {
            if (duplicated(wires, i)) {
                set.skipped.getPtr(.duplicate).* += 1;
                continue;
            }
            var why: Skip = undefined;
            keys[count] = read(arena, w, options.read(), &secrets, &why) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Skipped => {
                    set.skipped.getPtr(why).* += 1;
                    continue;
                },
            };
            count += 1;
        }
        set.keys = keys[0..count];
        return set;
    }

    pub fn deinit(set: *KeySet) void {
        if (set.secrets) |*s| s.deinit(set.gpa);
        set.document.deinit(set.gpa);
        set.arena.deinit();
        set.* = undefined;
    }

    /// How many keys were left out, for every reason.
    pub fn skippedTotal(set: *const KeySet) usize {
        var total: usize = 0;
        for (set.skipped.values) |n| total += n;
        return total;
    }
};

/// What a key's holder says of a key that comes with no JWK members of its
/// own: one from PEM, DER or a certificate, or one just made. None of it is
/// ever taken from a token.
pub const About = struct {
    /// What the key is for, and its `use` when it is published.
    purpose: Purpose = .signatures,
    /// The name tokens call the key by. Null takes the key's thumbprint in
    /// base64url (RFC 7638), a name anyone who holds the key works out alike.
    /// A token that names another `kid` is not verified with this key.
    kid: ?[]const u8 = null,
    /// The one algorithm the key signs or verifies with; null leaves the
    /// choice to the verifier's list. An ML-DSA key has its level's whatever
    /// this says (another is refused), and an RSA key its certificate or
    /// encoding keeps for PSS needs its `ps` algorithm named here.
    algorithm: ?Algorithm = null,
    /// The one key management an encryption key is used with, or null for any
    /// its kind takes.
    management: ?KeyManagement = null,
    /// An RSA modulus shorter than this is refused, and any shorter than 2048
    /// bits whatever it says.
    min_rsa_bits: u16 = 2048,
};

/// Why a described key was refused.
pub const AboutError = error{
    /// A kind of key clearance does not use for the purpose: X25519 for
    /// signatures, Ed25519 or ML-DSA for encryption, a PSS key for
    /// encryption.
    UnsupportedKey,
    /// The algorithm named is not one the key's kind, curve or level can use,
    /// is of the other purpose, or is missing where the key is for PSS alone.
    InvalidAlgorithm,
    /// The numbers make no valid key, or an RSA modulus is too short.
    InvalidKey,
} || std.mem.Allocator.Error;

/// `public` described by `about`, its bytes and `kid` in `arena`.
fn describe(arena: std.mem.Allocator, public: cloak.certificates.certificate.PublicKey, about: About) AboutError!Key {
    var why: Skip = undefined;
    const material = judge(public, about.purpose, about.min_rsa_bits, &why) catch |err| switch (err) {
        error.Skipped => return aboutError(why),
    };
    var key: Key = .{ .material = switch (material) {
        .rsa => |rsa| .{ .rsa = .{ .n = try arena.dupe(u8, rsa.n), .e = try arena.dupe(u8, rsa.e) } },
        .ec => |ec| .{ .ec = .{ .curve = ec.curve, .point = try arena.dupe(u8, ec.point) } },
        .okp => |okp| .{ .okp = .{ .curve = okp.curve, .x = try arena.dupe(u8, okp.x) } },
        .akp => |akp| .{ .akp = .{ .level = akp.level, .public = try arena.dupe(u8, akp.public) } },
        .hmac => aegis.assert.never("judge makes no secret of a public key"),
    } };
    limitTo(&key, about.purpose);
    switch (about.purpose) {
        .signatures => {
            key.use = .sig;
            if (about.management != null) return error.InvalidAlgorithm;
            // An ML-DSA key is for its level's algorithm alone (RFC 9964 §3).
            const implied: ?Algorithm = if (key.material == .akp) .ofMlDsa(key.material.akp.level) else null;
            if (about.algorithm orelse implied) |alg| bindSignature(&key, alg, &why) catch |err| switch (err) {
                error.Skipped => return aboutError(why),
            };
        },
        .encryption => {
            key.use = .enc;
            if (about.algorithm != null) return error.InvalidAlgorithm;
            if (about.management) |alg| bindManagement(&key, alg, &why) catch |err| switch (err) {
                error.Skipped => return aboutError(why),
            };
        },
    }
    if (public == .rsa and public.rsa.pss_only) try holdToPss(key.alg, public.rsa.pss, about.purpose);
    key.kid = if (about.kid) |kid| try arena.dupe(u8, kid) else blk: {
        const text = try arena.alloc(u8, base64url.encodedLength(32));
        break :blk base64url.encodeInto(text, &thumbprint(key));
    };
    return key;
}

/// An RSA key whose encoding keeps it for RSASSA-PSS (RFC 4055 §1.2) signs
/// nothing else, and with the hash its parameters name when it has any
/// (§3.1): a `Key` says so by its `alg`, which the caller must name.
fn holdToPss(alg: ?Algorithm, parameters: ?cloak.certificates.certificate.Algorithm.Pss, purpose: Purpose) AboutError!void {
    if (purpose != .signatures) return error.UnsupportedKey;
    const named = alg orelse return error.InvalidAlgorithm;
    const pss = switch (named.signature()) {
        .pss => |pss| pss,
        else => return error.InvalidAlgorithm,
    };
    const only = parameters orelse return;
    // The key's salt length is the least it allows; JWS's is the hash's (RFC 7518 §3.5).
    if (only.hash != pss.hash or only.mgf_hash != pss.mgf_hash or only.salt_length > pss.salt_length) return error.InvalidAlgorithm;
}

fn aboutError(why: Skip) AboutError {
    return switch (why) {
        .unsupported => error.UnsupportedKey,
        .algorithm => error.InvalidAlgorithm,
        .invalid => error.InvalidKey,
        .not_for_signatures, .not_for_encryption, .secret, .private, .duplicate => aegis.assert.never("a described key has no members, and is in no set"),
    };
}

/// A public key with its bytes, described by its holder. `key` goes where a
/// key set's do: `&.{public.key}`.
pub const PublicKey = struct {
    key: Key,
    /// Private: owns `key`'s bytes.
    arena: std.heap.ArenaAllocator,

    /// `public`, a key cloak read, copied and held to what a JWK is held to:
    /// 2048 bits at least for RSA, a curve and an algorithm of the purpose.
    pub fn of(gpa: std.mem.Allocator, public: cloak.certificates.certificate.PublicKey, about: About) AboutError!PublicKey {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const key = try describe(arena.allocator(), public, about);
        return .{ .key = key, .arena = arena };
    }

    pub fn deinit(public: *PublicKey) void {
        public.arena.deinit();
        public.* = undefined;
    }
};

/// How `PrivateKey.parse` reads.
pub const PrivateOptions = struct {
    /// Signing (JWS), or decrypting (JWE: RSA, EC and X25519 keys).
    purpose: Purpose = .signatures,
    /// The largest document read.
    max_bytes: Bytes = .literal("64KiB"),
    /// RSA moduli shorter than this are refused (and any shorter than
    /// 2048 or longer than 4096 bits, which cloak refuses).
    min_rsa_bits: u16 = 2048,
};

/// Why `PrivateKey.parse` refused a document.
pub const PrivateError = error{
    /// Not one JSON object with a `kty`.
    InvalidDocument,
    TooLarge,
    /// A `kty` or `crv` clearance does not sign with (X25519, a multi-prime
    /// RSA key, an RSA key without its CRT members), or `oct`: an HMAC
    /// secret is read by `KeySet.parse` with `secrets`.
    UnsupportedKey,
    /// A public key: no private member.
    NotPrivate,
    /// Read for signing: `use` is `enc`, or `key_ops` does not allow
    /// signing.
    NotForSigning,
    /// Read for decrypting: `use` is `sig`, or `key_ops` does not allow
    /// decrypting.
    NotForDecryption,
    /// `alg` names an algorithm clearance does not have, or one the key
    /// cannot sign with.
    InvalidAlgorithm,
    /// The members do not make a valid key: bad base64url, sizes, a
    /// scalar out of range, RSA numbers that disagree, a public half that
    /// is not the private key's.
    InvalidKey,
} || std.mem.Allocator.Error;

/// A private JWK read for signing (RFC 7518 §6.2.2, §6.3.2, RFC 8037 §2, RFC
/// 9964 §4): an EC key on P-256, P-384 or P-521, an Ed25519 key, a two-prime
/// RSA key with its CRT members, or an ML-DSA key by its 32-byte seed;
/// `jws.Signer.fromJwk` signs with it. Or read for decrypting:
/// an RSA, EC or X25519 key (RFC 8037 §3.2), which `jwe.Key.fromJwk` holds.
pub const PrivateKey = struct {
    /// The key, as cloak holds it: wiped when its last owner releases it.
    key: cloak.PrivateKey,
    /// The public half, with the JWK's `kid`, `alg`, `use` and `key_ops`: what
    /// a verifier is given, and the key whose thumbprint names this one.
    public: Key,
    /// Private: owns `public`'s bytes.
    arena: std.heap.ArenaAllocator,

    /// Reads one private JWK. The document is read from a wiped copy and the
    /// private members decoded into wiped memory, both erased before this
    /// returns; nothing else holds them.
    pub fn parse(gpa: std.mem.Allocator, document: []const u8, options: PrivateOptions) PrivateError!PrivateKey {
        if (options.max_bytes.compare(.fromRaw(document.len)) == .lt) return error.TooLarge;
        var text = try aegis.SecretBytes.init(gpa, document.len);
        defer text.deinit(gpa);
        // glint-ignore: Z026 -- a fresh allocation of the document's length
        text.replace(document) catch unreachable;
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const parse_options: strand.json.ParseOptions = .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } };
        const w = strand.json.parseLeaky(Wire, arena.allocator(), text.expose(), parse_options) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidDocument,
        };
        if (std.mem.eql(u8, w.kty, "oct") or w.oth != null) return error.UnsupportedKey;
        // An AKP key's private member is `priv` (RFC 9964 §3), the others' `d`.
        const secret_member = (if (std.mem.eql(u8, w.kty, "AKP")) w.priv else w.d) orelse return error.NotPrivate;

        // The public half, through the same checks a key set's keys get.
        var public_wire = w;
        public_wire.d = null;
        public_wire.p = null;
        public_wire.q = null;
        public_wire.dp = null;
        public_wire.dq = null;
        public_wire.qi = null;
        public_wire.priv = null;
        var why: Skip = undefined;
        var no_secrets: Secrets = .{ .storage = &.{} };
        var public = read(arena.allocator(), public_wire, .{ .purpose = options.purpose, .secrets = false, .min_rsa_bits = options.min_rsa_bits }, &no_secrets, &why) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Skipped => return switch (why) {
                .unsupported => error.UnsupportedKey,
                .not_for_signatures => error.NotForSigning,
                .not_for_encryption => error.NotForDecryption,
                .algorithm => error.InvalidAlgorithm,
                // unreachable: no set, no secret, no private member
                .secret, .private, .duplicate => unreachable,
                .invalid => error.InvalidKey,
            },
        };
        switch (options.purpose) {
            .signatures => if (!public.sign) return error.NotForSigning,
            .encryption => if (!public.decrypt) return error.NotForDecryption,
        }
        // The kid borrowed the document, which is wiped on return.
        if (public.kid) |kid| public.kid = try arena.allocator().dupe(u8, kid);

        const d = rawText(secret_member) orelse return error.InvalidKey;
        const rsa_members = [_]?strand.json.Raw{ w.p, w.q, w.dp, w.dq, w.qi };
        var length = base64url.decodedLength(d) catch return error.InvalidKey;
        if (public.material == .rsa) for (rsa_members) |member| {
            const member_text = rawText(member orelse return error.UnsupportedKey) orelse return error.InvalidKey;
            length += base64url.decodedLength(member_text) catch return error.InvalidKey;
        };
        var numbers = try aegis.SecretBytes.init(gpa, length);
        defer numbers.deinit(gpa);
        // glint-ignore: Z026 -- the length is the capacity just allocated
        numbers.resizeWithinCapacity(length) catch unreachable;
        const storage = numbers.exposeMut();
        var used: usize = 0;
        const private_scalar = decodeInto(storage, &used, d) orelse return error.InvalidKey;
        const components: cloak.PrivateKey.Components = switch (public.material) {
            .ec => |ec| .{
                .ec = .{
                    .curve = switch (ec.curve) {
                        .p256 => .p256,
                        .p384 => .p384,
                        .p521 => .p521,
                    },
                    .d = private_scalar,
                    .public = ec.point,
                },
            },
            .okp => |okp| switch (okp.curve) {
                .ed25519 => .{ .ed25519 = .{ .seed = private_scalar, .public = okp.x } },
                .x25519 => .{ .x25519 = .{ .d = private_scalar, .public = okp.x } },
            },
            // The seed, the one private form RFC 9964 §4 defines; the public
            // key derived from it and compared with `pub`.
            .akp => |akp| .{ .mldsa = .{ .level = akp.level, .seed = private_scalar, .public = akp.public } },
            .rsa => |rsa| blk: {
                var members: [5][]const u8 = undefined;
                for (rsa_members, &members) |member, *out| out.* = decodeInto(storage, &used, rawText(member.?).?) orelse return error.InvalidKey;
                break :blk .{ .rsa = .{ .n = rsa.n, .e = rsa.e, .d = private_scalar, .p = members[0], .q = members[1], .dp = members[2], .dq = members[3], .qi = members[4] } };
            },
            // unreachable: `oct` is refused above
            .hmac => unreachable,
        };
        const key = cloak.PrivateKey.fromComponents(gpa, components) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidKey => error.InvalidKey,
            error.UnsupportedKey => error.UnsupportedKey,
        };
        return .{ .key = key, .public = public, .arena = arena };
    }

    /// `key`, a key cloak holds, described by its holder: `parse`'s twin for
    /// a key that was no JWK. The result holds the key too, so the caller
    /// releases its own.
    pub fn of(gpa: std.mem.Allocator, key: cloak.PrivateKey, about: About) AboutError!PrivateKey {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const public = try describe(arena.allocator(), key.publicKey(), about);
        return .{ .key = key.retain(), .public = public, .arena = arena };
    }

    /// A new key pair for one algorithm, bound to it, drawn by cloak from
    /// `io`'s secure randomness. `public` is what a verifier or a sender is
    /// given (`writeKey`, `writeSet`); `key` is what is kept, and written to be
    /// read again by `cloak.PrivateKey.encryptedPkcs8` or `pkcs8` and
    /// `encoded.privateKey`, or by `json` and `parse`.
    pub fn generate(gpa: std.mem.Allocator, io: std.Io, new: New) GenerateError!PrivateKey {
        const kind, var about: About = try new.kind();
        about.kid = new.kid;
        const key = try cloak.PrivateKey.generate(gpa, io, kind);
        defer key.deinit();
        return of(gpa, key, about) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            // The kind was chosen for the algorithm, and cloak checked the numbers.
            error.UnsupportedKey, error.InvalidAlgorithm, error.InvalidKey => error.GenerationFailed,
        };
    }

    /// The key as a private JWK, what `parse` reads: `writeKey`'s members and
    /// the private ones after them, in a secret's type the caller releases
    /// (`deinit(gpa)`). For a program that takes keys in no other form; to
    /// keep one, `cloak.PrivateKey.encryptedPkcs8` puts it under a passphrase.
    pub fn json(private: *const PrivateKey, gpa: std.mem.Allocator) JsonError!aegis.SecretBytes {
        var numbers = try private.key.components(gpa);
        defer numbers.deinit(gpa);
        var document: aegis.SecretBytes = try .init(gpa, 512);
        errdefer document.deinit(gpa);
        var into: aegis.SecretBytes.Writer = .init(&document, gpa);
        writePrivate(&into.interface, private.public, numbers.numbers) catch |err| return switch (err) {
            // What the writer lacks is memory: it writes nowhere else.
            error.WriteFailed => error.OutOfMemory,
            error.InvalidKid => error.InvalidKid,
            // unreachable: a private key's public half is no secret
            error.NotPublic => unreachable,
        };
        return document;
    }

    pub fn deinit(private: *PrivateKey) void {
        private.key.deinit();
        private.arena.deinit();
        private.* = undefined;
    }
};

/// Why no private JWK was written.
pub const JsonError = error{
    /// An ML-DSA key read in its expanded form: a JWK holds the seed (RFC 9964
    /// §4), which that form does not give.
    UnsupportedKey,
    /// The `kid` is not UTF-8, which JSON cannot hold.
    InvalidKid,
} || std.mem.Allocator.Error;

/// The key `PrivateKey.generate` makes.
pub const New = struct {
    algorithm: For,
    /// As `About.kid`: null names the key by its thumbprint.
    kid: ?[]const u8 = null,
    /// An RSA key's modulus.
    rsa: cloak.PrivateKey.RsaSize = .@"2048",
    /// The curve of a key for ECDH-ES.
    curve: AgreementCurve = .p256,

    /// What the key is for: signing, or being encrypted to.
    pub const For = union(enum) { signature: Algorithm, key_management: KeyManagement };

    /// The curves ECDH-ES agrees on (RFC 7518 §4.6, RFC 8037 §3.2).
    pub const AgreementCurve = enum { p256, p384, p521, x25519 };

    fn kind(new: New) error{SecretKey}!struct { cloak.PrivateKey.Kind, About } {
        switch (new.algorithm) {
            .signature => |alg| {
                const about: About = .{ .algorithm = alg };
                return switch (alg) {
                    .hs256, .hs384, .hs512 => error.SecretKey,
                    .rs256, .rs384, .rs512, .ps256, .ps384, .ps512 => .{ .{ .rsa = new.rsa }, about },
                    .es256 => .{ .p256, about },
                    .es384 => .{ .p384, about },
                    .es512 => .{ .p521, about },
                    .eddsa, .ed25519 => .{ .ed25519, about },
                    .ml_dsa_44 => .{ .mldsa44, about },
                    .ml_dsa_65 => .{ .mldsa65, about },
                    .ml_dsa_87 => .{ .mldsa87, about },
                };
            },
            .key_management => |alg| {
                const about: About = .{ .purpose = .encryption, .management = alg };
                return switch (alg.kind()) {
                    .rsa => .{ .{ .rsa = new.rsa }, about },
                    .agreement => switch (new.curve) {
                        .p256 => .{ .p256, about },
                        .p384 => .{ .p384, about },
                        .p521 => .{ .p521, about },
                        .x25519 => .{ .x25519, about },
                    },
                    .wrap, .gcm_wrap, .direct, .password => error.SecretKey,
                };
            },
        }
    }
};

/// Why no key was made.
pub const GenerateError = error{
    /// The algorithm takes a shared secret and no key pair: an HMAC secret is
    /// as many random bytes as its hash (RFC 7518 §3.2), the caller's to draw
    /// and share.
    SecretKey,
    /// The system's secure random source failed.
    EntropyUnavailable,
    /// The random source gave no key: it is not random.
    GenerationFailed,
} || std.mem.Allocator.Error || std.Io.Cancelable;

/// A member's base64url text, read in place: the JSON string's contents when
/// it has no escape (no key member needs one), else null.
fn rawText(raw: strand.json.Raw) ?[]const u8 {
    const bytes = raw.bytes;
    if (bytes.len < 2 or bytes[0] != '"' or bytes[bytes.len - 1] != '"') return null;
    const text = bytes[1 .. bytes.len - 1];
    if (std.mem.findScalar(u8, text, '\\') != null) return null;
    return text;
}

/// `text` decoded into `storage` at `used.*`, which moves past it.
fn decodeInto(storage: []u8, used: *usize, text: []const u8) ?[]const u8 {
    const decoded = base64url.decode(storage[used.*..], text) catch return null;
    used.* += decoded.len;
    return decoded;
}

/// Whether another entry has the same `kid` and `kty` as `wires[i]`.
fn duplicated(wires: []const Wire, i: usize) bool {
    const kid = wires[i].kid orelse return false;
    for (wires, 0..) |other, j| {
        if (j == i) continue;
        const other_kid = other.kid orelse continue;
        if (std.mem.eql(u8, kid, other_kid) and std.mem.eql(u8, wires[i].kty, other.kty)) return true;
    }
    return false;
}

const ReadError = error{Skipped} || std.mem.Allocator.Error;

/// What `read` takes from a set's or a private key's options.
const Reading = struct { purpose: Purpose, secrets: bool, min_rsa_bits: u16 };

/// Where `oct` keys' bytes are decoded: the set's wiped storage.
const Secrets = struct { storage: []u8, used: usize = 0 };

fn skip(reason: *Skip, why: Skip) error{Skipped} {
    reason.* = why;
    return error.Skipped;
}

/// `w` as a public key (or a secret one when `options.secrets`), or
/// `error.Skipped` with the reason in `why`.
fn read(arena: std.mem.Allocator, w: Wire, options: Reading, secrets: *Secrets, why: *Skip) ReadError!Key {
    var key: Key = .{ .material = undefined, .kid = w.kid };
    const signatures = options.purpose == .signatures;
    try readUse(w, signatures, &key, why);
    const private = w.d != null or w.p != null or w.q != null or w.dp != null or w.dq != null or w.qi != null or w.oth != null or w.priv != null;
    if (std.mem.eql(u8, w.kty, "RSA")) {
        if (private) return skip(why, .private);
        const n = try decodeMember(arena, w.n) orelse return skip(why, .invalid);
        const e = try decodeMember(arena, w.e) orelse return skip(why, .invalid);
        key.material = try judge(.{ .rsa = .{ .modulus = n, .exponent = e } }, options.purpose, options.min_rsa_bits, why);
    } else if (std.mem.eql(u8, w.kty, "EC")) {
        if (private) return skip(why, .private);
        const crv = w.crv orelse return skip(why, .invalid);
        const curve: Key.Curve = if (std.mem.eql(u8, crv, "P-256")) .p256 else if (std.mem.eql(u8, crv, "P-384")) .p384 else if (std.mem.eql(u8, crv, "P-521")) .p521 else return skip(why, .unsupported);
        const width: usize = switch (curve) {
            .p256 => 32,
            .p384 => 48,
            .p521 => 66,
        };
        const x = try decodeMember(arena, w.x) orelse return skip(why, .invalid);
        const y = try decodeMember(arena, w.y) orelse return skip(why, .invalid);
        // Exactly the field's width (RFC 7518 §6.2.1.2-3).
        if (x.len != width or y.len != width) return skip(why, .invalid);
        const point = try arena.alloc(u8, 1 + 2 * width);
        point[0] = 4;
        @memcpy(point[1..][0..width], x);
        @memcpy(point[1 + width ..], y);
        key.material = try judge(.{ .ec = .{ .curve = curve, .bytes = point } }, options.purpose, options.min_rsa_bits, why);
    } else if (std.mem.eql(u8, w.kty, "OKP")) {
        if (private) return skip(why, .private);
        const crv = w.crv orelse return skip(why, .invalid);
        const curve: Key.OkpCurve = if (signatures and std.mem.eql(u8, crv, "Ed25519")) .ed25519 else if (!signatures and std.mem.eql(u8, crv, "X25519")) .x25519 else return skip(why, .unsupported);
        const x = try decodeMember(arena, w.x) orelse return skip(why, .invalid);
        key.material = try judge(switch (curve) {
            .ed25519 => .{ .ed25519 = x },
            .x25519 => .{ .x25519 = x },
        }, options.purpose, options.min_rsa_bits, why);
    } else if (std.mem.eql(u8, w.kty, "AKP")) {
        if (!signatures) return skip(why, .unsupported);
        if (private) return skip(why, .private);
        // `alg` is required (RFC 9964 §3): the key is for that algorithm alone.
        const alg = Algorithm.parse(w.alg orelse return skip(why, .invalid)) orelse return skip(why, .unsupported);
        const level = alg.mldsa() orelse return skip(why, .algorithm);
        const public = try decodeMember(arena, w.@"pub") orelse return skip(why, .invalid);
        key.material = try judge(.{ .mldsa = .{ .level = level, .bytes = public } }, options.purpose, options.min_rsa_bits, why);
    } else if (std.mem.eql(u8, w.kty, "oct")) {
        if (!options.secrets) return skip(why, .secret);
        const k = rawText(w.k orelse return skip(why, .invalid)) orelse return skip(why, .invalid);
        const length = base64url.decodedLength(k) catch return skip(why, .invalid);
        if (length == 0) return skip(why, .invalid);
        const storage = secrets.storage[secrets.used..][0..length];
        const secret = base64url.decode(storage, k) catch return skip(why, .invalid);
        secrets.used += length;
        if (secret.len == 0) return skip(why, .invalid);
        key.material = .{ .hmac = secret };
    } else return skip(why, .unsupported);
    if (w.alg) |name| {
        if (signatures) {
            const alg = Algorithm.parse(name) orelse return skip(why, .algorithm);
            try bindSignature(&key, alg, why);
        } else if (KeyManagement.parse(name)) |alg| {
            try bindManagement(&key, alg, why);
        } else if (ContentEncryption.parse(name)) |enc| {
            // A content key itself (`dir`), of that content's length.
            if (key.material != .hmac or key.material.hmac.len != enc.keyLength()) return skip(why, .algorithm);
            key.content = enc;
        } else return skip(why, .algorithm);
    }
    return key;
}

/// A public key's numbers as the material of a key for `purpose`: what a
/// JWK's members, a certificate's key and a key made here are all held to.
/// The material borrows the numbers.
fn judge(public: cloak.certificates.certificate.PublicKey, purpose: Purpose, min_rsa_bits: u16, why: *Skip) error{Skipped}!Key.Material {
    const checks = cloak.certificates.certificate.Algorithm;
    const signatures = purpose == .signatures;
    switch (public) {
        .rsa => |rsa| {
            // cloak's checks for every RSA public key: minimal integers (RFC
            // 7518 §6.3.1.1), 2048 to 4096 bits, an odd exponent of 3 to
            // 2^32-1, no ROCA fingerprint (CVE-2017-15361).
            checks.checkRsa(rsa.modulus, rsa.exponent) catch |err| switch (err) {
                error.InvalidPublicKey => return skip(why, .invalid),
            };
            if (bitLength(rsa.modulus) < min_rsa_bits) return skip(why, .invalid);
            return .{ .rsa = .{ .n = rsa.modulus, .e = rsa.exponent } };
        },
        .ec => |ec| {
            // cloak's checks for every EC public key: uncompressed, on the
            // curve, not the identity.
            checks.checkEc(ec.curve, ec.bytes) catch |err| switch (err) {
                error.InvalidPublicKey => return skip(why, .invalid),
            };
            return .{ .ec = .{ .curve = ec.curve, .point = ec.bytes } };
        },
        .ed25519 => |x| {
            if (!signatures) return skip(why, .unsupported);
            if (x.len != 32) return skip(why, .invalid);
            // A canonical point of the prime-order subgroup.
            checks.checkEd25519(x[0..32]) catch |err| switch (err) {
                error.InvalidPublicKey => return skip(why, .invalid),
            };
            return .{ .okp = .{ .curve = .ed25519, .x = x } };
        },
        .x25519 => |x| {
            if (signatures) return skip(why, .unsupported);
            // Every 32 bytes are an X25519 key (RFC 7748 §5); an agreement
            // refuses the ones of small order.
            if (x.len != 32) return skip(why, .invalid);
            return .{ .okp = .{ .curve = .x25519, .x = x } };
        },
        .mldsa => |m| {
            if (!signatures) return skip(why, .unsupported);
            // FIPS 204's pkDecode takes any bytes of the level's length (RFC 9964 §7.3).
            if (m.bytes.len != checks.mldsaPublicKeyLength(m.level)) return skip(why, .invalid);
            return .{ .akp = .{ .level = m.level, .public = m.bytes } };
        },
    }
}

/// `alg` as the only algorithm `key` signs or verifies with, when its kind,
/// curve and level can.
fn bindSignature(key: *Key, alg: Algorithm, why: *Skip) error{Skipped}!void {
    if (alg.family() != std.meta.activeTag(key.material)) return skip(why, .algorithm);
    if (alg.curve()) |curve| if (key.material.ec.curve != curve) return skip(why, .algorithm);
    if (alg.mldsa()) |level| if (key.material.akp.level != level) return skip(why, .algorithm);
    key.alg = alg;
}

/// `alg` as the only key management `key` is used with, when its kind can.
fn bindManagement(key: *Key, alg: KeyManagement, why: *Skip) error{Skipped}!void {
    const fits = switch (alg.kind()) {
        .rsa => key.material == .rsa,
        .agreement => key.material == .ec or key.material == .okp,
        .wrap, .gcm_wrap => key.material == .hmac and key.material.hmac.len == alg.wrapLength().?,
        // `dir` with no content named: any content key's length.
        .direct => key.material == .hmac,
        .password => false,
    };
    if (!fits) return skip(why, .algorithm);
    key.management = alg;
}

/// A key for one purpose does nothing of the other's.
fn limitTo(key: *Key, purpose: Purpose) void {
    switch (purpose) {
        .signatures => {
            key.encrypt = false;
            key.decrypt = false;
        },
        .encryption => {
            key.verify = false;
            key.sign = false;
        },
    }
}

/// `use` and `key_ops` into `key` for the purpose read.
fn readUse(w: Wire, signatures: bool, key: *Key, why: *Skip) error{Skipped}!void {
    limitTo(key, if (signatures) .signatures else .encryption);
    if (w.use) |use| {
        if (std.mem.eql(u8, use, "sig")) {
            if (!signatures) return skip(why, .not_for_encryption);
            key.use = .sig;
        } else if (std.mem.eql(u8, use, "enc")) {
            if (signatures) return skip(why, .not_for_signatures);
            key.use = .enc;
        } else return skip(why, .invalid);
    }
    if (w.key_ops) |ops| {
        var verify = false;
        var sign = false;
        var encrypt = false;
        var decrypt = false;
        for (ops) |op| {
            if (std.mem.eql(u8, op, "verify")) verify = true;
            if (std.mem.eql(u8, op, "sign")) sign = true;
            if (std.mem.eql(u8, op, "encrypt") or std.mem.eql(u8, op, "wrapKey")) encrypt = true;
            if (std.mem.eql(u8, op, "decrypt") or std.mem.eql(u8, op, "unwrapKey")) decrypt = true;
            if (std.mem.eql(u8, op, "deriveKey") or std.mem.eql(u8, op, "deriveBits")) {
                encrypt = true;
                decrypt = true;
            }
        }
        if (signatures) {
            key.verify = verify;
            key.sign = sign;
            if (!verify and !sign) return skip(why, .not_for_signatures);
        } else {
            key.encrypt = encrypt;
            key.decrypt = decrypt;
            if (!encrypt and !decrypt) return skip(why, .not_for_encryption);
        }
    }
}

/// A member decoded, or null when it is missing or not base64url.
fn decodeMember(arena: std.mem.Allocator, member: ?[]const u8) std.mem.Allocator.Error!?[]const u8 {
    const text = member orelse return null;
    return base64url.decodeAlloc(arena, text) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

fn bitLength(big_endian: []const u8) usize {
    for (big_endian, 0..) |byte, i| {
        if (byte != 0) return (big_endian.len - i) * 8 - @clz(byte);
    }
    return 0;
}

/// Writes a public key as a JWK: its required members (RFC 7638 §3.2), in
/// lexicographic order. A secret (`oct`) key is not public.
pub fn writePublic(w: *std.Io.Writer, key: Key) (std.Io.Writer.Error || error{NotPublic})!void {
    if (key.material == .hmac) return error.NotPublic;
    try writeRequired(WriterSink{ .w = w }, key);
    try w.writeByte('}');
}

/// Why no key was written.
pub const WriteError = error{
    /// A secret (`oct`) key: nothing publishes one.
    NotPublic,
    /// The `kid` is not UTF-8, which JSON cannot hold.
    InvalidKid,
} || std.Io.Writer.Error;

/// Writes a public key as others are to read it: its required members, then
/// its `kid`, `use` and `alg` when it has them. A `Key` holds no private
/// number, so of a private key (`PrivateKey.public`) this is the half that
/// may be shown. `writePublic` writes the required members alone, as a
/// token's `jwk` has them.
pub fn writeKey(w: *std.Io.Writer, key: Key) WriteError!void {
    try writable(key);
    try writeDescribed(w, key);
}

/// Writes `{"keys":[...]}`, what a `jwks_uri` answers with, each key as
/// `writeKey` writes it. Nothing is written when one of them cannot be. Two
/// keys of one `kid` and kind are both left out by a careful reader
/// (`Skip.duplicate`): a new key needs a name of its own, which a thumbprint
/// is.
pub fn writeSet(w: *std.Io.Writer, keys: []const Key) WriteError!void {
    for (keys) |key| try writable(key);
    try w.writeAll("{\"keys\":[");
    for (keys, 0..) |key, i| {
        if (i != 0) try w.writeByte(',');
        try writeDescribed(w, key);
    }
    try w.writeAll("]}");
}

fn writable(key: Key) error{ NotPublic, InvalidKid }!void {
    if (key.material == .hmac) return error.NotPublic;
    if (key.kid) |kid| if (!std.unicode.utf8ValidateSlice(kid)) return error.InvalidKid;
}

fn writeDescribed(w: *std.Io.Writer, key: Key) WriteError!void {
    try writeMembers(w, key);
    try w.writeByte('}');
}

/// A private JWK (RFC 7518 §6.2.2, §6.3.2, RFC 8037 §2, RFC 9964 §4) and a
/// flush: `w` is a secret's own writer, and the numbers are encoded in it.
fn writePrivate(w: *std.Io.Writer, public: Key, numbers: cloak.PrivateKey.Components) WriteError!void {
    try writable(public);
    try writeMembers(w, public);
    switch (numbers) {
        .ec => |ec| try writeSecret(w, "d", ec.d),
        .ed25519 => |ed| try writeSecret(w, "d", ed.seed),
        .x25519 => |x| try writeSecret(w, "d", x.d),
        .mldsa => |m| try writeSecret(w, "priv", m.seed),
        .rsa => |rsa| {
            try writeSecret(w, "d", rsa.d);
            try writeSecret(w, "p", rsa.p);
            try writeSecret(w, "q", rsa.q);
            try writeSecret(w, "dp", rsa.dp);
            try writeSecret(w, "dq", rsa.dq);
            try writeSecret(w, "qi", rsa.qi);
        },
    }
    try w.writeByte('}');
    try w.flush();
}

/// One private member, encoded where it stays: no copy of it is left in a
/// frame.
fn writeSecret(w: *std.Io.Writer, name: []const u8, bytes: []const u8) std.Io.Writer.Error!void {
    try w.print(",\"{s}\":\"", .{name});
    _ = base64url.encodeInto(try w.writableSlice(base64url.encodedLength(bytes.len)), bytes);
    try w.writeByte('"');
}

/// The opening brace and the members `writeKey` writes: the caller closes it.
fn writeMembers(w: *std.Io.Writer, key: Key) WriteError!void {
    try writeRequired(WriterSink{ .w = w }, key);
    if (key.kid) |kid| {
        try w.writeAll(",\"kid\":");
        strand.json.writeString(w, kid, .refuse) catch |err| return switch (err) {
            error.WriteFailed => error.WriteFailed,
            error.InvalidUtf8 => error.InvalidKid,
        };
    }
    switch (key.use) {
        .any => {},
        .sig => try w.writeAll(",\"use\":\"sig\""),
        .enc => try w.writeAll(",\"use\":\"enc\""),
    }
    // An AKP key's `alg` is one of its required members.
    const alg: ?[]const u8 = if (key.material == .akp) null else if (key.alg) |a| a.name() else if (key.management) |m| m.name() else null;
    if (alg) |name| try w.print(",\"alg\":\"{s}\"", .{name});
}

pub const PublicError = error{
    /// Not one JSON object with a `kty`, or members that make no valid key.
    InvalidKey,
    /// A `kty` or `crv` clearance does not verify with.
    UnsupportedKey,
    /// Private members, or an `oct` key: not a public key.
    NotPublic,
    /// Read for signatures: `use` is `enc`, or `key_ops` does not allow
    /// verifying.
    NotForSignatures,
    /// Read for encryption: `use` is `sig`, or `key_ops` does not allow
    /// encrypting to the key.
    NotForEncryption,
    /// `alg` names an algorithm clearance does not have, or one the key
    /// cannot use.
    InvalidAlgorithm,
} || std.mem.Allocator.Error;

/// Reads one public JWK (a DPoP proof's `jwk`, a document's own key) into a
/// key whose bytes live in `arena`, through the checks a key set's keys
/// get. A key with private members or a secret one is refused, never read
/// as public.
pub fn readPublic(arena: std.mem.Allocator, document: []const u8, purpose: Purpose, min_rsa_bits: u16) PublicError!Key {
    const parse_options: strand.json.ParseOptions = .{ .ignore_unknown_fields = true, .limits = .{ .depth = 8 } };
    const w = strand.json.parseLeaky(Wire, arena, document, parse_options) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidKey,
    };
    var why: Skip = undefined;
    var no_secrets: Secrets = .{ .storage = &.{} };
    const key = read(arena, w, .{ .purpose = purpose, .secrets = false, .min_rsa_bits = min_rsa_bits }, &no_secrets, &why) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Skipped => return switch (why) {
            .unsupported => error.UnsupportedKey,
            .not_for_signatures => error.NotForSignatures,
            .not_for_encryption => error.NotForEncryption,
            .algorithm => error.InvalidAlgorithm,
            .secret, .private => error.NotPublic,
            // unreachable: one key, no set to share a kid with
            .duplicate => unreachable,
            .invalid => error.InvalidKey,
        },
    };
    switch (purpose) {
        .signatures => if (!key.verify) return error.NotForSignatures,
        .encryption => if (!key.encrypt) return error.NotForEncryption,
    }
    return key;
}

/// The JWK thumbprint of a key (RFC 7638): SHA-256 over its required members
/// in lexicographic order, without whitespace.
pub fn thumbprint(key: Key) [32]u8 {
    var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
    writeRequired(HashSink{ .hash = &hash }, key) catch |err| switch (err) {};
    hash.update("}");
    return hash.finalResult();
}

/// The thumbprint as a URI (RFC 9278):
/// `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` and its base64url.
pub fn writeThumbprintUri(w: *std.Io.Writer, key: Key) std.Io.Writer.Error!void {
    try w.writeAll("urn:ietf:params:oauth:jwk-thumbprint:sha-256:");
    try base64url.encode(w, &thumbprint(key));
}

/// Where `writeRequired` puts the members' bytes: a writer, which can fail.
const WriterSink = struct {
    w: *std.Io.Writer,

    const Error = std.Io.Writer.Error;

    fn put(s: WriterSink, bytes: []const u8) Error!void {
        return s.w.writeAll(bytes);
    }
};

/// Where `writeRequired` puts the members' bytes: a hash, which cannot.
const HashSink = struct {
    hash: *std.crypto.hash.sha2.Sha256,

    const Error = error{};

    fn put(s: HashSink, bytes: []const u8) Error!void {
        s.hash.update(bytes);
    }
};

/// The base64url encoding of `bytes`, put in chunks of whole groups.
fn putEncoded(sink: anytype, bytes: []const u8) @TypeOf(sink).Error!void {
    var encoded: [4 * 64]u8 = undefined;
    var rest = bytes;
    while (rest.len > 0) {
        const n = @min(rest.len, 3 * 64);
        try sink.put(base64url.encodeInto(&encoded, rest[0..n]));
        rest = rest[n..];
    }
}

/// The object's opening brace and the key's required members: the caller
/// closes it, after more members or none.
fn writeRequired(sink: anytype, key: Key) @TypeOf(sink).Error!void {
    switch (key.material) {
        .rsa => |rsa| {
            try sink.put("{\"e\":\"");
            try putEncoded(sink, rsa.e);
            try sink.put("\",\"kty\":\"RSA\",\"n\":\"");
            try putEncoded(sink, rsa.n);
            try sink.put("\"");
        },
        .ec => |ec| {
            const width = (ec.point.len - 1) / 2;
            try sink.put(switch (ec.curve) {
                .p256 => "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"",
                .p384 => "{\"crv\":\"P-384\",\"kty\":\"EC\",\"x\":\"",
                .p521 => "{\"crv\":\"P-521\",\"kty\":\"EC\",\"x\":\"",
            });
            try putEncoded(sink, ec.point[1..][0..width]);
            try sink.put("\",\"y\":\"");
            try putEncoded(sink, ec.point[1 + width ..]);
            try sink.put("\"");
        },
        .okp => |okp| {
            try sink.put(if (okp.curve == .ed25519) "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" else "{\"crv\":\"X25519\",\"kty\":\"OKP\",\"x\":\"");
            try putEncoded(sink, okp.x);
            try sink.put("\"");
        },
        // RFC 9964 §6: `alg`, `kty`, `pub`.
        .akp => |akp| {
            try sink.put("{\"alg\":\"");
            try sink.put(Algorithm.ofMlDsa(akp.level).name());
            try sink.put("\",\"kty\":\"AKP\",\"pub\":\"");
            try putEncoded(sink, akp.public);
            try sink.put("\"");
        },
        .hmac => |secret| {
            try sink.put("{\"k\":\"");
            try putEncoded(sink, secret);
            try sink.put("\",\"kty\":\"oct\"");
        },
    }
}

test {
    _ = @import("jwk_test.zig");
}
