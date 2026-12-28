//! Keys from the encodings the rest of the world keeps them in: a public
//! key's SubjectPublicKeyInfo, a certificate, a private key's PKCS#8, PKCS#1
//! or SEC 1, each as PEM or DER. cloak reads the bytes; what the key may then
//! do is decided as a JWK's is, from what its holder says of it
//! (`jwk.About`) and never from a token.
//!
//! None of these gives an HMAC secret: a public key's bytes used as one is
//! how a token signed with a public key passes for the owner's.
const std = @import("std");
const cloak = @import("cloak");
const jwk = @import("jwk.zig");

const certificates = cloak.certificates;

/// The bytes of a public key or a certificate, and how they are written.
pub const Source = union(enum) {
    /// PEM (RFC 7468): the file's one `PUBLIC KEY` or `CERTIFICATE` block.
    /// Blocks of other labels beside it are passed over.
    pem: []const u8,
    /// DER, one element and nothing after it.
    der: []const u8,
};

/// How much of a file is read.
pub const Limits = struct {
    /// The longest text or element. A certificate is at most 64 KiB whatever
    /// this says.
    max_bytes: jwk.Bytes = .literal("64KiB"),
};

pub const Error = error{
    /// Not sound PEM or DER, or not the structure asked for.
    InvalidEncoding,
    TooLarge,
    /// The text has no block of the label asked for.
    NoKey,
    /// The text has more than one: which was meant is the caller's to say. Of
    /// a chain's file, `cloak.certificates.pem.all` gives each certificate.
    SeveralKeys,
} || jwk.AboutError;

/// A public key from its SubjectPublicKeyInfo (`PUBLIC KEY`, what `openssl
/// pkey -pubout` writes), described by `about`.
pub fn publicKey(gpa: std.mem.Allocator, source: Source, about: jwk.About, limits: Limits) Error!jwk.PublicKey {
    var block: ?certificates.pem.Block = null;
    defer if (block) |*b| b.deinit(gpa);
    const der = try derOf(gpa, source, .public_key, limits, &block);
    const public = certificates.certificate.parsePublicKey(der) catch |err| return switch (err) {
        error.InvalidDer, error.DerLimit => error.InvalidEncoding,
        error.UnsupportedAlgorithm => error.UnsupportedKey,
        error.InvalidPublicKey => error.InvalidKey,
    };
    return jwk.PublicKey.of(gpa, public, about);
}

/// Why a certificate gave no key.
pub const CertificateError = error{
    /// The certificate keeps its key from the purpose (its keyUsage, RFC 5280
    /// §4.2.1.3): it has neither digitalSignature nor nonRepudiation for
    /// signatures, or not keyEncipherment (RSA) or keyAgreement (EC, X25519)
    /// for encryption.
    KeyUsage,
} || Error;

/// The public key a certificate carries, described by `about` and held to the
/// certificate's keyUsage.
///
/// The key and nothing else: not that the certificate was issued by anyone,
/// is within its dates, was not revoked, or belongs to whom it names. A
/// certificate anyone can write gives a key too. Whoever relies on the names
/// in it verifies its chain first (`cloak.certificates.verify` with a
/// `Trust`), and one taken from a token's `x5c` proves nothing by being there.
pub fn certificateKey(gpa: std.mem.Allocator, source: Source, about: jwk.About, limits: Limits) CertificateError!jwk.PublicKey {
    var block: ?certificates.pem.Block = null;
    defer if (block) |*b| b.deinit(gpa);
    const der = try derOf(gpa, source, .certificate, limits, &block);
    const certificate = certificates.certificate.parse(der, .{}) catch |err| return switch (err) {
        error.UnsupportedAlgorithm => error.UnsupportedKey,
        error.InvalidPublicKey => error.InvalidKey,
        // Every other refusal: the bytes are no certificate cloak reads whole.
        else => error.InvalidEncoding,
    };
    if (certificate.x509(key_usage_id)) |usage| {
        const allowed = certificates.certificate.Extensions.keyUsage(usage.value) catch |err| switch (err) {
            // `parse` checked the extension's value.
            else => return error.InvalidEncoding,
        };
        if (allowed & usageFor(certificate.public_key, about.purpose) == 0) return error.KeyUsage;
    }
    return jwk.PublicKey.of(gpa, certificate.public_key, about);
}

/// id-ce-keyUsage, 2.5.29.15 (RFC 5280 §4.2.1.3).
const key_usage_id = 15;

/// The keyUsage bits, any of which lets a key serve `purpose`: bit n of the
/// mask is the extension's bit n.
fn usageFor(key: certificates.certificate.PublicKey, purpose: jwk.Purpose) u16 {
    const digital_signature: u16 = 1 << 0;
    const non_repudiation: u16 = 1 << 1;
    const key_encipherment: u16 = 1 << 2;
    const key_agreement: u16 = 1 << 4;
    return switch (purpose) {
        .signatures => digital_signature | non_repudiation,
        // OAEP wraps the content key; an agreement derives it.
        .encryption => if (key == .rsa) key_encipherment else key_agreement,
    };
}

/// How a private key's file is read.
pub const PrivateOptions = struct {
    /// What an encrypted key (`ENCRYPTED PRIVATE KEY`) is encrypted under.
    passphrase: ?[]const u8 = null,
    /// The longest text or element read.
    max_bytes: jwk.Bytes = .literal("64KiB"),
};

pub const PrivateError = error{
    /// Not sound PEM or DER, or no private key in it.
    InvalidEncoding,
    TooLarge,
    /// The key is encrypted, and no passphrase was given.
    PassphraseRequired,
    /// The passphrase does not open the key.
    WrongPassphrase,
    /// A cipher or key derivation cloak does not read, or one that asks for
    /// more work than it allows.
    UnsupportedEncryption,
} || jwk.AboutError;

/// A private key from PEM or DER, described by `about`: PKCS#8 (`PRIVATE KEY`,
/// `ENCRYPTED PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`) or SEC 1 (`EC PRIVATE
/// KEY`). What `cloak.PrivateKey.pkcs8` and `encryptedPkcs8` write is read
/// back here. `jws.Signer.fromJwk` signs with it, `jwe.DecryptionKey.fromJwk` decrypts.
pub fn privateKey(gpa: std.mem.Allocator, bytes: []const u8, about: jwk.About, options: PrivateOptions) PrivateError!jwk.PrivateKey {
    const key = cloak.PrivateKey.parse(gpa, bytes, .{ .passphrase = options.passphrase, .bytes = options.max_bytes }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InputLimit => error.TooLarge,
        error.PasswordRequired => error.PassphraseRequired,
        error.BadPassword => error.WrongPassphrase,
        error.UnsupportedEncryption, error.KdfLimit => error.UnsupportedEncryption,
        error.UnsupportedKey => error.UnsupportedKey,
        error.InvalidKey => error.InvalidKey,
        error.InvalidDer, error.DerLimit, error.InvalidPem, error.InvalidCiphertext => error.InvalidEncoding,
    };
    defer key.deinit();
    return jwk.PrivateKey.of(gpa, key, about);
}

/// The DER of `source`: the text's one block of `kind`, held in `block` for
/// the caller to release, or the bytes as given.
fn derOf(gpa: std.mem.Allocator, source: Source, kind: certificates.pem.Kind, limits: Limits, block: *?certificates.pem.Block) Error![]const u8 {
    const text = switch (source) {
        .der => |der| {
            if (limits.max_bytes.compare(.fromRaw(der.len)) == .lt) return error.TooLarge;
            return der;
        },
        .pem => |text| text,
    };
    block.* = certificates.pem.one(gpa, text, kind, .{ .bytes = limits.max_bytes, .block_bytes = limits.max_bytes }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InputLimit => error.TooLarge,
        error.InvalidPem => error.InvalidEncoding,
        error.NoBlock => error.NoKey,
        error.SeveralBlocks => error.SeveralKeys,
    };
    return block.*.?.der();
}

test {
    _ = @import("encoded_test.zig");
}
