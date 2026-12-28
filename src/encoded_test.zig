const std = @import("std");
const shake = @import("shakedown");
const expect = shake.expect;
const testdata = @import("testdata");
const cloak = @import("cloak");
const encoded = @import("encoded.zig");
const jwk = @import("jwk.zig");
const jws = @import("jws.zig");
const base64url = @import("base64url.zig");

const gpa = std.testing.allocator;
const io = std.testing.io;
const certificates = cloak.certificates;

/// RFC 8410 §10.1: an Ed25519 public key.
const ed25519_public =
    \\-----BEGIN PUBLIC KEY-----
    \\MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
    \\-----END PUBLIC KEY-----
    \\
;
/// Its 32 bytes: the base64 after SPKI's 12-byte head, which is 16 characters.
const ed25519_x = "Gb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE";
/// RFC 8410 §10.3: the private key of the same pair.
const ed25519_private =
    \\-----BEGIN PRIVATE KEY-----
    \\MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
    \\-----END PRIVATE KEY-----
    \\
;

fn expectX(key: @import("Key.zig")) !void {
    var text: [43]u8 = undefined;
    try std.testing.expectEqualStrings(ed25519_x, base64url.encodeInto(&text, key.material.okp.x));
}

test "RFC 8410: an Ed25519 key pair from PEM, its kid the thumbprint, one half verifying the other" {
    var public = try encoded.publicKey(gpa, .{ .pem = ed25519_public }, .{}, .{});
    defer public.deinit();
    try expectX(public.key);
    try expect.equal(.sig, public.key.use);
    var private = try encoded.privateKey(gpa, ed25519_private, .{}, .{});
    defer private.deinit();
    try expectX(private.public);
    var name: [43]u8 = undefined;
    _ = base64url.encodeInto(&name, &jwk.thumbprint(public.key));
    try std.testing.expectEqualStrings(&name, public.key.kid.?);
    try std.testing.expectEqualStrings(&name, private.public.kid.?);

    var token: std.Io.Writer.Allocating = .init(gpa);
    defer token.deinit();
    try jws.sign(gpa, io, &token.writer, .{ .kid = private.public.kid }, "{}", try .fromJwk(&private, null));
    var scratch: [4096]u8 = undefined;
    const verified = try jws.verify(token.written(), &.{public.key}, .{ .algorithms = &.{.eddsa} }, &scratch);
    try std.testing.expectEqualStrings("{}", verified.payload);
    // The algorithm list is still the verifier's.
    try expect.failure(error.AlgorithmNotAllowed, jws.verify(token.written(), &.{public.key}, .{ .algorithms = &.{.hs256} }, &scratch));
}

test "a P-256 key from DER is the point its SubjectPublicKeyInfo holds" {
    // RFC 7517 Appendix A.1's EC key.
    const x = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
    const y = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
    // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING { 04 x y } } (RFC 5480).
    var der: [91]u8 = undefined;
    const head = "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04";
    @memcpy(der[0..head.len], head);
    _ = try base64url.decode(der[head.len..][0..32], x);
    _ = try base64url.decode(der[head.len + 32 ..][0..32], y);
    var public = try encoded.publicKey(gpa, .{ .der = &der }, .{ .kid = "one", .algorithm = .es256 }, .{});
    defer public.deinit();
    try expect.equal(.p256, public.key.material.ec.curve);
    try expect.equalSlices(u8, der[head.len - 1 ..], public.key.material.ec.point);
    try std.testing.expectEqualStrings("one", public.key.kid.?);
    // Bound to its algorithm, and to its purpose.
    try expect.equal(.es256, public.key.alg.?);
    try std.testing.expect(!public.key.encrypt);
    try std.testing.expect(!public.key.fitsEncryption(.ecdh_es, .a128gcm));
    // An algorithm of another curve, family or purpose is no algorithm of this key.
    for ([_]jwk.About{
        .{ .algorithm = .es384 },
        .{ .algorithm = .rs256 },
        .{ .algorithm = .hs256 },
        .{ .management = .ecdh_es },
        .{ .purpose = .encryption, .algorithm = .es256 },
        .{ .purpose = .encryption, .management = .rsa_oaep_256 },
    }) |about| try expect.failure(error.InvalidAlgorithm, encoded.publicKey(gpa, .{ .der = &der }, about, .{}));
    // A point off the curve, and bytes that do not end where the key does.
    var off = der;
    off[der.len - 1] ^= 1;
    try expect.failure(error.InvalidKey, encoded.publicKey(gpa, .{ .der = &off }, .{}, .{}));
    try expect.failure(error.InvalidEncoding, encoded.publicKey(gpa, .{ .der = der[0 .. der.len - 1] }, .{}, .{}));
    try expect.failure(error.InvalidEncoding, encoded.publicKey(gpa, .{ .der = "" }, .{}, .{}));
    try expect.failure(error.TooLarge, encoded.publicKey(gpa, .{ .der = &der }, .{}, .{ .max_bytes = .literal("90B") }));
}

test "a key of the wrong kind for its purpose is refused" {
    try expect.failure(error.UnsupportedKey, encoded.publicKey(gpa, .{ .pem = ed25519_public }, .{ .purpose = .encryption }, .{}));
    try expect.failure(error.UnsupportedKey, encoded.privateKey(gpa, ed25519_private, .{ .purpose = .encryption }, .{}));
}

test "an RSA key shorter than the caller asks is refused, and a PSS key signs PSS alone" {
    var set = try jwk.KeySet.parse(gpa, testdata.file("vectors/rfc7520/3_3.rsa_public_key.json"), .{});
    defer set.deinit();
    const rsa = set.keys[0].material.rsa;
    var buffer: [certificates.certificate.Algorithm.max_public_key_info]u8 = undefined;
    const der = try certificates.certificate.Algorithm.encodePublicKey(.{ .rsa = .{ .modulus = rsa.n, .exponent = rsa.e } }, &buffer);
    var public = try encoded.publicKey(gpa, .{ .der = der }, .{ .algorithm = .rs256 }, .{});
    defer public.deinit();
    try expect.equalSlices(u8, rsa.n, public.key.material.rsa.n);
    // The cookbook's key has 2048 bits.
    try expect.failure(error.InvalidKey, encoded.publicKey(gpa, .{ .der = der }, .{ .min_rsa_bits = 3072 }, .{}));

    // The same numbers under id-RSASSA-PSS (RFC 4055 §1.2), as a parser gives them.
    var pss: certificates.certificate.PublicKey = .{ .rsa = .{ .modulus = rsa.n, .exponent = rsa.e, .pss_only = true } };
    try expect.failure(error.InvalidAlgorithm, jwk.PublicKey.of(gpa, pss, .{}));
    try expect.failure(error.InvalidAlgorithm, jwk.PublicKey.of(gpa, pss, .{ .algorithm = .rs256 }));
    try expect.failure(error.UnsupportedKey, jwk.PublicKey.of(gpa, pss, .{ .purpose = .encryption }));
    var any_hash = try jwk.PublicKey.of(gpa, pss, .{ .algorithm = .ps384 });
    any_hash.deinit();
    pss.rsa.pss = .{ .hash = .sha256, .mgf_hash = .sha256, .salt_length = 32 };
    try expect.failure(error.InvalidAlgorithm, jwk.PublicKey.of(gpa, pss, .{ .algorithm = .ps384 }));
    var named = try jwk.PublicKey.of(gpa, pss, .{ .algorithm = .ps256 });
    defer named.deinit();
    try std.testing.expect(!named.key.fits(.rs256));
}

/// A self-signed certificate about `key` with `usage`, in DER.
fn certificateOf(key: cloak.PrivateKey, usage: ?certificates.template.KeyUsage) ![]u8 {
    var buffer: [cloak.PrivateKey.max_public_key_info]u8 = undefined;
    return certificates.issue(gpa, io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "signer.example" }} },
        .not_before = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s },
        .not_after = .{ .nanoseconds = 1_900_000_000 * std.time.ns_per_s },
        .key_usage = usage,
    }, key.publicKeyInfo(&buffer), .{ .key = key });
}

test "a certificate gives its key, held to its keyUsage" {
    const key = try cloak.PrivateKey.generate(gpa, io, .p256);
    defer key.deinit();
    const signing = try certificateOf(key, .{ .digital_signature = true });
    defer gpa.free(signing);
    var public = try encoded.certificateKey(gpa, .{ .der = signing }, .{ .algorithm = .es256 }, .{});
    defer public.deinit();
    try expect.equalSlices(u8, key.publicKey().ec.bytes, public.key.material.ec.point);
    try expect.failure(error.KeyUsage, encoded.certificateKey(gpa, .{ .der = signing }, .{ .purpose = .encryption }, .{}));

    const agreeing = try certificateOf(key, .{ .key_agreement = true });
    defer gpa.free(agreeing);
    try expect.failure(error.KeyUsage, encoded.certificateKey(gpa, .{ .der = agreeing }, .{}, .{}));
    var encrypting = try encoded.certificateKey(gpa, .{ .der = agreeing }, .{ .purpose = .encryption }, .{});
    encrypting.deinit();

    // Without the extension a certificate keeps its key from nothing.
    const silent = try certificateOf(key, null);
    defer gpa.free(silent);
    var either = try encoded.certificateKey(gpa, .{ .der = silent }, .{}, .{});
    either.deinit();
    // A certificate is no bare public key, nor the other way round.
    try expect.failure(error.InvalidEncoding, encoded.publicKey(gpa, .{ .der = silent }, .{}, .{}));
    var buffer: [cloak.PrivateKey.max_public_key_info]u8 = undefined;
    try expect.failure(error.InvalidEncoding, encoded.certificateKey(gpa, .{ .der = key.publicKeyInfo(&buffer) }, .{}, .{}));
}

test "a text with no key, several, or a private one is refused by name" {
    try expect.failure(error.NoKey, encoded.publicKey(gpa, .{ .pem = ed25519_private }, .{}, .{}));
    try expect.failure(error.NoKey, encoded.certificateKey(gpa, .{ .pem = ed25519_public }, .{}, .{}));
    try expect.failure(error.SeveralKeys, encoded.publicKey(gpa, .{ .pem = ed25519_public ++ ed25519_public }, .{}, .{}));
    try expect.failure(error.InvalidEncoding, encoded.publicKey(gpa, .{ .pem = "-----BEGIN PUBLIC KEY-----\nMCow" }, .{}, .{}));
    try expect.failure(error.TooLarge, encoded.publicKey(gpa, .{ .pem = ed25519_public }, .{}, .{ .max_bytes = .literal("64B") }));
    // A public key is no private one.
    try std.testing.expect(std.meta.isError(encoded.privateKey(gpa, ed25519_public, .{}, .{})));
    try expect.failure(error.TooLarge, encoded.privateKey(gpa, ed25519_private, .{}, .{ .max_bytes = .literal("64B") }));
}

test "a private key written under a passphrase is read back with it alone" {
    const key = try cloak.PrivateKey.generate(gpa, io, .p384);
    defer key.deinit();
    const sealed = try key.encryptedPkcs8(gpa, io, "correct horse", .{});
    defer gpa.free(sealed);
    var private = try encoded.privateKey(gpa, sealed, .{ .algorithm = .es384 }, .{ .passphrase = "correct horse" });
    defer private.deinit();
    try expect.equalSlices(u8, key.publicKey().ec.bytes, private.public.material.ec.point);
    try expect.failure(error.PassphraseRequired, encoded.privateKey(gpa, sealed, .{}, .{}));
    try expect.failure(error.WrongPassphrase, encoded.privateKey(gpa, sealed, .{}, .{ .passphrase = "wrong" }));
}

test "a key's reading fails for memory as memory, and leaks nothing" {
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn read(failing: std.mem.Allocator) !void {
            var public = try encoded.publicKey(failing, .{ .pem = ed25519_public }, .{ .kid = "k" }, .{});
            public.deinit();
            var private = try encoded.privateKey(failing, ed25519_private, .{}, .{});
            private.deinit();
        }
    }.read, .{});
}

const Seeds = struct { public: []const u8, certificate: []const u8 };

fn anyKeyBytes(case: Seeds, c: *shake.Case) !void {
    var buffer: [2048]u8 = undefined;
    const input = shake.gen.mutated(c.source, &buffer, &.{ case.public, case.certificate, ed25519_public });
    for ([_]encoded.Source{ .{ .der = input }, .{ .pem = input } }) |source| {
        for ([_]jwk.Purpose{ .signatures, .encryption }) |purpose| {
            for ([_]bool{ false, true }) |from_certificate| {
                const read = if (from_certificate) encoded.certificateKey(gpa, source, .{ .purpose = purpose }, .{}) else encoded.publicKey(gpa, source, .{ .purpose = purpose }, .{});
                var key = read catch continue;
                defer key.deinit();
                // Whatever was read is a public key, for its purpose alone.
                if (key.key.material == .hmac) return error.SecretKey;
                if (key.key.verify and key.key.encrypt) return error.TwoPurposes;
            }
        }
    }
}

test "any bytes are a public key for one purpose, or refused" {
    const key = try cloak.PrivateKey.generate(gpa, io, .p256);
    defer key.deinit();
    var buffer: [cloak.PrivateKey.max_public_key_info]u8 = undefined;
    const certificate = try certificateOf(key, .{ .digital_signature = true });
    defer gpa.free(certificate);
    try shake.check(gpa, Seeds{ .public = key.publicKeyInfo(&buffer), .certificate = certificate }, anyKeyBytes, .{});
}
