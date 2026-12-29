const std = @import("std");
const expect = @import("shakedown").expect;
const testdata = @import("testdata");
const jwk = @import("jwk.zig");
const base64url = @import("base64url.zig");

const gpa = std.testing.allocator;

const rfc7638_n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

fn thumbprintText(key: @import("Key.zig")) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try base64url.encode(&out.writer, &jwk.thumbprint(key));
    return out.toOwnedSlice();
}

test "RFC 7638 3.1 and RFC 8037 A.3: thumbprints of an RSA and an Ed25519 key" {
    var set = try jwk.KeySet.parse(gpa, "{\"kty\":\"RSA\",\"n\":\"" ++ rfc7638_n ++ "\",\"e\":\"AQAB\",\"alg\":\"RS256\",\"kid\":\"2011-04-29\"}", .{});
    defer set.deinit();
    try expect.equal(@as(usize, 1), set.keys.len);
    const rsa = try thumbprintText(set.keys[0]);
    defer gpa.free(rsa);
    try std.testing.expectEqualStrings("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", rsa);
    var ed = try jwk.KeySet.parse(gpa, "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}", .{});
    defer ed.deinit();
    const okp = try thumbprintText(ed.keys[0]);
    defer gpa.free(okp);
    try std.testing.expectEqualStrings("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", okp);
    var uri: std.Io.Writer.Allocating = .init(gpa);
    defer uri.deinit();
    try jwk.writeThumbprintUri(&uri.writer, ed.keys[0]);
    try std.testing.expectEqualStrings("urn:ietf:params:oauth:jwk-thumbprint:sha-256:kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", uri.written());
}

test "RFC 7520 3.3: the cookbook's RSA public key is read with its kid and use" {
    var set = try jwk.KeySet.parse(gpa, testdata.file("vectors/rfc7520/3_3.rsa_public_key.json"), .{});
    defer set.deinit();
    try expect.equal(@as(usize, 1), set.keys.len);
    try std.testing.expectEqualStrings("bilbo.baggins@hobbiton.example", set.keys[0].kid.?);
    try expect.equal(.sig, set.keys[0].use);
}

test "RFC 7520 3.1: a P-521 key is read, its 66-byte coordinates one SEC 1 point" {
    var set = try jwk.KeySet.parse(gpa, testdata.file("vectors/rfc7520/3_1.ec_public_key.json"), .{});
    defer set.deinit();
    try expect.equal(@as(usize, 1), set.keys.len);
    try expect.equal(@as(u16, 0), set.skipped.get(.unsupported));
    const ec = set.keys[0].material.ec;
    try expect.equal(.p521, ec.curve);
    try expect.equal(@as(usize, 1 + 2 * 66), ec.point.len);
    try expect.equal(@as(u8, 0x04), ec.point[0]);
}

test "an Ed25519 key of small order is no key" {
    // y = 0, a point of order 4; y = 1, the identity.
    const doc =
        \\{"keys":[
        \\ {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        \\ {"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        \\ {"kty":"OKP","crv":"Ed25519","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
        \\]}
    ;
    var set = try jwk.KeySet.parse(gpa, doc, .{});
    defer set.deinit();
    try expect.equal(@as(usize, 1), set.keys.len);
    try expect.equal(@as(u16, 2), set.skipped.get(.invalid));
}

test "a set keeps the keys it can use and counts the rest by reason" {
    const doc =
        \\{"keys":[
        \\ {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"ed"},
        \\ {"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"},
        \\ {"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"},
        \\ {"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"},
        \\ {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","use":"enc"},
        \\ {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"},
        \\ {"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","alg":"HS256"}
        \\]}
    ;
    var set = try jwk.KeySet.parse(gpa, doc, .{});
    defer set.deinit();
    try expect.equal(@as(usize, 1), set.keys.len);
    try std.testing.expectEqualStrings("ed", set.keys[0].kid.?);
    try expect.equal(@as(u16, 1), set.skipped.get(.unsupported));
    try expect.equal(@as(u16, 1), set.skipped.get(.secret));
    try expect.equal(@as(u16, 1), set.skipped.get(.invalid));
    try expect.equal(@as(u16, 1), set.skipped.get(.not_for_signatures));
    try expect.equal(@as(u16, 1), set.skipped.get(.private));
    try expect.equal(@as(u16, 1), set.skipped.get(.algorithm));
    try expect.failure(error.InvalidDocument, jwk.KeySet.parse(gpa, "[1,2]", .{}));
    try expect.failure(error.TooLarge, jwk.KeySet.parse(gpa, doc, .{ .max_bytes = .literal("100B") }));
}

test "a key set's reading fails for memory as memory, never by leaving keys out" {
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(a: std.mem.Allocator) !void {
            var set = try jwk.KeySet.parse(a, "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"" ++ rfc7638_n ++ "\",\"e\":\"AQAB\"},{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}", .{});
            defer set.deinit();
            if (set.keys.len != 2) return error.KeysLeftOut;
        }
    }.run, .{});
}

test "RFC 9964: an AKP key is kept only with its ML-DSA alg and a public key of that level's length, for signatures" {
    // ML-DSA-44's public key is 1312 bytes: 1750 base64url characters.
    const pub44: [1750]u8 = @splat('A');
    const doc =
        \\{"keys":[
        \\ {"kty":"AKP","alg":"ML-DSA-44","kid":"kept","pub":"
    ++ pub44 ++
        \\"},
        \\ {"kty":"AKP","pub":"
    ++ pub44 ++
        \\"},
        \\ {"kty":"AKP","alg":"ML-DSA-65","pub":"
    ++ pub44 ++
        \\"},
        \\ {"kty":"AKP","alg":"SLH-DSA-SHA2-128s","pub":"
    ++ pub44 ++
        \\"},
        \\ {"kty":"AKP","alg":"ES256","pub":"
    ++ pub44 ++
        \\"},
        \\ {"kty":"AKP","alg":"ML-DSA-44","pub":"
    ++ pub44 ++
        \\","priv":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
        \\]}
    ;
    var set = try jwk.KeySet.parse(gpa, doc, .{});
    defer set.deinit();
    try expect.equal(@as(usize, 1), set.keys.len);
    try std.testing.expectEqualStrings("kept", set.keys[0].kid.?);
    try expect.equal(@as(usize, 1312), set.keys[0].material.akp.public.len);
    try std.testing.expect(set.keys[0].fits(.ml_dsa_44));
    try std.testing.expect(!set.keys[0].fits(.ml_dsa_65));
    try std.testing.expect(!set.keys[0].fits(.eddsa));
    // No alg, and a 44's key under 65: invalid; another AKP algorithm: unsupported; a
    // signature algorithm of another kind: algorithm; the seed beside it: private.
    try expect.equal(@as(u16, 2), set.skipped.get(.invalid));
    try expect.equal(@as(u16, 1), set.skipped.get(.unsupported));
    try expect.equal(@as(u16, 1), set.skipped.get(.algorithm));
    try expect.equal(@as(u16, 1), set.skipped.get(.private));
    // Read for encryption, an ML-DSA key is not one.
    var encryption = try jwk.KeySet.parse(gpa, doc, .{ .purpose = .encryption });
    defer encryption.deinit();
    try expect.equal(@as(usize, 0), encryption.keys.len);
    // A private AKP key needs its 32-byte seed; a seed whose key is not `pub` is refused.
    try expect.failure(error.NotPrivate, jwk.PrivateKey.parse(gpa, "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"" ++ pub44 ++ "\"}", .{}));
    try expect.failure(error.InvalidKey, jwk.PrivateKey.parse(gpa, "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"" ++ pub44 ++ "\",\"priv\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}", .{}));
    try expect.failure(error.InvalidKey, jwk.PrivateKey.parse(gpa, "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"" ++ pub44 ++ "\",\"priv\":\"AAAA\"}", .{}));
}

test "a published key has its kid, use and alg after the members its thumbprint covers" {
    // RFC 8037 A.2's key; its thumbprint is A.3's.
    const x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    var bytes: [32]u8 = undefined;
    _ = try base64url.decode(&bytes, x);
    var public = try jwk.PublicKey.of(gpa, .{ .ed25519 = &bytes }, .{ .algorithm = .eddsa });
    defer public.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try jwk.writeKey(&out.writer, public.key);
    const published = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" ++ x ++ "\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\",\"use\":\"sig\",\"alg\":\"EdDSA\"}";
    try std.testing.expectEqualStrings(published, out.written());

    out.clearRetainingCapacity();
    public.key.kid = "a \"name\"";
    public.key.alg = null;
    try jwk.writeSet(&out.writer, &.{ public.key, public.key });
    const one = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" ++ x ++ "\",\"kid\":\"a \\\"name\\\"\",\"use\":\"sig\"}";
    try std.testing.expectEqualStrings("{\"keys\":[" ++ one ++ "," ++ one ++ "]}", out.written());

    // A secret is in no published set, and a refusal writes nothing.
    out.clearRetainingCapacity();
    const secret: [32]u8 = @splat(7);
    try expect.failure(error.NotPublic, jwk.writeSet(&out.writer, &.{ public.key, .hmac(&secret) }));
    public.key.kid = "\xff";
    try expect.failure(error.InvalidKid, jwk.writeSet(&out.writer, &.{public.key}));
    try expect.failure(error.InvalidKid, jwk.writeKey(&out.writer, public.key));
    try expect.equal(@as(usize, 0), out.written().len);
}

test "a key made for an algorithm signs with it alone, and its published set verifies" {
    const io = std.testing.io;
    const jws = @import("jws.zig");
    const Algorithm = @import("Algorithm.zig").Algorithm;
    inline for ([_]Algorithm{ .es256, .es384, .es512, .eddsa, .ed25519, .ml_dsa_44, .ps256 }) |alg| {
        var private = try jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = alg } });
        defer private.deinit();
        try expect.equal(alg, private.public.alg.?);
        var name: [43]u8 = undefined;
        try std.testing.expectEqualStrings(base64url.encodeInto(&name, &jwk.thumbprint(private.public)), private.public.kid.?);

        var published: std.Io.Writer.Allocating = .init(gpa);
        defer published.deinit();
        try jwk.writeSet(&published.writer, &.{private.public});
        var set = try jwk.KeySet.parse(gpa, published.written(), .{});
        defer set.deinit();
        try expect.equal(@as(usize, 1), set.keys.len);
        try expect.equal(@as(usize, 0), set.skippedTotal());

        var token: std.Io.Writer.Allocating = .init(gpa);
        defer token.deinit();
        try jws.sign(gpa, io, &token.writer, .{ .kid = private.public.kid }, "made here", try .fromJwk(&private, null));
        const scratch = try gpa.alloc(u8, jws.scratchLength(token.written().len));
        defer gpa.free(scratch);
        const verified = try jws.verify(token.written(), set.keys, .{ .algorithms = &.{alg} }, scratch);
        try std.testing.expectEqualStrings("made here", verified.payload);
        try expect.failure(error.InvalidKey, jws.Signer.fromJwk(&private, .hs256));
    }
}

test "a key made to be encrypted to is published for encryption, and is no signing key" {
    const io = std.testing.io;
    var private = try jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .key_management = .ecdh_es_a256kw }, .curve = .x25519, .kid = "enc-1" });
    defer private.deinit();
    var published: std.Io.Writer.Allocating = .init(gpa);
    defer published.deinit();
    try jwk.writeKey(&published.writer, private.public);
    try std.testing.expect(std.mem.endsWith(u8, published.written(), "\",\"kid\":\"enc-1\",\"use\":\"enc\",\"alg\":\"ECDH-ES+A256KW\"}"));
    var set = try jwk.KeySet.parse(gpa, published.written(), .{ .purpose = .encryption });
    defer set.deinit();
    try expect.equal(.ecdh_es_a256kw, set.keys[0].management.?);
    try expect.failure(error.NotForSignatures, readForSigning(published.written()));
    try expect.failure(error.InvalidKey, @import("jws.zig").Signer.fromJwk(&private, null));
}

fn readForSigning(document: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    _ = try jwk.readPublic(arena.allocator(), document, .signatures, 2048);
}

test "a private key written as a JWK is the same key read again" {
    const io = std.testing.io;
    const Case = struct { algorithm: jwk.New.For, curve: jwk.New.AgreementCurve = .x25519, purpose: jwk.Purpose = .signatures, last: []const u8 = "d" };
    for ([_]Case{
        .{ .algorithm = .{ .signature = .es256 } },
        .{ .algorithm = .{ .signature = .es512 } },
        .{ .algorithm = .{ .signature = .eddsa } },
        .{ .algorithm = .{ .signature = .ml_dsa_65 }, .last = "priv" },
        .{ .algorithm = .{ .signature = .rs256 }, .last = "qi" },
        .{ .algorithm = .{ .key_management = .ecdh_es }, .purpose = .encryption },
        .{ .algorithm = .{ .key_management = .ecdh_es }, .curve = .p384, .purpose = .encryption },
    }) |case| {
        var private = try jwk.PrivateKey.generate(gpa, io, .{ .algorithm = case.algorithm, .curve = case.curve, .kid = "a \"name\"" });
        defer private.deinit();
        var document = try private.json(gpa);
        defer document.deinit(gpa);
        // The published members come first, and the private ones after them.
        var published: std.Io.Writer.Allocating = .init(gpa);
        defer published.deinit();
        try jwk.writeKey(&published.writer, private.public);
        const shown = published.written()[0 .. published.written().len - 1];
        try std.testing.expect(std.mem.startsWith(u8, document.expose(), shown));
        const last = std.mem.findLast(u8, document.expose(), ",\"").?;
        try std.testing.expect(std.mem.startsWith(u8, document.expose()[last + 2 ..], case.last));

        var again = try jwk.PrivateKey.parse(gpa, document.expose(), .{ .purpose = case.purpose });
        defer again.deinit();
        try std.testing.expectEqualStrings(private.public.kid.?, again.public.kid.?);
        try expect.equal(private.public.alg, again.public.alg);
        var before = try private.key.pkcs8(gpa);
        defer before.deinit(gpa);
        var after = try again.key.pkcs8(gpa);
        defer after.deinit(gpa);
        try expect.equalSlices(u8, before.expose(), after.expose());
    }
}

test "a private JWK that cannot be written says why, and leaks nothing" {
    const io = std.testing.io;
    var private = try jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .es256 } });
    defer private.deinit();
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(failing: std.mem.Allocator, key: *const jwk.PrivateKey) !void {
            var document = try key.json(failing);
            document.deinit(failing);
        }
    }.run, .{&private});
    private.public.kid = "\xff";
    try expect.failure(error.InvalidKid, private.json(gpa));
}

test "a shared secret is not a key to make" {
    const io = std.testing.io;
    try expect.failure(error.SecretKey, jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .hs256 } }));
    try expect.failure(error.SecretKey, jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .key_management = .a256kw } }));
    try expect.failure(error.SecretKey, jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .key_management = .dir } }));
}
