# clearance

clearance is JWT and JOSE (JWS, JWE, JWK) and OAuth 2.1 for Zig. Two modules:

- `clearance`: JSON Web Keys and key sets, JWS in the compact and JSON
  serializations (unencoded and detached payloads too), signed and verified, JWE's safe
  subset, JWTs whose claims are checked by type before value,
  and four profiles: OpenID Connect ID tokens, JWT access tokens (RFC 9068),
  DPoP proofs (RFC 9449) and logout tokens (Back-Channel Logout 1.0).
  On std, [cloak](https://github.com/pedronaugusto/cloak) (cryptography),
  [strand](https://github.com/pedronaugusto/strand) (JSON) and
  [aegis](https://github.com/pedronaugusto/aegis) (checked types) alone.
- `clearance.oauth`: OAuth 2.1 clients on
  [uplink](https://github.com/pedronaugusto/uplink): discovery, the
  authorization code flow with PKCE, refresh, client credentials, device
  authorization (RFC 8628), a user asked on their own device (CIBA), token
  revocation (RFC 7009), DPoP-bound tokens (RFC 9449), a client that puts a
  resource's token on each request and renews it, MCP's
  enterprise-managed authorization (an identity provider's ID-JAG redeemed
  for an access token), a workload's JWT as the grant, registration, key sets
  kept from a `jwks_uri`, introspection, a token store;
  a resource server's bearer check with its 401 and 403 answers; and every
  message underneath, sans I/O, for any HTTP stack.

Work in progress toward the public cut.

## Install

Requires Zig 0.17.1. Fetch with
`zig fetch --save "git+https://github.com/pedronaugusto/clearance#v0.8.0"`, then
take the modules through `b.dependency` and add them to your executable's
imports: `clearance` for JWT and JOSE, and `clearance.oauth` too for OAuth 2.1.
The first is `dependency.module("clearance")`. The second is made when a build
asks for it, `@import("clearance").oauth(dependency) orelse return` in your
`build.zig`: uplink, which it speaks HTTP through, is fetched on that first ask,
and never for a program that only checks tokens. The `uplink.Client` its calls
take is `oauth.uplink.Client`. clearance has no build options.

The package a project fetches is clearance's build files and Zig sources. Its test data (the JOSE cookbook, RFC 9964's examples and Wycheproof's JOSE
files) stays in the repository under `testdata/`.

## Stability

clearance is 0.x and tracks Zig 0.17.x. A breaking change comes only in a minor release
(0.4 to 0.5), with a CHANGELOG entry saying what changed and what to write instead; a
patch release never breaks.

## Usage

A resource server checks an access token against the keys its authorization
server publishes:

<!-- BEGIN GENERATED zig build docs -- verify -->
```zig
const clearance = @import("clearance");

const jwk = clearance.jwk;
const jwt = clearance.jwt;

// A key set as a provider publishes it (here one Ed25519 key, RFC 8037's).
var keys = try jwk.KeySet.parse(gpa,
    \\{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"2026-10",
    \\  "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}
, .{});
defer keys.deinit();

// The claims the application reads, beside the registered ones.
const Claims = struct { scope: []const u8 = "" };

const validation: jwt.Validation = .{
    // Which algorithms a token may use is the verifier's choice: no default.
    .algorithms = &.{.eddsa},
    .issuer = "https://as.example",
    .audience = "https://api.example",
    .typ = "at+jwt",
    .leeway = .fromSeconds(30),
};
// Verifying allocates nothing: the decoded token lives in a scratch buffer.
var scratch: [4096]u8 = undefined;
const now = std.Io.Clock.real.now(io);
```
<!-- END GENERATED -->

`jwt.verify(Claims, token, keys.keys, validation, now, &scratch)` then returns
the header, the registered claims, the claims as `Claims` and the key that
verified the token, or the error naming the check that refused it.

Signing, here with an HMAC secret (a private JWK signs RS, PS, ES, EdDSA and ML-DSA
tokens the same way, read by `jwk.PrivateKey.parse`, or from PEM or DER by
`encoded.privateKey`, and given as `jws.Signer.fromJwk(&private, null)`):

<!-- BEGIN GENERATED zig build docs -- sign -->
```zig
const clearance = @import("clearance");

const secret: [32]u8 = @splat(0x2a);
var token: std.Io.Writer.Allocating = .init(gpa);
defer token.deinit();
try jwt.sign(gpa, io, &token.writer, .{ .kid = "hmac-1" }, .{
    .iss = "https://as.example",
    .aud = "https://api.example",
    .exp = now.toSeconds() + 300,
    .scope = "read",
}, .{ .hmac = .{ .alg = .hs256, .secret = &secret } });
```
<!-- END GENERATED -->

Keys are made and published, and kept as files other programs read:

<!-- BEGIN GENERATED zig build docs -- keys -->
```zig
const clearance = @import("clearance");

// A key pair for one algorithm. Its name is its thumbprint, unless one is given.
var signing = try clearance.jwk.PrivateKey.generate(gpa, io, .{ .algorithm = .{ .signature = .es256 } });
defer signing.deinit();
// What a `jwks_uri` answers with: the public half, its `kid`, `use` and `alg`.
var published: std.Io.Writer.Allocating = .init(gpa);
defer published.deinit();
try clearance.jwk.writeSet(&published.writer, &.{signing.public});
// What is kept: the private half under a passphrase, and read again.
const sealed = try signing.key.encryptedPkcs8(gpa, io, "a long passphrase", .{});
defer gpa.free(sealed);
var again = try clearance.encoded.privateKey(gpa, sealed, .{ .algorithm = .es256 }, .{ .passphrase = "a long passphrase" });
defer again.deinit();
```
<!-- END GENERATED -->

`encoded.publicKey` reads a `PUBLIC KEY`, and `encoded.certificateKey` the key of
a certificate, from PEM or DER. A certificate's key is only that: check its chain
with cloak before trusting the name in it.

A client finds an authorization server and the keys it signs with (the
`discover` example runs this against live providers):

<!-- BEGIN GENERATED zig build docs -- oauth -->
```zig
const oauth = @import("clearance.oauth");

// The metadata from the issuer's well-known locations, its `issuer`
// checked byte for byte against the one asked.
var server = try oauth.discover(gpa, io, http, issuer, .{});
defer server.deinit();
// Its keys, kept for as long as their answer allows. A resource server
// shares one set between its tasks and calls
// `keys.verify(Claims, io, http, token, validation, now, &scratch)`.
var keys = try oauth.RemoteKeySet.init(gpa, server.value.jwks_uri orelse return error.NoJwksUri, .{});
defer keys.deinit();
var lease = try keys.lease(io, http, .current);
defer lease.release();
```
<!-- END GENERATED -->

`oauth.AuthorizationFlow.begin` then writes the URL to open, and `finish`
reads the redirect and exchanges the code, with the server, the client and
the DPoP key the flow began with; an `oauth.Refresher` keeps a store's
tokens refreshed, one refresh at a time per key however many tasks ask, and
a refresh token once sent has its answer saved before a cancel is met. An
`oauth.ResourceClient` sends requests to one resource with those tokens on
them, and renews once when the resource answers 401. A
renewal has 30 seconds; an `Io` with no task to spare cannot open a connection
under a timeout and takes `.exchange = null`, where a cancel waits for as long
as the server does.
Without a sign-in: `oauth.requestIdJag` exchanges the
user's token at an enterprise's identity provider for an ID-JAG, and
`oauth.redeemIdJag` redeems it with the authorization server it names;
`oauth.jwtBearer` presents a workload's identity token as the grant.
`oauth.BackchannelFlow` has a known user approve on their own device (CIBA):
`begin` with one hint of who they are, then `wait`, or `poll` when the server's
ping comes. `oauth.readRegistration`, `updateRegistration` and
`deleteRegistration` manage a client that registered itself.

A server that takes tokens of several issuers lists each with its own keys,
algorithms and audiences: `jwt.issuerIn(token, &issuers, &scratch)` returns the
one the token names, or refuses it, and the token is then verified with that
issuer's keys alone. `oauth.bearer.Verifier.issuers` does the same for a
resource server, whose `verifyClaims` also reads the token's claims into a type
of the caller's, once every check has passed.

## Design

- **No `none`, no algorithm confusion.** `Algorithm` has no value for `none`.
  A verifier names the algorithms it accepts; there is no default. A `Key` is
  typed by its family, an HMAC key is made only from secret bytes, and a key
  with an `alg` is used with that algorithm alone.
- **The verifier picks the key.** The header's `kid` chooses among the
  caller's keys; a token without one verifies only when exactly one key fits.
  The header's `jwk`, `jku`, `x5u` and `x5c` never choose or fetch a key.
- **Types before values.** A registered claim of the wrong JSON type (a string
  `exp`, a `null` audience) refuses the token; it is never read as absent. A
  member given twice refuses it. A token with an audience is refused by a
  verifier that did not name one.
- **Bounded, allocation-free verification.** A token is split by counting its
  dots once, refusing a third, before anything is decoded; its decoded parts
  and the header's values live in a scratch buffer the caller gives.
- **Key sets keep what they can use.** Keys of a kind clearance does not
  verify with (Ed448, secp256k1, ...) and keys that do not check out are left out
  of a set and counted by reason, so a provider's set still serves.
- **Critical extensions are refused.** The one header clearance understands of
  those that must be listed in `crit` is a JWS's `b64` (RFC 7797), and only
  for a caller that expects an unencoded payload.
- **What was asked is what answered.** Authorization server metadata must
  name the issuer it was fetched for, byte for byte; protected resource
  metadata the resource asked for; every endpoint is HTTPS (HTTP to loopback
  alone, and to origins the caller names in `plain_http`). A callback is read only under the request's `state`, and its `iss`
  (RFC 9207) is compared as a string, required when the server advertises it.
- **Remote key sets that a rotation or a flood cannot break.** A set is kept
  for its answer's `max-age` (clamped to 5 minutes..24 hours), fetched again
  for an unknown `kid` at most once a minute, by one task while the others
  use the set held, and kept through a failing key server for a grace. Keys are leased:
  a fetch never frees keys a verification holds.
- **An ID-JAG holds to what was asked.** The identity provider's assertion
  must name that provider, the authorization server as its sole audience,
  the client, the resource alone and no scope beyond what was asked, and be
  unexpired; the access token it buys must be Bearer, for that resource, with
  no more scope than the assertion. Its signature is the authorization
  server's to verify. A refresh token offered for it is not kept: a new
  access token comes from the identity provider's word again.
- **Keys may stay elsewhere.** A JWT can be signed by an external signer (a
  KMS, an HSM) that sees only the signing input clearance built, so client
  assertions keep their claims right whoever holds the key.
- **Secrets in wiped memory.** Token requests (client secrets, verifiers,
  refresh tokens) and token sets live in aegis secret memory; `state` and
  `nonce` compare in constant time.

[docs/design.md](docs/design.md) holds the whole design: the modules and
layers, the scope and what is out, each decision with its reason, and the
evidence.

## Scope

In this release: JWS in the compact and JSON serializations with HS256/384/512, RS256/384/512,
PS256/384/512, ES256, ES384, ES512, EdDSA (Ed25519, under both its names) and
ML-DSA-44/65/87 (RFC 9964); JWK and JWK sets (RSA, EC P-256, P-384 and P-521,
OKP Ed25519, AKP ML-DSA, oct), and private JWKs read for signing (RSA with its
CRT members, EC P-256, P-384 and P-521, Ed25519, ML-DSA by its seed); keys read
from PEM, DER and certificates, made, and published as JWKs; thumbprints (RFC
7638) and their URIs (RFC 9278); JWT claims and explicit typing; ID tokens
(OpenID Connect Core 3.1.3.7, `at_hash`) and RFC 9068 access tokens. OAuth 2.1
flows on uplink: discovery (RFC 8414, OpenID Connect, RFC 9728), the
authorization code flow with PKCE, refresh, client credentials, RFC 7591
registration, remote key sets, cached introspection, a token store kept fresh,
the Bearer challenge read for a step-up, the resource server's bearer check
(a key set or introspection, the audience and scopes, RFC 6750 and RFC 9728
answers), the Identity Assertion JWT Authorization Grant
(draft-ietf-oauth-identity-assertion-authz-grant-04) as MCP's
enterprise-managed authorization uses it, and the JWT-bearer grant (RFC 7523)
for a workload's identity token, device authorization (RFC 8628), token
revocation (RFC 7009), and DPoP (RFC 9449): proofs written and verified,
tokens bound to the client's key, the servers' nonces kept, a replay set for
a resource server's proofs, pushed authorization requests (RFC 9126), OpenID Connect's UserInfo with the
subject held to the ID token's, and OpenID Connect logout (RP-initiated,
back-channel logout tokens verified once, front-channel), an answer by form
post or signed (JARM), a grant of any type, a registration read, changed and
deleted (RFC 7592), OpenID Connect CIBA polled and pinged, step-up
authentication (RFC 9470), mutual-TLS client
authentication and certificate-bound tokens (RFC 8705: `tls_client_auth`,
`self_signed_tls_client_auth`, the server's `mtls_endpoint_aliases`, a
resource server's check of `x5t#S256`), and JWT-secured authorization requests
(RFC 9101: request objects signed, then encrypted when the server asks, by
value or pushed). JWE (RFC 7516,
RFC 7518), the safe subset, decrypted and encrypted in every serialization:
RSA-OAEP, AES key wrap and AES-GCM key wrap, `dir`, ECDH-ES (direct and with
key wrap, on P-256, P-384, P-521 and X25519) and PBES2; A128GCM, A256GCM and the
AES-CBC-HMAC pairs; nested JWTs and encrypted ID tokens and UserInfo
answers. Their messages: RFC 8414 and OpenID Connect Discovery metadata, RFC 9728 protected
resource metadata, PKCE (S256), the authorization request with RFC 8707
resources and its callback with RFC 9207's `iss`, the authorization code,
refresh, client credentials, token exchange (RFC 8693) and JWT-bearer
grants, client authentication (none, `client_secret_basic`,
`client_secret_post`, `private_key_jwt` with the key in memory or an external
signer, `client_secret_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`), RFC 7591
registration, client ID metadata documents, RFC 7662 introspection and its signed
answer (RFC 9701), RFC 6750
challenges with `resource_metadata`.

Not built, by decision: an authorization server; ES256K and Ed448; rich
authorization requests (RFC 9396), encrypted JARM answers and tokens pushed
by CIBA; JWE's RSA1_5 and `zip`,
and its 192-bit AES algorithms (A192KW, A192GCMKW, A192GCM, A192CBC-HS384:
std has no AES-192, and nothing needs it).

It does not build for 32-bit x86.

## Built with

cloak verifies and signs (ECDSA in the fixed-width form JOSE uses, RSA
PKCS#1 v1.5 and PSS, Ed25519, ML-DSA), encrypts and decrypts JWE's content and
keys, checks every public key (the ROCA fingerprint among an RSA one's checks) and makes a private key from a JWK's numbers; strand reads and writes JSON under limits;
aegis wipes secrets and compares MACs in constant time; uplink's codecs
parse URLs, challenges and `Cache-Control` and encode forms, and its client
carries the flows;
[shakedown](https://github.com/pedronaugusto/shakedown) runs the tests and
properties; [preflight](https://github.com/pedronaugusto/preflight) gates it.

## Testing

`bay test` runs the suite: the examples of RFC 7520 (the JOSE cookbook), 7638
and 8037, Wycheproof's `json_web_signature`, `json_web_key`,
`json_web_crypto` and `json_web_encryption` files, and properties over every parser of untrusted input
(tokens, read verified or not, key sets, private keys, claims, metadata, token, exchange,
ID-JAG, registration and introspection responses, callbacks, challenges), which `bay properties --fuzz` runs under Zig's
fuzzer; and the flows end to end against an authorization server and an
identity provider on uplink's server in the same process.

## Licence

MIT.
