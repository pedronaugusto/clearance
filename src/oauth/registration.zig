//! A client's metadata, sent to register it (RFC 7591) or published at its
//! client ID's URL (draft-ietf-oauth-client-id-metadata-document), and the
//! registration endpoint's answer read. A registered client's registration
//! is then read, changed and deleted at its own URL (RFC 7592).
const std = @import("std");
const aegis = @import("aegis");
const strand = @import("strand");
const errors = @import("errors.zig");
const url = @import("url.zig");

/// Client metadata (RFC 7591 §2): what a client says of itself. Null members
/// are left out of what is written.
pub const ClientMetadata = struct {
    redirect_uris: ?[]const []const u8 = null,
    token_endpoint_auth_method: ?[]const u8 = null,
    grant_types: ?[]const []const u8 = null,
    response_types: ?[]const []const u8 = null,
    client_name: ?[]const u8 = null,
    client_uri: ?[]const u8 = null,
    logo_uri: ?[]const u8 = null,
    scope: ?[]const u8 = null,
    contacts: ?[]const []const u8 = null,
    tos_uri: ?[]const u8 = null,
    policy_uri: ?[]const u8 = null,
    /// Where the client's public keys are, for `private_key_jwt`.
    jwks_uri: ?[]const u8 = null,
    /// The client's public keys, as a JWK set, in place of `jwks_uri`.
    jwks: ?strand.json.Raw = null,
    software_id: ?[]const u8 = null,
    software_version: ?[]const u8 = null,
    /// OpenID Connect Dynamic Client Registration §2: `native` for an
    /// application on the user's device, `web` for one a server runs; MCP
    /// asks every client to name it when it registers.
    application_type: ?ApplicationType = null,
    /// OpenID Connect RP-Initiated Logout 1.0 §3.1: where the provider may
    /// send the browser after a logout.
    post_logout_redirect_uris: ?[]const []const u8 = null,
    /// OpenID Connect Back-Channel Logout 1.0 §2.2: where logout tokens are
    /// POSTed, and whether they must carry `sid`.
    backchannel_logout_uri: ?[]const u8 = null,
    backchannel_logout_session_required: ?bool = null,
    /// OpenID Connect CIBA Core 1.0 §4: `poll` or `ping`; where the provider
    /// pings, required for `ping` (`ciba.readPing`); what the client signs
    /// its requests with; whether it sends the user's code.
    backchannel_token_delivery_mode: ?[]const u8 = null,
    backchannel_client_notification_endpoint: ?[]const u8 = null,
    backchannel_authentication_request_signing_alg: ?[]const u8 = null,
    backchannel_user_code_parameter: ?bool = null,
    /// OpenID Connect Front-Channel Logout 1.0 §2: the page the provider
    /// renders in an iframe, and whether it gets `iss` and `sid`.
    frontchannel_logout_uri: ?[]const u8 = null,
    frontchannel_logout_session_required: ?bool = null,
    /// RFC 8705 §2.1.2: what of the certificate names the client under
    /// `tls_client_auth`, one of these.
    tls_client_auth_subject_dn: ?[]const u8 = null,
    tls_client_auth_san_dns: ?[]const u8 = null,
    tls_client_auth_san_uri: ?[]const u8 = null,
    tls_client_auth_san_ip: ?[]const u8 = null,
    tls_client_auth_san_email: ?[]const u8 = null,
    /// RFC 8705 §3.4: the client asks for certificate-bound access tokens.
    tls_client_certificate_bound_access_tokens: ?bool = null,
    /// JAR (RFC 9101 §10.4) and OpenID Connect Registration: the request
    /// object's signing algorithm, the encryption of it, and whether every
    /// authorization request must carry one.
    request_object_signing_alg: ?[]const u8 = null,
    request_object_encryption_alg: ?[]const u8 = null,
    request_object_encryption_enc: ?[]const u8 = null,
    require_signed_request_object: ?bool = null,
    /// JARM §3: what the client has its authorization answers signed with
    /// (`jarm.read`).
    authorization_signed_response_alg: ?[]const u8 = null,
    /// RFC 9701 §6: what a resource server has its introspection answers
    /// signed with (`introspection.readSignedResponse`).
    introspection_signed_response_alg: ?[]const u8 = null,
    /// OpenID Connect Registration §2: encrypted ID tokens and UserInfo
    /// answers (`id_token.verifyNested`, `userinfo.readEncryptedResponse`).
    id_token_encrypted_response_alg: ?[]const u8 = null,
    id_token_encrypted_response_enc: ?[]const u8 = null,
    userinfo_signed_response_alg: ?[]const u8 = null,
    userinfo_encrypted_response_alg: ?[]const u8 = null,
    userinfo_encrypted_response_enc: ?[]const u8 = null,
};

pub const ApplicationType = enum { native, web };

pub const WriteError = std.Io.Writer.Error || std.mem.Allocator.Error || error{
    /// `jwks` is not one JSON value.
    InvalidMetadata,
};

/// Writes the registration request's body (RFC 7591 §3.1), JSON. `gpa` holds
/// what checking a large `jwks` takes, given back before this returns.
pub fn writeRequest(gpa: std.mem.Allocator, w: *std.Io.Writer, metadata: ClientMetadata) WriteError!void {
    strand.json.write(w, metadata, .{ .gpa = gpa, .nulls = .omit }) catch |err| return switch (err) {
        error.WriteFailed => error.WriteFailed,
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidMetadata,
    };
}

/// Writes a client ID metadata document: the metadata and `client_id`, the
/// document's own URL, which `url.clientIdDocument` checks. `gpa` is as
/// `writeRequest` takes it.
pub fn writeDocument(gpa: std.mem.Allocator, w: *std.Io.Writer, client_id: []const u8, metadata: ClientMetadata) (WriteError || url.ClientIdError)!void {
    _ = try url.clientIdDocument(client_id);
    var open = strand.json.writeObjectOpen(w, metadata, .{ .gpa = gpa, .nulls = .omit }) catch |err| return switch (err) {
        error.WriteFailed => error.WriteFailed,
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidMetadata,
    };
    open.member("client_id", client_id) catch |err| return switch (err) {
        error.WriteFailed => error.WriteFailed,
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidMetadata,
    };
    try open.close();
}

/// A registration to read, change or delete: what its answer said of itself
/// (`Registration.managed`), borrowed.
pub const Managed = struct {
    client_id: []const u8,
    client_secret: ?[]const u8 = null,
    /// `registration_client_uri`: where this client's registration is.
    client_uri: []const u8,
    /// `registration_access_token`: good for this registration alone.
    access_token: []const u8,
};

/// Writes the body of a change (RFC 7592 §2.2): `metadata` whole, with the
/// client's id and secret. What it leaves out the server may take as deleted.
/// `gpa` is as `writeRequest` takes it.
pub fn writeUpdate(gpa: std.mem.Allocator, w: *std.Io.Writer, managed: Managed, metadata: ClientMetadata) WriteError!void {
    return withIdentity(gpa, w, managed, metadata) catch |err| switch (err) {
        error.WriteFailed => error.WriteFailed,
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidMetadata,
    };
}

fn withIdentity(gpa: std.mem.Allocator, w: *std.Io.Writer, managed: Managed, metadata: ClientMetadata) !void {
    var open = try strand.json.writeObjectOpen(w, metadata, .{ .gpa = gpa, .nulls = .omit });
    try open.member("client_id", managed.client_id);
    if (managed.client_secret) |secret| try open.member("client_secret", secret);
    try open.close();
}

/// A registered client (RFC 7591 §3.2.1): its id and secret, owned. The
/// secret and the registration access token live in memory `deinit` wipes.
pub const Registration = struct {
    client_id: []const u8,
    client_secret: ?[]const u8 = null,
    /// Seconds since the epoch; null when the response leaves it out.
    client_id_issued_at: ?i64 = null,
    /// When the secret expires, seconds since the epoch; 0 for never; null
    /// when the response leaves it out. RFC 7591 §3.2.1 requires it with a
    /// secret, and servers leave it out (the MCP conformance suite's among
    /// them): a secret with no expiry stated is read as one that says nothing
    /// of when it ends, as the members a response omits are.
    client_secret_expires_at: ?i64 = null,
    registration_access_token: ?[]const u8 = null,
    registration_client_uri: ?[]const u8 = null,
    /// What the server registered, which may differ from what was asked.
    token_endpoint_auth_method: ?[]const u8 = null,
    redirect_uris: ?[]const []const u8 = null,
    grant_types: ?[]const []const u8 = null,
    scope: ?[]const u8 = null,
    /// The whole answer, one JSON object as the server wrote it.
    json: []const u8 = "",
    /// Private: holds every string above.
    storage: aegis.SecretBytes,
    /// What the secret bytes were allocated with, which frees them.
    gpa: std.mem.Allocator,

    /// The registration as something to read, change or delete (RFC 7592);
    /// null when the server gave no URL or no token for it.
    pub fn managed(r: *const Registration) ?Managed {
        return .{
            .client_id = r.client_id,
            .client_secret = r.client_secret,
            .client_uri = r.registration_client_uri orelse return null,
            .access_token = r.registration_access_token orelse return null,
        };
    }

    /// Everything the server registered that `ClientMetadata` has a member
    /// for: what a change starts from. Strings live in `arena`.
    pub fn metadata(r: *const Registration, arena: std.mem.Allocator) error{ InvalidResponse, OutOfMemory }!ClientMetadata {
        const owned = try arena.dupe(u8, r.json);
        return strand.json.parseLeaky(ClientMetadata, arena, owned, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 32 } }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidResponse,
        };
    }

    pub fn deinit(r: *Registration) void {
        r.storage.deinit(r.gpa);
        r.* = undefined;
    }
};

const Wire = struct {
    client_id: []const u8,
    client_secret: ?[]const u8 = null,
    client_id_issued_at: ?i64 = null,
    client_secret_expires_at: ?i64 = null,
    registration_access_token: ?[]const u8 = null,
    registration_client_uri: ?[]const u8 = null,
    token_endpoint_auth_method: ?[]const u8 = null,
    redirect_uris: ?[]const []const u8 = null,
    grant_types: ?[]const []const u8 = null,
    scope: ?[]const u8 = null,
};

pub const Response = union(enum) {
    registered: Registration,
    refused: errors.ErrorResponse,
};

pub const ReadError = error{
    TooLarge,
    /// A success that is not a registration: no `client_id`, or another than
    /// `ReadOptions.previous`'s; a member of the wrong type or twice.
    InvalidResponse,
    /// Neither a success nor an OAuth error body.
    UnexpectedStatus,
} || std.mem.Allocator.Error;

pub const ReadOptions = struct {
    max_bytes: aegis.units.Bytes(usize) = .literal("64KiB"),
    /// The registration read or changed (RFC 7592 §3): the answer must be
    /// about its client. An answer may bring a new secret, URL or token,
    /// which end the old ones; one it leaves out is kept from here.
    previous: ?Managed = null,
};

/// Reads the registration endpoint's answer: 201 (or any 2xx) as a
/// registration, another status as the server's error when the body is one.
pub fn readResponse(gpa: std.mem.Allocator, status: u16, body: []const u8, options: ReadOptions) ReadError!Response {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    if (status < 200 or status > 299) {
        if (errors.readJson(body)) |e| return .{ .refused = e };
        return error.UnexpectedStatus;
    }
    // The body is copied into wiped memory and parsed there, so every string,
    // the secret among them, lives in it.
    const kept = if (options.previous) |p| p.client_uri.len + p.access_token.len + (if (p.client_secret) |s| s.len else 0) else 0;
    const capacity = body.len * 3 + 4096 + kept;
    var storage = aegis.SecretBytes.init(gpa, capacity) catch return error.OutOfMemory;
    errdefer storage.deinit(gpa);
    // glint-ignore: Z026 -- the capacity was just allocated at this length
    storage.resizeWithinCapacity(capacity) catch unreachable;
    const bytes = storage.exposeMut();
    @memcpy(bytes[0..body.len], body);
    var fixed: std.heap.FixedBufferAllocator = .init(bytes[body.len .. bytes.len - kept]);
    const wire = strand.json.parseLeaky(Wire, fixed.allocator(), bytes[0..body.len], .{ .ignore_unknown_fields = true, .limits = .{ .depth = 16 } }) catch return error.InvalidResponse;
    if (wire.client_id.len == 0) return error.InvalidResponse;
    var r: Registration = .{ .client_id = wire.client_id, .json = bytes[0..body.len], .storage = storage, .gpa = gpa };
    inline for (@typeInfo(Wire).@"struct".field_names) |name| {
        if (comptime !std.mem.eql(u8, name, "client_id")) @field(r, name) = @field(wire, name);
    }
    if (options.previous) |p| {
        if (!std.mem.eql(u8, r.client_id, p.client_id)) return error.InvalidResponse;
        var rest = bytes[bytes.len - kept ..];
        inline for (.{ "registration_client_uri", "registration_access_token", "client_secret" }, .{ "client_uri", "access_token", "client_secret" }) |name, from| {
            const old: ?[]const u8 = @field(p, from);
            if (old) |text| {
                @memcpy(rest[0..text.len], text);
                if (@field(r, name) == null) @field(r, name) = rest[0..text.len];
                rest = rest[text.len..];
            }
        }
    }
    return .{ .registered = r };
}

/// What a deletion was answered with (RFC 7592 §2.3).
pub const Deletion = union(enum) {
    /// The client is gone, with its secret and its tokens.
    deleted,
    refused: errors.ErrorResponse,
};

/// Reads the answer to a deletion: any 2xx (§2.3 has it 204) as done, another
/// status as `readManaged` reads it.
pub fn readDeletion(status: u16, body: []const u8, options: ReadOptions) error{ TooLarge, UnexpectedStatus }!Deletion {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    if (status >= 200 and status <= 299) return .deleted;
    return .{ .refused = refusedToken(status, body) orelse return error.UnexpectedStatus };
}

/// `readResponse` for the answer to a read or a change of the registration
/// `options.previous`. A 401 is a refusal though it has no body: the token
/// is not good, or the client is there no more (RFC 7592 §2.1, §2.2).
pub fn readManaged(gpa: std.mem.Allocator, status: u16, body: []const u8, options: ReadOptions) ReadError!Response {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    if (status == 401) return .{ .refused = refusedToken(status, body) orelse return error.UnexpectedStatus };
    return readResponse(gpa, status, body, options);
}

/// The server's error where the body is one, and a bare 401's (RFC 6750
/// §3.1, said in its `WWW-Authenticate`).
fn refusedToken(status: u16, body: []const u8) ?errors.ErrorResponse {
    if (errors.readJson(body)) |e| return e;
    if (status != 401) return null;
    return .{ .code = .invalid_token, .name = .init("invalid_token") };
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "RFC 7591 §3.1's request is written without its nulls" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeRequest(testing.allocator, &out.writer, .{
        .redirect_uris = &.{ "https://client.example.org/callback", "https://client.example.org/callback2" },
        .client_name = "My Example Client",
        .token_endpoint_auth_method = "client_secret_basic",
        .logo_uri = "https://client.example.org/logo.png",
        .jwks_uri = "https://client.example.org/my_public_keys.jwks",
    });
    try testing.expectEqualStrings("{\"redirect_uris\":[\"https://client.example.org/callback\",\"https://client.example.org/callback2\"],\"token_endpoint_auth_method\":\"client_secret_basic\",\"client_name\":\"My Example Client\",\"logo_uri\":\"https://client.example.org/logo.png\",\"jwks_uri\":\"https://client.example.org/my_public_keys.jwks\"}", out.written());
}

test "a client ID metadata document carries its own URL" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeDocument(testing.allocator, &out.writer, "https://app.example/client.json", .{ .client_name = "App", .redirect_uris = &.{"http://127.0.0.1/cb"}, .token_endpoint_auth_method = "none" });
    try testing.expectEqualStrings("{\"redirect_uris\":[\"http://127.0.0.1/cb\"],\"token_endpoint_auth_method\":\"none\",\"client_name\":\"App\",\"client_id\":\"https://app.example/client.json\"}", out.written());
    try expect.failure(error.InvalidClientId, writeDocument(testing.allocator, &out.writer, "http://app.example/client.json", .{}));
}

test "an application type is written by its name" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeRequest(testing.allocator, &out.writer, .{ .client_name = "cli", .application_type = .native });
    try testing.expectEqualStrings("{\"client_name\":\"cli\",\"application_type\":\"native\"}", out.written());
}

test "a JWK set of any width is written, and one that is no JSON value is refused" {
    // Two hundred names in one object, more than strand checks without an allocator.
    var set: std.Io.Writer.Allocating = .init(testing.allocator);
    defer set.deinit();
    try set.writer.writeAll("{\"keys\":[]");
    for (0..200) |i| try set.writer.print(",\"x{d}\":0", .{i});
    const unclosed = set.written().len;
    try set.writer.writeByte('}');
    const jwks: strand.json.Raw = .{ .bytes = set.written() };

    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeRequest(testing.allocator, &out.writer, .{ .jwks = jwks });
    try testing.expect(std.mem.find(u8, out.written(), jwks.bytes) != null);
    out.clearRetainingCapacity();
    try writeDocument(testing.allocator, &out.writer, "https://app.example/client.json", .{ .jwks = jwks });
    try testing.expect(std.mem.find(u8, out.written(), jwks.bytes) != null);

    try expect.failure(error.OutOfMemory, writeRequest(testing.failing_allocator, &out.writer, .{ .jwks = jwks }));
    try expect.failure(error.OutOfMemory, writeDocument(testing.failing_allocator, &out.writer, "https://app.example/client.json", .{ .jwks = jwks }));
    try expect.failure(error.InvalidMetadata, writeRequest(testing.allocator, &out.writer, .{ .jwks = .{ .bytes = jwks.bytes[0..unclosed] } }));
}

test "RFC 7591 §3.2.1's response is read, the secret owned" {
    const body =
        \\{"client_id":"s6BhdRkqt3","client_secret":"cf136dc3c1fc93f31185e5885805d","client_id_issued_at":2893256800,
        \\"client_secret_expires_at":2893276800,"redirect_uris":["https://client.example.org/callback","https://client.example.org/callback2"],
        \\"grant_types":["authorization_code","refresh_token"],"client_name":"My Example Client","token_endpoint_auth_method":"client_secret_basic",
        \\"logo_uri":"https://client.example.org/logo.png","jwks_uri":"https://client.example.org/my_public_keys.jwks","example_extension_parameter":"example_value"}
    ;
    var response = try readResponse(testing.allocator, 201, body, .{});
    defer response.registered.deinit();
    const r = &response.registered;
    try testing.expectEqualStrings("s6BhdRkqt3", r.client_id);
    try testing.expectEqualStrings("cf136dc3c1fc93f31185e5885805d", r.client_secret.?);
    try expect.equal(@as(?i64, 2893276800), r.client_secret_expires_at);
    try testing.expectEqualStrings("client_secret_basic", r.token_endpoint_auth_method.?);
    try expect.equal(@as(usize, 2), r.grant_types.?.len);

    // A secret whose expiry the server leaves out is read, its expiry null.
    var unstated = try readResponse(testing.allocator, 201, "{\"client_id\":\"a\",\"client_secret\":\"b\"}", .{});
    defer unstated.registered.deinit();
    try testing.expectEqualStrings("b", unstated.registered.client_secret.?);
    try expect.equal(@as(?i64, null), unstated.registered.client_secret_expires_at);
    try expect.failure(error.InvalidResponse, readResponse(testing.allocator, 201, "{\"client_secret\":\"b\"}", .{}));
    const refused = try readResponse(testing.allocator, 400, "{\"error\":\"invalid_redirect_uri\",\"error_description\":\"no\"}", .{});
    try expect.equal(errors.Code.invalid_redirect_uri, refused.refused.code);
    try expect.failure(error.UnexpectedStatus, readResponse(testing.allocator, 404, "", .{}));
}

test "RFC 7592 §2.2's change is the whole registration, the client's id and secret with it" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const managed: Managed = .{ .client_id = "s6BhdRkqt3", .client_secret = "cf136dc3c1fc93f31185e5885805d", .client_uri = "https://server.example.com/register/s6BhdRkqt3", .access_token = "reg-23410913-abewfq.123483" };
    const change: ClientMetadata = .{ .redirect_uris = &.{ "https://client.example.org/callback", "https://client.example.org/alt" }, .grant_types = &.{ "authorization_code", "refresh_token" }, .client_name = "My New Example" };
    try writeUpdate(testing.allocator, &out.writer, managed, change);
    // Neither the token nor the URL is sent (§2.2).
    try testing.expectEqualStrings("{\"redirect_uris\":[\"https://client.example.org/callback\",\"https://client.example.org/alt\"],\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"client_name\":\"My New Example\",\"client_id\":\"s6BhdRkqt3\",\"client_secret\":\"cf136dc3c1fc93f31185e5885805d\"}", out.written());
    out.clearRetainingCapacity();
    var public = managed;
    public.client_secret = null;
    try writeUpdate(testing.allocator, &out.writer, public, .{});
    try testing.expectEqualStrings("{\"client_id\":\"s6BhdRkqt3\"}", out.written());
    try expect.failure(error.InvalidMetadata, writeUpdate(testing.allocator, &out.writer, managed, .{ .jwks = .{ .bytes = "{" } }));
}

test "RFC 7592 §3's answer: a new secret and token taken, what it leaves out kept, another client's refused" {
    const gpa = testing.allocator;
    const previous: Managed = .{ .client_id = "s6BhdRkqt3", .client_secret = "old-secret", .client_uri = "https://server.example.com/register/s6BhdRkqt3", .access_token = "old-token" };
    var rotated = try readManaged(gpa, 200,
        \\{"registration_access_token":"reg-23410913-abewfq.123483","registration_client_uri":"https://server.example.com/register/s6BhdRkqt3",
        \\"client_id":"s6BhdRkqt3","client_secret":"cf136dc3c1fc93f31185e5885805d","client_id_issued_at":2893256800,"client_secret_expires_at":2893276800,
        \\"client_name":"My Example Client","redirect_uris":["https://client.example.org/callback"],"contacts":["ve7jtb@example.org"]}
    , .{ .previous = previous });
    defer rotated.registered.deinit();
    const now = rotated.registered.managed().?;
    try testing.expectEqualStrings("reg-23410913-abewfq.123483", now.access_token);
    try testing.expectEqualStrings("cf136dc3c1fc93f31185e5885805d", now.client_secret.?);
    // What was registered, whole: a change starts from it.
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const registered = try rotated.registered.metadata(arena.allocator());
    try testing.expectEqualStrings("My Example Client", registered.client_name.?);
    try testing.expectEqualStrings("ve7jtb@example.org", registered.contacts.?[0]);

    var bare = try readManaged(gpa, 200, "{\"client_id\":\"s6BhdRkqt3\"}", .{ .previous = previous });
    defer bare.registered.deinit();
    const kept = bare.registered.managed().?;
    try testing.expectEqualStrings("old-token", kept.access_token);
    try testing.expectEqualStrings(previous.client_uri, kept.client_uri);
    try testing.expectEqualStrings("old-secret", kept.client_secret.?);

    try expect.failure(error.InvalidResponse, readManaged(gpa, 200, "{\"client_id\":\"other\"}", .{ .previous = previous }));
    try expect.equal(errors.Code.invalid_token, (try readManaged(gpa, 401, "", .{ .previous = previous })).refused.code);
    try expect.equal(errors.Code.invalid_client_metadata, (try readManaged(gpa, 400, "{\"error\":\"invalid_client_metadata\"}", .{ .previous = previous })).refused.code);
    try expect.failure(error.UnexpectedStatus, readManaged(gpa, 403, "", .{ .previous = previous }));

    var none = try readResponse(gpa, 201, "{\"client_id\":\"a\",\"registration_client_uri\":\"https://as.example/r/a\"}", .{});
    defer none.registered.deinit();
    try testing.expect(none.registered.managed() == null);
}

test "a deletion is done, refused, or not the server's to do" {
    try testing.expect(try readDeletion(204, "", .{}) == .deleted);
    try expect.equal(errors.Code.invalid_token, (try readDeletion(401, "", .{})).refused.code);
    try expect.failure(error.UnexpectedStatus, readDeletion(405, "", .{}));
    try expect.failure(error.TooLarge, readDeletion(204, "123", .{ .max_bytes = .literal("2B") }));
}

test "an answer read against a registration frees what it holds when an allocation fails" {
    const previous: Managed = .{ .client_id = "a", .client_uri = "https://as.example/r/a", .access_token = "t" };
    try expect.failure(error.OutOfMemory, readManaged(testing.failing_allocator, 200, "{\"client_id\":\"a\"}", .{ .previous = previous }));
}
