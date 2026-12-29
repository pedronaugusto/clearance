//! Metadata documents read and checked: an authorization server's (RFC 8414,
//! with OpenID Connect Discovery's members) and a protected resource's (RFC
//! 9728). Each is checked against what was asked before anything in it is
//! used: the issuer byte for byte (RFC 8414 §3.3), the resource as the
//! caller's rule says (RFC 9728 §3.3), every endpoint HTTPS.
const std = @import("std");
const aegis = @import("aegis");
const strand = @import("strand");
const url = @import("url.zig");
const pkce = @import("pkce.zig");

/// An authorization server's metadata: the members clearance uses. Lists
/// absent from the document are null, which is not the same as empty.
pub const AuthorizationServer = struct {
    issuer: []const u8,
    authorization_endpoint: ?[]const u8 = null,
    token_endpoint: ?[]const u8 = null,
    jwks_uri: ?[]const u8 = null,
    registration_endpoint: ?[]const u8 = null,
    introspection_endpoint: ?[]const u8 = null,
    /// RFC 8628 §4.
    device_authorization_endpoint: ?[]const u8 = null,
    /// RFC 7009 §2, in RFC 8414 §2.
    revocation_endpoint: ?[]const u8 = null,
    revocation_endpoint_auth_methods_supported: ?[]const []const u8 = null,
    /// RFC 9126 §5.
    pushed_authorization_request_endpoint: ?[]const u8 = null,
    require_pushed_authorization_requests: bool = false,
    scopes_supported: ?[]const []const u8 = null,
    response_types_supported: ?[]const []const u8 = null,
    /// What a request's `response_mode` may be; absent, `query` and
    /// `fragment` (RFC 8414 §2).
    response_modes_supported: ?[]const []const u8 = null,
    /// JARM §3: what the server signs its authorization answers with.
    authorization_signing_alg_values_supported: ?[]const []const u8 = null,
    grant_types_supported: ?[]const []const u8 = null,
    token_endpoint_auth_methods_supported: ?[]const []const u8 = null,
    token_endpoint_auth_signing_alg_values_supported: ?[]const []const u8 = null,
    introspection_endpoint_auth_methods_supported: ?[]const []const u8 = null,
    /// RFC 9701 §7: what the server signs its introspection answers with.
    introspection_signing_alg_values_supported: ?[]const []const u8 = null,
    code_challenge_methods_supported: ?[]const []const u8 = null,
    /// RFC 9207: the authorization response carries `iss`.
    authorization_response_iss_parameter_supported: bool = false,
    /// draft-ietf-oauth-client-id-metadata-document: a client ID may be the
    /// URL of the client's metadata document.
    client_id_metadata_document_supported: bool = false,
    /// OpenID Connect Discovery.
    id_token_signing_alg_values_supported: ?[]const []const u8 = null,
    userinfo_endpoint: ?[]const u8 = null,
    userinfo_signing_alg_values_supported: ?[]const []const u8 = null,
    /// OpenID Connect RP-Initiated Logout 1.0 §2.1.
    end_session_endpoint: ?[]const u8 = null,
    /// OpenID Connect Back-Channel and Front-Channel Logout 1.0 §2.1.
    backchannel_logout_supported: bool = false,
    backchannel_logout_session_supported: bool = false,
    frontchannel_logout_supported: bool = false,
    frontchannel_logout_session_supported: bool = false,
    /// OpenID Connect CIBA Core 1.0 §4: `poll`, `ping` and `push` are the
    /// delivery modes; `ciba` reads the first two.
    backchannel_authentication_endpoint: ?[]const u8 = null,
    backchannel_token_delivery_modes_supported: ?[]const []const u8 = null,
    backchannel_authentication_request_signing_alg_values_supported: ?[]const []const u8 = null,
    backchannel_user_code_parameter_supported: bool = false,
    /// RFC 8705 §3.3: access tokens are bound to the client's certificate.
    tls_client_certificate_bound_access_tokens: bool = false,
    /// RFC 8705 §5: where a client using mutual TLS sends instead; an
    /// endpoint absent here is the one above.
    mtls_endpoint_aliases: ?MtlsAliases = null,
    /// JAR (RFC 9101 §10.5) and OpenID Connect Discovery's request object
    /// members.
    require_signed_request_object: bool = false,
    request_object_signing_alg_values_supported: ?[]const []const u8 = null,
    request_object_encryption_alg_values_supported: ?[]const []const u8 = null,
    request_object_encryption_enc_values_supported: ?[]const []const u8 = null,

    pub const MtlsAliases = struct {
        token_endpoint: ?[]const u8 = null,
        revocation_endpoint: ?[]const u8 = null,
        introspection_endpoint: ?[]const u8 = null,
        device_authorization_endpoint: ?[]const u8 = null,
        registration_endpoint: ?[]const u8 = null,
        userinfo_endpoint: ?[]const u8 = null,
        pushed_authorization_request_endpoint: ?[]const u8 = null,
        backchannel_authentication_endpoint: ?[]const u8 = null,
    };

    /// The endpoints a request goes to, by name.
    pub const Endpoint = enum {
        token,
        revocation,
        introspection,
        device_authorization,
        registration,
        userinfo,
        pushed_authorization_request,
        backchannel_authentication,

        fn field(comptime e: Endpoint) []const u8 {
            return @tagName(e) ++ "_endpoint";
        }
    };

    /// Where a request to `which` goes: its mutual TLS alias when the
    /// client uses mutual TLS and the server names one (RFC 8705 §5), else
    /// the endpoint itself. Null when the server has neither.
    pub fn endpoint(m: *const AuthorizationServer, comptime which: Endpoint, mutual_tls: bool) ?[]const u8 {
        if (mutual_tls) if (m.mtls_endpoint_aliases) |aliases| if (@field(aliases, which.field())) |alias| return alias;
        return @field(m, which.field());
    }

    /// Whether S256 PKCE is listed. MCP's clients refuse a server that does
    /// not list it; OAuth 2.1 lets a server leave the list out.
    pub fn supportsPkce(m: *const AuthorizationServer) bool {
        return listed(m.code_challenge_methods_supported, pkce.method);
    }

    /// Whether `scope` is in `scopes_supported`.
    pub fn supportsScope(m: *const AuthorizationServer, scope: []const u8) bool {
        return listed(m.scopes_supported, scope);
    }

    /// Whether `grant` is in `grant_types_supported`, whose default is
    /// `authorization_code` and `implicit` (RFC 8414 §2).
    pub fn supportsGrant(m: *const AuthorizationServer, grant: []const u8) bool {
        if (m.grant_types_supported) |list| return listed(list, grant);
        return std.mem.eql(u8, grant, "authorization_code");
    }
};

/// Whether `value` is one of `list`'s.
pub fn listed(list: ?[]const []const u8, value: []const u8) bool {
    for (list orelse return false) |item| if (std.mem.eql(u8, item, value)) return true;
    return false;
}

/// A protected resource's metadata (RFC 9728 §2): the members clearance
/// uses and a resource server publishes.
pub const ProtectedResource = struct {
    resource: []const u8,
    authorization_servers: ?[]const []const u8 = null,
    jwks_uri: ?[]const u8 = null,
    scopes_supported: ?[]const []const u8 = null,
    bearer_methods_supported: ?[]const []const u8 = null,
    resource_signing_alg_values_supported: ?[]const []const u8 = null,
    resource_name: ?[]const u8 = null,
    resource_documentation: ?[]const u8 = null,
    resource_policy_uri: ?[]const u8 = null,
    resource_tos_uri: ?[]const u8 = null,

    /// Writes the document, for a resource server to serve at its
    /// well-known location. A string that is not UTF-8, which JSON cannot
    /// hold, is `WriteFailed`.
    pub fn write(m: ProtectedResource, w: *std.Io.Writer) std.Io.Writer.Error!void {
        strand.json.write(w, m, .{ .nulls = .omit }) catch return error.WriteFailed;
    }
};

pub const Options = struct {
    max_bytes: aegis.units.Bytes(usize) = .literal("1MiB"),
    /// Origins a document may name over plain HTTP (`url.Rules.plain_http`),
    /// beside HTTPS and HTTP to loopback.
    plain_http: []const []const u8 = &.{},
};

pub const ReadError = error{
    TooLarge,
    /// Not a JSON object of the document's members, or a member twice.
    InvalidDocument,
    /// The document's `issuer` is not the one its location was made from
    /// (RFC 8414 §3.3).
    IssuerMismatch,
    /// The document's `resource` is not the one asked for (RFC 9728 §3.3).
    ResourceMismatch,
    /// An endpoint, a `jwks_uri` or an issuer the document names is not an
    /// HTTPS URL (or HTTP to loopback or an origin of `Options.plain_http`).
    InvalidEndpoint,
} || std.mem.Allocator.Error;

pub const Parsed = strand.json.Parsed;

/// Reads an authorization server's metadata, fetched from a location made
/// from `issuer` (`url.writeDiscovery`). Its `issuer` must equal `issuer`
/// byte for byte; an issuer that is a template (Microsoft's `{tenantid}`)
/// is resolved by the caller first, never compared loosely here.
pub fn readAuthorizationServer(gpa: std.mem.Allocator, body: []const u8, issuer: []const u8, options: Options) ReadError!Parsed(AuthorizationServer) {
    var parsed = try parse(AuthorizationServer, gpa, body, options);
    errdefer parsed.deinit();
    const m = &parsed.value;
    if (!std.mem.eql(u8, m.issuer, issuer)) return error.IssuerMismatch;
    const rules: url.Rules = .{ .plain_http = options.plain_http };
    _ = rules.issuer(m.issuer) catch return error.InvalidEndpoint;
    inline for (.{ "authorization_endpoint", "token_endpoint", "jwks_uri", "registration_endpoint", "introspection_endpoint", "device_authorization_endpoint", "revocation_endpoint", "pushed_authorization_request_endpoint", "userinfo_endpoint", "end_session_endpoint", "backchannel_authentication_endpoint" }) |name| {
        if (@field(m, name)) |text| _ = rules.endpoint(text) catch return error.InvalidEndpoint;
    }
    if (m.mtls_endpoint_aliases) |aliases| inline for (@typeInfo(AuthorizationServer.MtlsAliases).@"struct".field_names) |name| {
        if (@field(aliases, name)) |text| _ = rules.endpoint(text) catch return error.InvalidEndpoint;
    };
    return parsed;
}

/// Reads a protected resource's metadata. Its `resource` must match `asked`,
/// the URL the client asked (or built the metadata location from), as `match`
/// says; each authorization server it names must be an issuer identifier.
pub fn readProtectedResource(gpa: std.mem.Allocator, body: []const u8, asked: []const u8, match: url.ResourceMatch, options: Options) ReadError!Parsed(ProtectedResource) {
    var parsed = try parse(ProtectedResource, gpa, body, options);
    errdefer parsed.deinit();
    const m = &parsed.value;
    if (!url.resourceMatches(m.resource, asked, match)) return error.ResourceMismatch;
    const rules: url.Rules = .{ .plain_http = options.plain_http };
    _ = rules.endpoint(m.resource) catch return error.InvalidEndpoint;
    for (m.authorization_servers orelse &.{}) |server| _ = rules.issuer(server) catch return error.InvalidEndpoint;
    if (m.jwks_uri) |text| _ = rules.endpoint(text) catch return error.InvalidEndpoint;
    return parsed;
}

fn parse(comptime T: type, gpa: std.mem.Allocator, body: []const u8, options: Options) ReadError!Parsed(T) {
    if (options.max_bytes.compare(.fromRaw(body.len)) == .lt) return error.TooLarge;
    return strand.json.parseOwned(T, gpa, body, .{ .ignore_unknown_fields = true, .limits = .{ .depth = 32 } }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidDocument,
    };
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "RFC 8414 §3.2's example is read, its issuer checked byte for byte" {
    const body =
        \\{"issuer":"https://server.example.com","authorization_endpoint":"https://server.example.com/authorize",
        \\"token_endpoint":"https://server.example.com/token","token_endpoint_auth_methods_supported":["client_secret_basic","private_key_jwt"],
        \\"token_endpoint_auth_signing_alg_values_supported":["RS256","ES256"],"userinfo_endpoint":"https://server.example.com/userinfo",
        \\"jwks_uri":"https://server.example.com/jwks.json","registration_endpoint":"https://server.example.com/register",
        \\"scopes_supported":["openid","profile","email","address","phone","offline_access"],"response_types_supported":["code","code token"],
        \\"service_documentation":"http://server.example.com/service_documentation.html","ui_locales_supported":["en-US","en-GB","en-CA","fr-FR","fr-CA"],
        \\"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}
    ;
    var m = try readAuthorizationServer(testing.allocator, body, "https://server.example.com", .{});
    defer m.deinit();
    try testing.expectEqualStrings("https://server.example.com/token", m.value.token_endpoint.?);
    try testing.expect(m.value.supportsPkce());
    try testing.expect(m.value.supportsScope("offline_access"));
    try testing.expect(m.value.supportsGrant("authorization_code"));
    try testing.expect(!m.value.supportsGrant("client_credentials"));
    try testing.expect(m.value.authorization_response_iss_parameter_supported);
    try expect.failure(error.IssuerMismatch, readAuthorizationServer(testing.allocator, body, "https://server.example.com/", .{}));
    try expect.failure(error.IssuerMismatch, readAuthorizationServer(testing.allocator, body, "https://evil.example.com", .{}));
}

test "authorization server metadata with an insecure endpoint, a duplicate or a bad type is refused" {
    try expect.failure(error.InvalidEndpoint, readAuthorizationServer(testing.allocator, "{\"issuer\":\"https://a.example\",\"token_endpoint\":\"http://a.example/token\"}", "https://a.example", .{}));
    try expect.failure(error.InvalidEndpoint, readAuthorizationServer(testing.allocator, "{\"issuer\":\"http://a.example\"}", "http://a.example", .{}));
    try expect.failure(error.InvalidDocument, readAuthorizationServer(testing.allocator, "{\"issuer\":\"https://a.example\",\"issuer\":\"https://b.example\"}", "https://a.example", .{}));
    try expect.failure(error.InvalidDocument, readAuthorizationServer(testing.allocator, "{\"issuer\":\"https://a.example\",\"scopes_supported\":\"a b\"}", "https://a.example", .{}));
    try expect.failure(error.TooLarge, readAuthorizationServer(testing.allocator, "{\"issuer\":\"https://a.example\"}", "https://a.example", .{ .max_bytes = .literal("8B") }));
    // An origin named for plain HTTP, and no other the document names.
    const inside: Options = .{ .plain_http = &.{"http://sso.internal:8080"} };
    var named = try readAuthorizationServer(testing.allocator, "{\"issuer\":\"http://sso.internal:8080\",\"token_endpoint\":\"http://sso.internal:8080/token\"}", "http://sso.internal:8080", inside);
    named.deinit();
    try expect.failure(error.InvalidEndpoint, readAuthorizationServer(testing.allocator, "{\"issuer\":\"http://sso.internal:8080\",\"token_endpoint\":\"http://evil.internal:8080/token\"}", "http://sso.internal:8080", inside));
    var local = try readAuthorizationServer(testing.allocator, "{\"issuer\":\"http://localhost:9\"}", "http://localhost:9", .{});
    defer local.deinit();
    try testing.expect(!local.value.supportsPkce());
}

test "protected resource metadata: the resource matched, the servers issuers, and written back" {
    const body = "{\"resource\":\"https://rs.example/mcp\",\"authorization_servers\":[\"https://as.example\"],\"scopes_supported\":[\"files:read\"],\"bearer_methods_supported\":[\"header\"]}";
    var m = try readProtectedResource(testing.allocator, body, "https://rs.example/mcp", .exact, .{});
    defer m.deinit();
    try testing.expectEqualStrings("https://as.example", m.value.authorization_servers.?[0]);
    try expect.failure(error.ResourceMismatch, readProtectedResource(testing.allocator, body, "https://rs.example/other", .exact, .{}));
    var parent = try readProtectedResource(testing.allocator, "{\"resource\":\"https://rs.example\"}", "https://rs.example/mcp", .ancestor, .{});
    parent.deinit();
    try expect.failure(error.ResourceMismatch, readProtectedResource(testing.allocator, "{\"resource\":\"https://evil.example/mcp\"}", "https://rs.example/mcp", .ancestor, .{}));
    try expect.failure(error.InvalidEndpoint, readProtectedResource(testing.allocator, "{\"resource\":\"https://rs.example/mcp\",\"authorization_servers\":[\"https://as.example/?q\"]}", "https://rs.example/mcp", .exact, .{}));

    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try m.value.write(&out.writer);
    try testing.expectEqualStrings(body, out.written());
    out.clearRetainingCapacity();
    const unnamed: ProtectedResource = .{ .resource = "https://rs.example/mcp", .resource_name = "\xff" };
    try expect.failure(error.WriteFailed, unnamed.write(&out.writer));
}

test "RFC 8705 §5: a client over mutual TLS takes the aliases; one absent, or a client without, the endpoint itself" {
    const body =
        \\{"issuer":"https://server.example.com","authorization_endpoint":"https://server.example.com/authz",
        \\"token_endpoint":"https://server.example.com/token","introspection_endpoint":"https://server.example.com/introspect",
        \\"revocation_endpoint":"https://server.example.com/revo","jwks_uri":"https://server.example.com/jwks",
        \\"token_endpoint_auth_methods_supported":["private_key_jwt","tls_client_auth","self_signed_tls_client_auth"],
        \\"tls_client_certificate_bound_access_tokens":true,
        \\"mtls_endpoint_aliases":{"token_endpoint":"https://mtls.example.com/token","revocation_endpoint":"https://mtls.example.com/revo",
        \\"introspection_endpoint":"https://mtls.example.com/introspect"}}
    ;
    var m = try readAuthorizationServer(testing.allocator, body, "https://server.example.com", .{});
    defer m.deinit();
    const v = &m.value;
    try testing.expect(v.tls_client_certificate_bound_access_tokens);
    try testing.expectEqualStrings("https://mtls.example.com/token", v.endpoint(.token, true).?);
    try testing.expectEqualStrings("https://server.example.com/token", v.endpoint(.token, false).?);
    try testing.expectEqualStrings("https://mtls.example.com/introspect", v.endpoint(.introspection, true).?);
    try testing.expect(v.endpoint(.userinfo, true) == null);
    try testing.expect(v.endpoint(.pushed_authorization_request, false) == null);
    try expect.failure(error.InvalidEndpoint, readAuthorizationServer(testing.allocator, "{\"issuer\":\"https://a.example\",\"mtls_endpoint_aliases\":{\"token_endpoint\":\"http://a.example/token\"}}", "https://a.example", .{}));
}
