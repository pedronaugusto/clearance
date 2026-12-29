//! The exchanges every flow is made of, on uplink's client: a GET of a JSON
//! document and a POST of a form or of JSON, each to an endpoint OAuth may
//! send to, never following a redirect (what was asked is what answers:
//! RFC 8414 §3, RFC 9728 §3), each answer read whole up to a bound. An
//! answer that may carry secrets (tokens, a client secret) is read into
//! wiped memory.
const std = @import("std");
const aegis = @import("aegis");
const uplink = @import("uplink");
const url = @import("../url.zig");
const client_auth = @import("../client_auth.zig");
const errors = @import("../errors.zig");
const time = @import("clearance").time;

pub const Bytes = aegis.units.Bytes(usize);

pub const Error = error{
    /// The endpoint is not HTTPS (or HTTP to loopback, or to an origin of
    /// `Options.plain_http`), or not a URL.
    InvalidEndpoint,
    /// The answer is longer than the bound.
    TooLarge,
    /// The exchange failed: no connection, a timeout, TLS, a protocol error.
    /// What happened is in uplink's diagnostics when the caller asks.
    ConnectionFailed,
    TimedOut,
    TlsFailed,
    Canceled,
    OutOfMemory,
    /// The `Io` has no task to keep the timeout while a connection is opened:
    /// refused before it ran, never run unbounded. This side's, never the endpoint's.
    ConcurrencyUnavailable,
};

/// An answer read whole.
pub const Answer = struct {
    status: u16,
    body: []u8,
    /// How long a private cache may keep it (`uplink.wire.cache.freshFor`),
    /// null when the answer says nothing.
    fresh_for: ?u32,
    /// The media type of `Content-Type`, without its parameters (cut at 128
    /// bytes).
    content_type: errors.Text(128) = .{},
    /// Every `WWW-Authenticate` line, owned: a protected resource's 401 or
    /// 403 says why in them.
    challenges: []const []const u8 = &.{},
    /// The answer's `DPoP-Nonce` (RFC 9449 §9), when it has one that fits.
    dpop_nonce: ?errors.Text(256) = null,

    pub fn deinit(a: *Answer, gpa: std.mem.Allocator) void {
        gpa.free(a.body);
        for (a.challenges) |c| gpa.free(c);
        gpa.free(a.challenges);
        a.* = undefined;
    }
};

/// An answer whose body may hold secrets, in memory `deinit` wipes.
pub const SecretAnswer = struct {
    status: u16,
    body: aegis.SecretBytes,
    /// As `Answer.content_type`.
    content_type: errors.Text(128) = .{},
    /// The answer's `DPoP-Nonce` (RFC 9449 §8), when it has one that fits.
    dpop_nonce: ?errors.Text(256) = null,
    /// What the secret bytes were allocated with, which frees them.
    gpa: std.mem.Allocator,

    pub fn deinit(a: *SecretAnswer) void {
        a.body.deinit(a.gpa);
        a.* = undefined;
    }
};

pub const Options = struct {
    /// Every exchange must be done by then, the body read included.
    timeout: std.Io.Timeout = .none,
    diagnostics: ?*uplink.Diagnostics = null,
    /// Origins asked over plain HTTP (`url.Rules.plain_http`), beside HTTPS
    /// and HTTP to loopback.
    plain_http: []const []const u8 = &.{},

    /// Where a request with these options may go.
    pub fn rules(options: Options) url.Rules {
        return .{ .plain_http = options.plain_http };
    }
};

/// The `Authorization` value that presents `token` as Bearer (RFC 6750 §2.1),
/// in wiped memory.
pub fn bearerValue(gpa: std.mem.Allocator, token: []const u8) error{OutOfMemory}!aegis.SecretBytes {
    const prefix = "Bearer ";
    var value = aegis.SecretBytes.init(gpa, prefix.len + token.len) catch return error.OutOfMemory;
    // glint-ignore: Z026 -- the capacity was just allocated at this length
    value.resizeWithinCapacity(prefix.len + token.len) catch unreachable;
    @memcpy(value.exposeMut()[0..prefix.len], prefix);
    @memcpy(value.exposeMut()[prefix.len..], token);
    return value;
}

/// GETs the JSON document at `target`.
pub fn get(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, target: []const u8, limit: Bytes, options: Options) Error!Answer {
    return getWith(gpa, io, http, target, &.{.{ .name = "Accept", .value = "application/json" }}, null, limit, options);
}

/// GETs the protected resource at `target` (OpenID Connect's UserInfo)
/// presenting `authorization` (`Bearer <token>` or `DPoP <token>`), with
/// `dpop` as its `DPoP` field when given; JSON or a JWT accepted. With a
/// proof the client's retries are not used: a proof is good for one request
/// (RFC 9449 §11.1).
pub fn getProtected(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, target: []const u8, authorization: []const u8, dpop: ?[]const u8, limit: Bytes, options: Options) Error!Answer {
    var headers: [3]uplink.Header = .{
        .{ .name = "Accept", .value = "application/json, application/jwt" },
        .{ .name = "Authorization", .value = authorization },
        undefined,
    };
    var count: usize = 2;
    if (dpop) |proof| {
        headers[2] = .{ .name = "DPoP", .value = proof };
        count = 3;
    }
    return getWith(gpa, io, http, target, headers[0..count], if (dpop != null) uplink.Retries.none else null, limit, options);
}

fn getWith(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, target: []const u8, headers: []const uplink.Header, retries: ?uplink.Retries, limit: Bytes, options: Options) Error!Answer {
    _ = options.rules().endpoint(target) catch return error.InvalidEndpoint;
    var response = try send(http, io, .{
        .url = target,
        .headers = headers,
        .redirects = .none,
        .retries = retries,
        .timeout = options.timeout,
        .diagnostics = options.diagnostics,
    });
    defer response.deinit(io);
    const body = response.collect(gpa, io, .limited(limit.raw())) catch |err| return switch (err) {
        error.StreamTooLong => error.TooLarge,
        error.OutOfMemory => error.OutOfMemory,
        error.TimedOut => error.TimedOut,
        error.Canceled => error.Canceled,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.TlsFailed, error.ClientCertificateRejected => error.TlsFailed,
        error.ConnectionFailed, error.HttpProtocolError, error.BadContentEncoding, error.BodyIncomplete => error.ConnectionFailed,
    };
    errdefer gpa.free(body);
    var answer: Answer = .{ .status = @backingInt(response.status), .body = body, .fresh_for = uplink.wire.cache.freshFor(&response.headers, .fromRaw(time.unixSeconds(std.Io.Clock.real.now(io)))) };
    answer.content_type = mediaType(&response);
    if (response.headers.get("dpop-nonce")) |n| if (n.len <= 256) {
        answer.dpop_nonce = .init(n);
    };
    var count: usize = 0;
    var counting = response.headers.iterator();
    while (counting.next()) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "www-authenticate")) count += 1;
    }
    const lines = try gpa.alloc([]const u8, count);
    var copied: usize = 0;
    errdefer {
        for (lines[0..copied]) |l| gpa.free(l);
        gpa.free(lines);
    }
    var it = response.headers.iterator();
    while (it.next()) |f| if (std.ascii.eqlIgnoreCase(f.name, "www-authenticate")) {
        lines[copied] = try gpa.dupe(u8, f.value);
        copied += 1;
    };
    answer.challenges = lines;
    return answer;
}

/// The answer's media type, without its parameters.
fn mediaType(response: *const uplink.Response) errors.Text(128) {
    const value = response.headers.get("content-type") orelse return .{};
    return .init(std.mem.trim(u8, value[0 .. std.mem.findScalar(u8, value, ';') orelse value.len], " \t"));
}

/// POSTs `request` (a form request with the client's credentials) to
/// `target`, with `dpop` as its `DPoP` field when given (RFC 9449 §5), the
/// answer, JSON, read into wiped memory.
pub fn postForm(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, target: []const u8, request: *const client_auth.FormRequest, dpop: ?[]const u8, limit: Bytes, options: Options) Error!SecretAnswer {
    return postFormFor(gpa, io, http, target, request, "application/json", dpop, limit, options);
}

/// `postForm` for an answer in the media types `accept` names
/// (`Accept`, RFC 9110 §12.5.1).
pub fn postFormFor(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, target: []const u8, request: *const client_auth.FormRequest, accept: []const u8, dpop: ?[]const u8, limit: Bytes, options: Options) Error!SecretAnswer {
    var headers: [4]uplink.Header = .{
        .{ .name = "Content-Type", .value = client_auth.FormRequest.content_type },
        .{ .name = "Accept", .value = accept },
        undefined,
        undefined,
    };
    var count: usize = 2;
    if (request.authorization) |*a| {
        headers[count] = .{ .name = "Authorization", .value = a.expose() };
        count += 1;
    }
    if (dpop) |proof| {
        headers[count] = .{ .name = "DPoP", .value = proof };
        count += 1;
    }
    return sendSecret(gpa, io, http, .post, target, headers[0..count], request.body.expose(), limit, options);
}

/// POSTs the JSON `body` to `target`, with `bearer` as the `Authorization`
/// when given (an initial access token, RFC 7591 §3), the answer read into
/// wiped memory.
pub fn postJson(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, target: []const u8, body: []const u8, bearer: ?[]const u8, limit: Bytes, options: Options) Error!SecretAnswer {
    return sendJson(gpa, io, http, .post, target, body, bearer, limit, options);
}

/// `postJson` with another method, and with no body for one that has none
/// (`GET`, `DELETE`).
pub fn sendJson(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, method: uplink.Method, target: []const u8, body: ?[]const u8, bearer: ?[]const u8, limit: Bytes, options: Options) Error!SecretAnswer {
    var authorization: ?aegis.SecretBytes = null;
    defer if (authorization) |*a| a.deinit(gpa);
    var headers: [3]uplink.Header = .{
        .{ .name = "Accept", .value = "application/json" },
        undefined,
        undefined,
    };
    var count: usize = 1;
    if (body != null) {
        headers[count] = .{ .name = "Content-Type", .value = "application/json" };
        count += 1;
    }
    if (bearer) |token| {
        authorization = try bearerValue(gpa, token);
        headers[count] = .{ .name = "Authorization", .value = authorization.?.expose() };
        count += 1;
    }
    return sendSecret(gpa, io, http, method, target, headers[0..count], body, limit, options);
}

fn sendSecret(gpa: std.mem.Allocator, io: std.Io, http: *uplink.Client, method: uplink.Method, target: []const u8, headers: []const uplink.Header, body: ?[]const u8, limit: Bytes, options: Options) Error!SecretAnswer {
    _ = options.rules().endpoint(target) catch return error.InvalidEndpoint;
    var response = try send(http, io, .{
        .method = method,
        .url = target,
        .headers = headers,
        .body = if (body) |bytes| .{ .bytes = bytes } else .none,
        .redirects = .none,
        // The answer to a registration's read or change may hold a token that
        // ended the one sent, so these are not retried as their methods would
        // let them be. (The client still sends one again when the kept
        // connection it took was dead.) A POST is by the client's own rule.
        .retries = if (method.eql(.post)) null else uplink.Retries.none,
        .timeout = options.timeout,
        .diagnostics = options.diagnostics,
    });
    defer response.deinit(io);
    var out = try readSecret(gpa, io, &response, limit.raw());
    errdefer out.deinit(gpa);
    var nonce: ?errors.Text(256) = null;
    if (response.headers.get("dpop-nonce")) |n| if (n.len <= 256) {
        nonce = .init(n);
    };
    return .{ .status = @backingInt(response.status), .body = out, .content_type = mediaType(&response), .dpop_nonce = nonce, .gpa = gpa };
}

/// The body into wiped memory: grown by doubling, each old buffer wiped as
/// it is left.
fn readSecret(gpa: std.mem.Allocator, io: std.Io, response: *uplink.Response, limit: usize) Error!aegis.SecretBytes {
    var out = aegis.SecretBytes.init(gpa, @min(limit, 4096)) catch return error.OutOfMemory;
    errdefer out.deinit(gpa);
    const reader = response.reader(io);
    while (true) {
        if (out.len() == out.capacity()) {
            if (out.capacity() >= limit) {
                // Full at the bound: one byte more is too much.
                var probe: [1]u8 = undefined;
                const n = reader.readSliceShort(&probe) catch return readFailure(response);
                if (n == 0) return out;
                return error.TooLarge;
            }
            out.reserve(gpa, @min(limit, out.capacity() * 2)) catch return error.OutOfMemory;
        }
        const at = out.len();
        // glint-ignore: Z026 -- within the capacity just checked
        out.resizeWithinCapacity(out.capacity()) catch unreachable;
        const n = reader.readSliceShort(out.exposeMut()[at..]) catch return readFailure(response);
        // glint-ignore: Z026 -- shrinking within the capacity
        out.resizeWithinCapacity(at + n) catch unreachable;
        // A short read is the body's end.
        if (at + n < out.capacity()) return out;
    }
}

fn readFailure(response: *const uplink.Response) Error {
    return switch (response.failure()) {
        error.OutOfMemory => error.OutOfMemory,
        error.TimedOut => error.TimedOut,
        error.Canceled => error.Canceled,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.TlsFailed, error.ClientCertificateRejected => error.TlsFailed,
        error.ConnectionFailed, error.HttpProtocolError, error.BadContentEncoding, error.BodyIncomplete => error.ConnectionFailed,
    };
}

fn send(http: *uplink.Client, io: std.Io, request: uplink.Request) Error!uplink.Response {
    return http.send(io, request) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.TimedOut => error.TimedOut,
        error.Canceled => error.Canceled,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.TlsFailed, error.ClientCertificateRejected, error.ClientCertificateSchemeUnsupported, error.CertificateBundleUnreadable => error.TlsFailed,
        error.InvalidUrl, error.UnsupportedScheme => error.InvalidEndpoint,
        else => error.ConnectionFailed,
    };
}
