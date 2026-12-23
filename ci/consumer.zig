//! A consumer imports `clearance`, and `clearance.oauth` from the function of
//! build.zig that makes it, with only their runtime dependencies.
const std = @import("std");
const clearance = @import("clearance");
const oauth = @import("clearance.oauth");

pub fn main(init: std.process.Init) !void {
    var set = try clearance.jwk.KeySet.parse(init.gpa, "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}", .{});
    defer set.deinit();
    var scratch: [512]u8 = undefined;
    const verified = try clearance.jws.verify("eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg", set.keys, .{ .algorithms = &.{.eddsa} }, &scratch);
    std.debug.assert(std.mem.eql(u8, verified.payload, "Example of Ed25519 signing"));

    // Nothing is kept for the key: a sign-in is due, and no server is asked.
    var web: oauth.uplink.Client = .init(init.gpa, .{});
    defer web.deinit(init.io);
    var memory: oauth.store.Memory = .init(init.gpa);
    defer memory.deinit();
    var refresher: oauth.Refresher = .init(init.gpa, &memory.store, .{});
    defer refresher.deinit();
    const kept = try refresher.fresh(init.io, &web, "https://rs.example/mcp", &.{ .issuer = "https://as.example" }, .{ .id = "consumer" }, .{});
    std.debug.assert(kept == null);
}
