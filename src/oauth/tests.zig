//! Every test of clearance.oauth beyond its files' own, reached from here.
test {
    _ = @import("property_test.zig");
    _ = @import("http/tests.zig");
    _ = @import("http/flow_test.zig");
    _ = @import("http/bearer_test.zig");
    _ = @import("http/refresher_test.zig");
    _ = @import("http/resource_client_test.zig");
}
