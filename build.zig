const std = @import("std");

/// What a project that depends on clearance builds: `clearance`, JWT and
/// JOSE, on std, aegis, strand and cloak alone. OAuth 2.1, `clearance.oauth`,
/// is `oauth`'s to make when it is asked for: uplink is a lazy dependency, so
/// a program that only checks tokens never fetches it. No build option: a
/// library takes every dependency with its default options, so every project
/// reaching clearance builds the same one.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    _ = b.addModule("clearance", .{
        .root_source_file = b.path("src/clearance.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "aegis", .module = b.dependency("aegis", .{ .target = target, .optimize = optimize }).module("aegis") },
            .{ .name = "strand", .module = b.dependency("strand", .{ .target = target, .optimize = optimize }).module("strand") },
            .{ .name = "cloak", .module = b.dependency("cloak", .{ .target = target, .optimize = optimize }).module("cloak") },
        },
    });
}

/// `clearance.oauth`, OAuth 2.1 on uplink, of the clearance instance `dep`:
/// on that instance's `clearance`, for its target and in its mode. Made on
/// the first ask and kept with the instance, so whatever asks one instance
/// gets one module. Null until uplink is fetched: return from `build`, and
/// Zig fetches it and runs the build again.
///
///     const clearance = b.dependency("clearance", .{ .target = target, .optimize = optimize });
///     const oauth = @import("clearance").oauth(clearance) orelse return;
///     program.root_module.addImport("clearance.oauth", oauth);
pub fn oauth(dep: *std.Build.Dependency) ?*std.Build.Module {
    const d = dep.builder;
    if (d.modules.get("clearance.oauth")) |made| return made;
    const jose = dep.module("clearance");
    const target = jose.resolved_target.?;
    const optimize = jose.optimize.?;
    const uplink = d.dependencyLazy("uplink", .{ .target = target, .optimize = optimize }) catch return null;
    return d.addModule("clearance.oauth", .{
        .root_source_file = d.path("src/oauth.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "aegis", .module = d.dependency("aegis", .{ .target = target, .optimize = optimize }).module("aegis") },
            .{ .name = "strand", .module = d.dependency("strand", .{ .target = target, .optimize = optimize }).module("strand") },
            .{ .name = "cloak", .module = d.dependency("cloak", .{ .target = target, .optimize = optimize }).module("cloak") },
            .{ .name = "clearance", .module = jose },
            .{ .name = "uplink.wire", .module = uplink.module("uplink.wire") },
            .{ .name = "uplink", .module = uplink.module("uplink") },
        },
    });
}

/// clearance's development: its tests, its properties, the example and the
/// benchmarks, under preflight's gate. Run through bay.
pub fn dev(b: *std.Build, tools: type) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const test_filter = b.option([]const u8, "test-filter", "Select tests by name");
    const package = b.dependency("clearance", .{ .target = target, .optimize = optimize });
    const p = package.builder;
    const module = package.module("clearance");
    // While uplink is not fetched the build ends here, before Zig checks the
    // options it was given: `addCi` declares the gate's below.
    _ = p.dependency("uplink", .{ .target = target, .optimize = optimize });
    const oauth_module = oauth(package).?;
    const filters: []const []const u8 = if (test_filter) |filter| &.{filter} else &.{};

    const test_step = b.step("test", "Run the tests, the example and each benchmark once");
    const check = b.step("check", "Compile the tests, the example and the benchmarks without running them");

    // The suite alone, in the mode asked for: what ThreadSanitizer runs.
    // clearance.oauth's tests are a binary of their own, rooted in that
    // module.
    const tests = suite(b, "clearance-tests", module, target, optimize, filters);
    const unit = b.step("unit", "Run the test suite alone");
    const tests_run = b.addRunArtifact(tests);
    unit.dependOn(&tests_run.step);
    test_step.dependOn(unit);
    check.dependOn(&tests.step);
    const properties = suite(b, "clearance-properties", module, target, optimize, &.{"property_test."});
    const properties_step = b.step("properties", "Run the properties alone");
    properties_step.dependOn(&b.addRunArtifact(properties).step);
    check.dependOn(&properties.step);
    const oauth_tests = suite(b, "clearance-oauth-tests", oauth_module, target, optimize, filters);
    const oauth_run = b.addRunArtifact(oauth_tests);
    oauth_run.step.dependOn(&tests_run.step);
    unit.dependOn(&oauth_run.step);
    check.dependOn(&oauth_tests.step);

    // The properties alone, every test of the binary a property: what the
    // fuzzer runs over every parser of untrusted input.
    const oauth_properties = suite(b, "clearance-oauth-properties", oauth_module, target, optimize, &.{"property_test."});
    properties_step.dependOn(&b.addRunArtifact(oauth_properties).step);
    check.dependOn(&oauth_properties.step);

    // examples/usage.zig is also README.md's Usage blocks (bay docs --
    // usage), so the code a reader copies is code the tests run.
    const example = b.addExecutable(.{
        .name = "usage",
        .root_module = b.createModule(.{
            .root_source_file = p.path("examples/usage.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "clearance", .module = module }},
        }),
    });
    const examples = b.step("examples", "Build and run the usage example");
    examples.dependOn(&b.addRunArtifact(example).step);
    test_step.dependOn(examples);
    check.dependOn(&example.step);
    b.getInstallStep().dependOn(check);

    // An issuer discovered and its keys fetched, against live providers by
    // hand: `bay dev discover -- https://accounts.google.com`. CI compiles it.
    const discover = b.addExecutable(.{
        .name = "discover",
        .root_module = b.createModule(.{
            .root_source_file = p.path("examples/discover.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "clearance.oauth", .module = oauth_module }},
        }),
    });
    const discover_run = b.addRunArtifact(discover);
    discover_run.addPassthruArgs();
    b.step("discover", "Discover issuers and fetch their keys: -- <issuer>...").dependOn(&discover_run.step);
    check.dependOn(&discover.step);

    tools.preflight.addCi(b, p, .{
        .tests = test_step,
        // The release tier fuzzes the properties and runs the suite under
        // ThreadSanitizer.
        .hardened = .{ .fuzz_step = "properties", .tsan_step = "unit" },
        // `bay bench` times them in ReleaseFast, by hand; never timed in CI,
        // where `bay test` runs each row once.
        .bench = .{
            .programs = &.{.{ .name = "clearance-bench", .source = "bench/main.zig" }},
            .imports = tools.preflight.Bench.importsFrom(benchImports),
            .target = target,
            .optimize = optimize,
        },
    });
    // A project that depends on clearance by path, with nothing to fetch
    // from: it takes `clearance`, and `clearance.oauth` from the function that
    // makes it, whose uplink is fetched already, asked for first.
    tools.preflight.addConsumerCheck(b, p, .{
        .package = "clearance",
        .program = p.path("ci/consumer.zig"),
        .modules = &.{"clearance"},
        .functions = &.{"oauth"},
    });
}

/// The tests run in `module` itself (`clearance` or `clearance.oauth`),
/// which gets shakedown for them, so a test binary holds one clearance.
fn suite(b: *std.Build, name: []const u8, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, filters: []const []const u8) *std.Build.Step.Compile {
    if (module.import_table.get("shakedown") == null) {
        module.addImport("shakedown", b.dependency("shakedown", .{ .target = target, .optimize = optimize }).module("shakedown"));
    }
    // The vectors the tests read, outside src/ and the paths a project fetches.
    if (module.import_table.get("testdata") == null) {
        module.addImport("testdata", b.createModule(.{ .root_source_file = module.owner.path("testdata/root.zig") }));
    }
    return b.addTest(.{ .name = name, .filters = filters, .root_module = module });
}

/// clearance again, in the mode a benchmark builds in: an imported module
/// keeps its own mode, so a ReleaseFast benchmark over the Debug module would
/// time the Debug module. `b` is the development build; preflight adds
/// shakedown.
fn benchImports(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) []const std.Build.Module.Import {
    const package = b.dependency("clearance", .{ .target = target, .optimize = optimize });
    return b.allocator.dupe(std.Build.Module.Import, &.{
        .{ .name = "clearance", .module = package.module("clearance") },
        .{ .name = "clearance.oauth", .module = oauth(package).? }, // `dev` ends before this while uplink is not fetched
    }) catch @panic("OOM");
}
