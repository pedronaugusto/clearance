//! JOSE's time: a NumericDate (RFC 7519 section 2), whole seconds since the Unix epoch, read from a
//! timestamp of the real clock; the seconds a cache's lifetimes are kept on, of the clock nobody sets;
//! and the whole seconds a caller's span is counted in against either.
const std = @import("std");
const expect = @import("shakedown").expect;
const aegis = @import("aegis");

/// A NumericDate as aegis holds it: an instant of the real clock in whole seconds.
pub const NumericDate = aegis.units.Instant(.real, .second, i64);

/// An instant of the clock nobody sets, the time the system sleeps counted, in whole seconds: what
/// a lifetime is kept on. Not a date, and nothing outside the running system reads it.
pub const Uptime = aegis.units.Instant(.boot, .second, i64);

/// A span in the whole seconds both are counted in.
pub const Span = aegis.units.Duration(.second, i64);

/// The second `at` falls in, since the Unix epoch. A timestamp past what i64 seconds hold saturates
/// at that bound: later, or earlier, than every date a token carries.
pub fn unixSeconds(at: std.Io.Timestamp) i64 {
    return NumericDate.fromTimestampClamped(at, .down).raw();
}

/// The second it is now on `Uptime`'s clock. One past what i64 seconds hold saturates.
pub fn uptime(io: std.Io) Uptime {
    return Uptime.fromTimestampClamped(std.Io.Clock.boot.now(io), .down);
}

/// `span` in whole seconds, a part of one dropped (`.down`) or counted as one (`.up`): down where a
/// longer span accepts more (a leeway, an age, a lifetime), up where it asks for more (a margin, a
/// cooldown). A negative span is zero, and one past 584 years that long.
pub fn wholeSeconds(span: std.Io.Duration, comptime rounding: aegis.units.Rounding) Span {
    return Span.fromIoDurationClamped(aegis.units.clampSpan(span), rounding);
}

test "a timestamp's NumericDate is its second, rounded down" {
    try expect.equal(@as(i64, 1_700_000_000), unixSeconds(.fromNanoseconds(1_700_000_000_999_999_999)));
    try expect.equal(@as(i64, -1), unixSeconds(.fromNanoseconds(-1)));
    try expect.equal(std.math.maxInt(i64), unixSeconds(.fromNanoseconds(std.math.maxInt(i96))));
    try expect.equal(std.math.minInt(i64), unixSeconds(.fromNanoseconds(std.math.minInt(i96))));
}

test "a span's seconds are whole, never negative, and the longest one is counted" {
    try expect.equal(@as(i64, 1), wholeSeconds(.fromMilliseconds(1999), .down).raw());
    try expect.equal(@as(i64, 2), wholeSeconds(.fromMilliseconds(1001), .up).raw());
    try expect.equal(@as(i64, 0), wholeSeconds(.fromMilliseconds(-1500), .down).raw());
    try expect.equal(@as(i64, 0), wholeSeconds(.{ .nanoseconds = std.math.minInt(i96) }, .up).raw());
    try expect.equal(@as(i64, std.math.maxInt(u64) / std.time.ns_per_s), wholeSeconds(.max, .down).raw());
}
