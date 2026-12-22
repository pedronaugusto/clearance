//! JOSE's time: a NumericDate (RFC 7519 section 2), whole seconds since the Unix epoch, read from a
//! timestamp of the real clock; and the seconds a cache's lifetimes are kept on, of the clock nobody sets.
const std = @import("std");
const expect = @import("shakedown").expect;
const aegis = @import("aegis");

/// A NumericDate as aegis holds it: an instant of the real clock in whole seconds.
pub const NumericDate = aegis.units.Instant(.real, .second, i64);

/// An instant of the clock nobody sets, the time the system sleeps counted, in whole seconds: what
/// a lifetime is kept on. Not a date, and nothing outside the running system reads it.
pub const Uptime = aegis.units.Instant(.boot, .second, i64);

/// A timestamp as std holds it: real nanoseconds, whose sign says which bound a date past i64
/// seconds saturates at.
const Moment = aegis.units.Instant(.real, .nanosecond, i96);

/// The second `at` falls in, since the Unix epoch. A timestamp past what i64 seconds hold saturates
/// at that bound: later, or earlier, than every date a token carries.
pub fn unixSeconds(at: std.Io.Timestamp) i64 {
    const date = NumericDate.fromTimestamp(at, .down) catch return if (Moment.fromTimestamp(at, .exact).compare(.fromRaw(0)) == .lt) std.math.minInt(i64) else std.math.maxInt(i64);
    return date.raw();
}

/// The second it is now on `Uptime`'s clock. One past what i64 seconds hold saturates.
pub fn uptime(io: std.Io) Uptime {
    return Uptime.fromTimestamp(std.Io.Clock.boot.now(io), .down) catch .fromRaw(std.math.maxInt(i64));
}

test "a timestamp's NumericDate is its second, rounded down" {
    try expect.equal(@as(i64, 1_700_000_000), unixSeconds(.fromNanoseconds(1_700_000_000_999_999_999)));
    try expect.equal(@as(i64, -1), unixSeconds(.fromNanoseconds(-1)));
    try expect.equal(std.math.maxInt(i64), unixSeconds(.fromNanoseconds(std.math.maxInt(i96))));
}
