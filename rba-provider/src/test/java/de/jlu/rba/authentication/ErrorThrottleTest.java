package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

class ErrorThrottleTest {

    private static final Duration INTERVAL = Duration.ofMinutes(5);
    private static final Instant T0 = Instant.parse("2026-12-19T10:00:00Z");

    @Test
    void rejectsNonPositiveInterval() {
        assertThrows(IllegalArgumentException.class, () -> new ErrorThrottle("stats", "realm", Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new ErrorThrottle("stats", "realm", Duration.ofSeconds(-1)));
    }

    @Test
    void suppressesWithinIntervalAndFlushesOnNextReport() {
        ErrorThrottle throttle = new ErrorThrottle("stats", "realm", INTERVAL);

        var first = assertInstanceOf(ErrorThrottle.Attempt.Report.class, throttle.attempt("realm-1", T0));
        assertEquals(0L, first.suppressedSinceLastReport());

        assertInstanceOf(ErrorThrottle.Attempt.Suppressed.class, throttle.attempt("realm-1", T0.plusSeconds(60)));
        assertInstanceOf(ErrorThrottle.Attempt.Suppressed.class, throttle.attempt("realm-1", T0.plusSeconds(120)));

        var next = assertInstanceOf(ErrorThrottle.Attempt.Report.class, throttle.attempt("realm-1", T0.plus(INTERVAL)));
        assertEquals(2L, next.suppressedSinceLastReport());
        assertEquals(T0, next.previousReportAt());
    }

    @Test
    void recoverReportsSuppressedCountAndLastErrorTime() {
        ErrorThrottle throttle = new ErrorThrottle("GeoIP", null, INTERVAL);

        throttle.attempt("global", T0);
        Instant lastError = T0.plusSeconds(180);
        throttle.attempt("global", lastError);

        var recovery = throttle.recover("global");
        assertTrue(recovery.isPresent());
        assertEquals(1L, recovery.get().suppressedSinceLastReport());
        assertEquals(lastError, recovery.get().lastErrorAt());
        assertTrue(throttle.recover("global").isEmpty());
    }

    @Test
    void recoverReportsZeroSuppressedWhenNothingWasSuppressedAfterReport() {
        ErrorThrottle throttle = new ErrorThrottle("stats", "realm", INTERVAL);

        Instant errorAt = T0.plus(INTERVAL);
        throttle.attempt("realm-1", T0);
        throttle.attempt("realm-1", errorAt);

        var recovery = throttle.recover("realm-1");
        assertTrue(recovery.isPresent());
        assertEquals(0L, recovery.get().suppressedSinceLastReport());
        assertEquals(errorAt, recovery.get().lastErrorAt());
        assertTrue(throttle.recover("realm-1").isEmpty());
    }

    @Test
    void formatsFirstFailureFollowUpFailureAndRecoveryWithScope() {
        ErrorThrottle throttle = new ErrorThrottle("stats", "realm", INTERVAL);
        Instant t0WithNanos = Instant.parse("2026-12-19T10:00:00.987654321Z");
        Instant t1WithNanos = Instant.parse("2026-12-19T10:05:00.123456789Z");

        assertEquals(
                "RBA stats failure [realm=realm-1]: db error (suppressed=0)",
                throttle.formatFailureMessage("realm-1", "db error", new ErrorThrottle.Attempt.Report(0L, null)));
        assertEquals(
                "RBA stats failure [realm=realm-1]: db error (suppressed=42 since 2026-12-19T10:00:00Z)",
                throttle.formatFailureMessage("realm-1", "db error",
                        new ErrorThrottle.Attempt.Report(42L, t0WithNanos)));
        assertEquals(
                "RBA stats recovered [realm=realm-1]: suppressed=3, last error at 2026-12-19T10:05:00Z",
                throttle.formatRecoveryMessage("realm-1", new ErrorThrottle.Recovery(3L, t1WithNanos)));
        assertEquals(
                "RBA stats recovered [realm=realm-1]: suppressed=0, last error at 2026-12-19T10:05:00Z",
                throttle.formatRecoveryMessage("realm-1", new ErrorThrottle.Recovery(0L, t1WithNanos)));
    }

    @Test
    void formatsFirstFailureFollowUpFailureAndRecoveryWithoutScope() {
        ErrorThrottle throttle = new ErrorThrottle("GeoIP", null, INTERVAL);
        Instant t0WithNanos = Instant.parse("2026-12-19T10:00:00.987654321Z");
        Instant t1WithNanos = Instant.parse("2026-12-19T10:05:00.123456789Z");

        assertEquals(
                "RBA GeoIP failure: lookup failed (suppressed=0)",
                throttle.formatFailureMessage("global", "lookup failed", new ErrorThrottle.Attempt.Report(0L, null)));
        assertEquals(
                "RBA GeoIP failure: lookup failed (suppressed=7 since 2026-12-19T10:00:00Z)",
                throttle.formatFailureMessage("global", "lookup failed",
                        new ErrorThrottle.Attempt.Report(7L, t0WithNanos)));
        assertEquals(
                "RBA GeoIP recovered: suppressed=2, last error at 2026-12-19T10:05:00Z",
                throttle.formatRecoveryMessage("global", new ErrorThrottle.Recovery(2L, t1WithNanos)));
        assertEquals(
                "RBA GeoIP recovered: suppressed=0, last error at 2026-12-19T10:05:00Z",
                throttle.formatRecoveryMessage("global", new ErrorThrottle.Recovery(0L, t1WithNanos)));
    }
}