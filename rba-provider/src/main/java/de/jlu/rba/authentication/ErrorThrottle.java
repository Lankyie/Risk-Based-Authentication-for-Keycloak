package de.jlu.rba.authentication;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

final class ErrorThrottle {

    sealed interface Attempt permits Attempt.Suppressed, Attempt.Report {
        record Suppressed() implements Attempt {
        }

        record Report(long suppressedSinceLastReport, Instant previousReportAt) implements Attempt {
        }
    }

    record Recovery(long suppressedSinceLastReport, Instant lastErrorAt) {
    }

    private record State(Instant lastReportedAt, Instant lastErrorAt, long suppressedSinceLastReport) {
    }

    private final String source;
    private final String scopeLabel;
    private final Duration interval;
    private final ConcurrentHashMap<String, State> states = new ConcurrentHashMap<>();

    ErrorThrottle(String source, String scopeLabel, Duration interval) {
        this.source = Objects.requireNonNull(source, "source must not be null");
        this.scopeLabel = scopeLabel;
        this.interval = Objects.requireNonNull(interval, "interval must not be null");
        if (interval.isNegative() || interval.isZero()) {
            throw new IllegalArgumentException("RBA ErrorThrottle interval must be positive, got " + interval + ".");
        }
    }

    Attempt attempt(String key, Instant now) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(now, "now must not be null");

        AtomicReference<Attempt> result = new AtomicReference<>();

        states.compute(key, (k, prev) -> {
            if (prev == null) {
                result.set(new Attempt.Report(0L, null));
                return new State(now, now, 0L);
            }
            if (Duration.between(prev.lastReportedAt(), now).compareTo(interval) >= 0) {
                result.set(new Attempt.Report(prev.suppressedSinceLastReport(), prev.lastReportedAt()));
                return new State(now, now, 0L);
            }
            result.set(new Attempt.Suppressed());
            return new State(prev.lastReportedAt(), now, prev.suppressedSinceLastReport() + 1L);
        });

        return result.get();
    }

    Optional<Recovery> recover(String key) {
        Objects.requireNonNull(key, "key must not be null");
        State removed = states.remove(key);
        if (removed == null) {
            return Optional.empty();
        }
        return Optional.of(new Recovery(removed.suppressedSinceLastReport(), removed.lastErrorAt()));
    }

    String formatFailureMessage(String key, String reason, Attempt.Report report) {
        Objects.requireNonNull(report, "report must not be null");
        Objects.requireNonNull(reason, "reason must not be null");
        String scope = formatScope(key);
        if (report.previousReportAt() == null) {
            return String.format(Locale.ROOT, "RBA %s failure%s: %s (suppressed=0)", source, scope, reason);
        }
        return String.format(Locale.ROOT, "RBA %s failure%s: %s (suppressed=%d since %s)", source, scope, reason,
                report.suppressedSinceLastReport(), truncateToSeconds(report.previousReportAt()));
    }

    String formatRecoveryMessage(String key, Recovery recovery) {
        Objects.requireNonNull(recovery, "recovery must not be null");
        return String.format(Locale.ROOT, "RBA %s recovered%s: suppressed=%d, last error at %s", source,
                formatScope(key), recovery.suppressedSinceLastReport(), truncateToSeconds(recovery.lastErrorAt()));
    }

    private String formatScope(String key) {
        if (scopeLabel == null || scopeLabel.isBlank()) {
            return "";
        }
        return String.format(Locale.ROOT, " [%s=%s]", scopeLabel, key);
    }

    private static Instant truncateToSeconds(Instant instant) {
        return instant.truncatedTo(ChronoUnit.SECONDS);
    }
}
