package de.jlu.rba.model.feature;

import java.util.Objects;

public record RttMeasurement(String raw, String bucket, RttReason reason) {

    public RttMeasurement {
        Objects.requireNonNull(raw, "raw must not be null");
        Objects.requireNonNull(bucket, "bucket must not be null");
        Objects.requireNonNull(reason, "reason must not be null");

        if (reason.isMeasured()) {
            if (FeatureValues.UNRESOLVED.equals(raw) || FeatureValues.UNRESOLVED.equals(bucket)) {
                throw new IllegalArgumentException("RBA RTT: MEASURED RTT requires resolved raw and bucket, got raw=" + raw + ", bucket=" + bucket);
            }
            int parsedMs;
            try {
                parsedMs = Integer.parseInt(raw);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("RBA RTT: MEASURED RTT must be an integer, got: " + raw, e);
            }
            if (!Integer.toString(parsedMs).equals(raw)) {
                throw new IllegalArgumentException("RBA RTT: MEASURED RTT raw must be in canonical integer form, got: " + raw);
            }
            if (parsedMs <= 0) {
                throw new IllegalArgumentException("RBA RTT: MEASURED RTT must be positive, got " + parsedMs);
            }
            if (!RttBucket.of(parsedMs).equals(bucket)) {
                throw new IllegalArgumentException("RBA RTT: MEASURED RTT bucket " + bucket + " does not match raw " + parsedMs);
            }
        } else {
            if (!FeatureValues.UNRESOLVED.equals(raw) || !FeatureValues.UNRESOLVED.equals(bucket)) {
                throw new IllegalArgumentException("RBA RTT: Sentinel RTT (" + reason + ") requires UNRESOLVED raw and bucket, got raw=" + raw + ", bucket=" + bucket);
            }
        }
    }

    public static RttMeasurement measured(int rttMs) {
        if (rttMs <= 0) {
            throw new IllegalArgumentException("RBA RTT: RTT must be positive, got: " + rttMs);
        }
        return new RttMeasurement(Integer.toString(rttMs), RttBucket.of(rttMs), RttReason.MEASURED);
    }

    public static RttMeasurement sentinel(RttReason reason) {
        if (reason == RttReason.MEASURED) {
            throw new IllegalArgumentException("RBA RTT: Sentinel measurement can not have reason MEASURED.");
        }
        return new RttMeasurement(FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED, reason);
    }
}
