package de.jlu.rba.model.decision;

import java.util.Locale;
import java.util.Objects;

import de.jlu.rba.model.engine.RiskScore;

public record Thresholds(double mfaThreshold, double rejectThreshold, boolean rejectThresholdEnabled) {

    public static final double MIN = 0.10;
    public static final double MAX = 0.99;

    public Thresholds {
        requireInRange("mfa-threshold", mfaThreshold);
        if (rejectThresholdEnabled) {
            requireInRange("reject-threshold", rejectThreshold);
            if (rejectThreshold <= mfaThreshold) {
                throw new IllegalArgumentException("reject-threshold must be greater than mfaThreshold, got "
                        + rejectThreshold + " <= " + mfaThreshold);
            }
        }
    }

    public static double requireInRange(String name, double value) {
        if (!(value >= MIN && value <= MAX)) {
            throw new IllegalArgumentException(
                    String.format(Locale.ROOT, "%s must be between %.2f and %.2f, got %s", name, MIN, MAX, value));
        }
        return value;
    }

    public static Thresholds mfaOnly(double mfaThreshold) {
        return new Thresholds(mfaThreshold, 1.0, false);
    }

    public RiskDecision decide(RiskScore score) {
        Objects.requireNonNull(score, "Risk Score must not be null.");
        double value = score.value();

        if (Double.isNaN(value) || value < 0.0 || value > 1.0) {
            throw new IllegalStateException("Risk score out of range: " + value);
        }
        if (rejectThresholdEnabled && value >= rejectThreshold) {
            return RiskDecision.REJECT;
        }
        if (value >= mfaThreshold) {
            return RiskDecision.MFA;
        }
        return RiskDecision.ALLOW;
    }
}