package de.jlu.rba.model.decision;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.engine.RiskScore;

class ThresholdsTest {

    private final Thresholds thresholds = new Thresholds(0.5, 0.9, true);

    @Test
    void zeroScoreAllows() {
        assertEquals(RiskDecision.ALLOW, thresholds.decide(score(0.0)));
    }

    @Test
    void negativeZeroAllows() {
        assertEquals(RiskDecision.ALLOW, thresholds.decide(score(-0.0)));
    }

    @Test
    void scoreJustBelowMfaAllows() {
        assertEquals(RiskDecision.ALLOW, thresholds.decide(score(Math.nextDown(0.5))));
    }

    @Test
    void scoreAtMfaRequiresMfa() {
        assertEquals(RiskDecision.MFA, thresholds.decide(score(0.5)));
    }

    @Test
    void scoreJustBelowRejectRequiresMfa() {
        assertEquals(RiskDecision.MFA, thresholds.decide(score(Math.nextDown(0.9))));
    }

    @Test
    void scoreAtRejectRejects() {
        assertEquals(RiskDecision.REJECT, thresholds.decide(score(0.9)));
    }

    @Test
    void maximumScoreRejects() {
        assertEquals(RiskDecision.REJECT, thresholds.decide(score(1.0)));
    }

    @Test
    void disabledRejectCapsAtMfa() {
        assertEquals(RiskDecision.MFA, new Thresholds(0.5, 0.9, false).decide(score(1.0)));
    }

    @Test
    void outOfRangeScoresFailLoudly() {
        double[] values = { Double.NaN, -Double.MIN_VALUE, -1.0e-12, Math.nextUp(1.0), 2.0,
                Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY };
        for (double value : values) {
            assertThrows(IllegalStateException.class, () -> thresholds.decide(score(value)), "score " + value);
        }
    }

    @Test
    void rejectsNullScore() {
        assertThrows(NullPointerException.class, () -> thresholds.decide(null));
    }

    @Test
    void rejectsInvalidMfaThreshold() {
        double[] values = { 0.0, -0.0, -0.1, Double.MIN_VALUE, Math.nextDown(0.10), Math.nextUp(0.99), 1.0,
                Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY };
        for (double value : values) {
            assertThrows(IllegalArgumentException.class, () -> new Thresholds(value, 0.99, false), "mfa " + value);
        }
    }

    @Test
    void rejectsRejectThresholdNotAboveMfa() {
        assertThrows(IllegalArgumentException.class, () -> new Thresholds(0.5, 0.5, true));
        assertThrows(IllegalArgumentException.class, () -> new Thresholds(0.5, 0.4, true));
        assertThrows(IllegalArgumentException.class, () -> new Thresholds(0.5, Math.nextDown(0.5), true));
        assertThrows(IllegalArgumentException.class, () -> new Thresholds(0.99, 0.99, true));
    }

    @Test
    void rejectsInvalidRejectThresholdWhenEnabled() {
        double[] values = { Math.nextUp(0.99), 1.0, Double.NaN, Double.POSITIVE_INFINITY,
                Double.NEGATIVE_INFINITY };
        for (double value : values) {
            assertThrows(IllegalArgumentException.class, () -> new Thresholds(0.5, value, true), "reject " + value);
        }
    }

    @Test
    void ignoresRejectThresholdWhenDisabled() {
        for (double reject : new double[] { Double.NaN, 0.0, 0.4, 5.0, Double.NEGATIVE_INFINITY }) {
            Thresholds disabled = new Thresholds(0.5, reject, false);
            assertEquals(RiskDecision.MFA, disabled.decide(score(1.0)), "reject " + reject);
            assertEquals(RiskDecision.ALLOW, disabled.decide(score(0.0)), "reject " + reject);
        }
    }

    @Test
    void acceptsBoundaryConfiguration() {
        Thresholds bounds = new Thresholds(0.10, 0.99, true);
        assertEquals(RiskDecision.ALLOW, bounds.decide(score(Math.nextDown(0.10))));
        assertEquals(RiskDecision.MFA, bounds.decide(score(0.10)));
        assertEquals(RiskDecision.MFA, bounds.decide(score(Math.nextDown(0.99))));
        assertEquals(RiskDecision.REJECT, bounds.decide(score(0.99)));
        assertEquals(RiskDecision.REJECT, bounds.decide(score(1.0)));
    }

    @Test
    void acceptsAdjacentMfaAndRejectThresholds() {
        Thresholds adjacent = new Thresholds(0.5, Math.nextUp(0.5), true);
        assertEquals(RiskDecision.MFA, adjacent.decide(score(0.5)));
        assertEquals(RiskDecision.REJECT, adjacent.decide(score(Math.nextUp(0.5))));
    }

    @Test
    void rangeCheckReturnsValueUnchanged() {
        for (double value : new double[] { Thresholds.MIN, 0.5, Thresholds.MAX }) {
            assertEquals(value, Thresholds.requireInRange("value", value), 0.0);
        }
    }

    @Test
    void rangeCheckRejectsJustOutsideBounds() {
        assertThrows(IllegalArgumentException.class,
                () -> Thresholds.requireInRange("value", Math.nextDown(Thresholds.MIN)));
        assertThrows(IllegalArgumentException.class,
                () -> Thresholds.requireInRange("value", Math.nextUp(Thresholds.MAX)));
    }

    @Test
    void rangeCheckReportsGivenName() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Thresholds.requireInRange("RBA: risk-threshold-mfa", 1.5));
        assertEquals("RBA: risk-threshold-mfa must be between 0.10 and 0.99, got 1.5", e.getMessage());
    }

    private static RiskScore score(double value) {
        RiskScore score = mock(RiskScore.class);
        when(score.value()).thenReturn(value);
        return score;
    }
}