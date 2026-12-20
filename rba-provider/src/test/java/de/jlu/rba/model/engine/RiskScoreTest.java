package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RiskScoreTest {

    @ParameterizedTest
    @ValueSource(doubles = { 0.0, 0.25, 0.5, 0.99, 1.0 })
    void acceptsScoresWithinBounds(double value) {
        RiskScore score = new RiskScore(value);
        assertEquals(value, score.value());
    }

    @Test
    void rejectsNaN() {
        assertThrows(IllegalStateException.class, () -> new RiskScore(Double.NaN));
    }

    @Test
    void rejectsAboveOne() {
        assertThrows(IllegalStateException.class, () -> new RiskScore(Math.nextUp(1.0)));
    }

    @Test
    void rejectsNegativeMinValue() {
        assertThrows(IllegalStateException.class, () -> new RiskScore(-Double.MIN_VALUE));
    }

    @ParameterizedTest
    @ValueSource(doubles = { Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY })
    void rejectsInfiniteValues(double value) {
        assertThrows(IllegalStateException.class, () -> new RiskScore(value));
    }
}