package de.jlu.rba.model.feature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.EnumSource.Mode;

class RttMeasurementTest {

    @Test
    void measuredFactoryCreatesValidInstance() {
        RttMeasurement measurement = RttMeasurement.measured(42);

        assertEquals("42", measurement.raw());
        assertEquals("25", measurement.bucket());
        assertEquals(RttReason.MEASURED, measurement.reason());
    }

    @Test
    void measuredFactoryRejectsZeroAndNegative() {
        assertThrows(IllegalArgumentException.class, () -> RttMeasurement.measured(0));
        assertThrows(IllegalArgumentException.class, () -> RttMeasurement.measured(-1));
    }

    @ParameterizedTest
    @EnumSource(value = RttReason.class, mode = Mode.EXCLUDE, names = "MEASURED")
    void sentinelFactoryCreatesValidSentinelForEveryNonMeasuredReason(RttReason reason) {
        RttMeasurement measurement = RttMeasurement.sentinel(reason);

        assertEquals(FeatureValues.UNRESOLVED, measurement.raw());
        assertEquals(FeatureValues.UNRESOLVED, measurement.bucket());
        assertEquals(reason, measurement.reason());
    }

    @Test
    void sentinelFactoryRejectsMeasuredAndNull() {
        assertThrows(IllegalArgumentException.class, () -> RttMeasurement.sentinel(RttReason.MEASURED));
        assertThrows(NullPointerException.class, () -> RttMeasurement.sentinel(null));
    }

    @Test
    void constructorRejectsUnresolvedFieldsWithMeasuredReason() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new RttMeasurement(FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED, RttReason.MEASURED));
        assertThrows(
                IllegalArgumentException.class,
                () -> new RttMeasurement(FeatureValues.UNRESOLVED, "25", RttReason.MEASURED));
        assertThrows(
                IllegalArgumentException.class,
                () -> new RttMeasurement("42", FeatureValues.UNRESOLVED, RttReason.MEASURED));
    }

    @Test
    void constructorRejectsNonPositiveOrUnparseableOrMismatchedRawForMeasured() {
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement("0", "0", RttReason.MEASURED));
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement("-5", "0", RttReason.MEASURED));
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement(" 42 ", "25", RttReason.MEASURED));
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement("042", "25", RttReason.MEASURED));
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement("+42", "25", RttReason.MEASURED));
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement("42", "800", RttReason.MEASURED));
    }

    @ParameterizedTest
    @EnumSource(value = RttReason.class, mode = Mode.EXCLUDE, names = "MEASURED")
    void constructorRejectsResolvedFieldsWithSentinelReason(RttReason reason) {
        assertThrows(IllegalArgumentException.class, () -> new RttMeasurement("42", "25", reason));
        assertThrows(
                IllegalArgumentException.class,
                () -> new RttMeasurement("42", FeatureValues.UNRESOLVED, reason));
        assertThrows(
                IllegalArgumentException.class,
                () -> new RttMeasurement(FeatureValues.UNRESOLVED, "25", reason));
    }

    @Test
    void constructorRejectsNullInAnyField() {
        assertThrows(NullPointerException.class, () -> new RttMeasurement(null, "25", RttReason.MEASURED));
        assertThrows(NullPointerException.class, () -> new RttMeasurement("42", null, RttReason.MEASURED));
        assertThrows(NullPointerException.class, () -> new RttMeasurement("42", "25", null));
    }
}