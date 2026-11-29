package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureValues;

class RttStateTest {

    private static final String IP = "192.0.2.1";

    @Test
    void advanceDiscardsFirstRound() {
        RttState initial = new RttState(
                1000L,
                RttConstants.NO_SAMPLE,
                IP,
                0);

        RttState expected = new RttState(
                1040L,
                RttConstants.NO_SAMPLE,
                IP,
                1);

        assertEquals(expected, initial.advance(1030L, 1040L));
    }

    @Test
    void advanceDiscardsFirstRoundEvenWhenItWouldBeSmallestSample() {
        RttState initial = new RttState(
                1000L,
                RttConstants.NO_SAMPLE,
                IP,
                0);

        RttState expected = new RttState(
                1010L,
                RttConstants.NO_SAMPLE,
                IP,
                1);

        assertEquals(expected, initial.advance(1005L, 1010L));
    }

    @Test
    void advanceStoresFirstValidSample() {
        RttState initial = new RttState(
                1040L,
                RttConstants.NO_SAMPLE,
                IP,
                1);

        RttState expected = new RttState(
                1070L,
                25L,
                IP,
                2);

        assertEquals(expected, initial.advance(1065L, 1070L));
    }

    @Test
    void advancePreservesSmallerMinimum() {
        RttState initial = new RttState(
                1000L,
                25L,
                IP,
                2);

        RttState expected = new RttState(
                1050L,
                25L,
                IP,
                3);

        assertEquals(expected, initial.advance(1040L, 1050L));
    }

    @Test
    void advanceReplacesMinimumWithSmallerSample() {
        RttState initial = new RttState(
                1000L,
                25L,
                IP,
                2);

        RttState expected = new RttState(
                1025L,
                18L,
                IP,
                3);

        assertEquals(expected, initial.advance(1018L, 1025L));
    }

    @Test
    void advanceDiscardsZeroDelta() {
        RttState initial = new RttState(
                1000L,
                25L,
                IP,
                2);

        RttState expected = new RttState(
                1010L,
                25L,
                IP,
                3);

        assertEquals(expected, initial.advance(1000L, 1010L));
    }

    @Test
    void advanceDiscardsNegativeDelta() {
        RttState initial = new RttState(
                1000L,
                25L,
                IP,
                2);

        RttState expected = new RttState(
                1010L,
                25L,
                IP,
                3);

        assertEquals(expected, initial.advance(999L, 1010L));
    }

    @Test
    void advanceNeverProducesNegativeMinimumAfterClockJump() {
        RttState initial = new RttState(
                1000L,
                RttConstants.NO_SAMPLE,
                IP,
                1);

        RttState expected = new RttState(
                1010L,
                RttConstants.NO_SAMPLE,
                IP,
                2);

        assertEquals(expected, initial.advance(900L, 1010L));
    }

    @Test
    void advancePreservesIp() {
        RttState initial = new RttState(
                1000L,
                25L,
                "192.0.2.55",
                2);

        RttState expected = new RttState(
                1050L,
                25L,
                "192.0.2.55",
                3);

        assertEquals(expected, initial.advance(1040L, 1050L));
    }

    @Test
    void advanceDoesNotModifyOriginalState() {
        RttState initial = new RttState(
                1000L,
                25L,
                IP,
                2);

        initial.advance(1040L, 1050L);

        assertEquals(
                new RttState(1000L, 25L, IP, 2),
                initial);
    }

    @Test
    void advanceRejectsNonPositiveSendTimestamp() {
        RttState initial = new RttState(
                1000L,
                25L,
                IP,
                2);

        assertThrows(
                IllegalArgumentException.class,
                () -> initial.advance(1040L, 0L));

        assertThrows(
                IllegalArgumentException.class,
                () -> initial.advance(1040L, -1L));
    }

    @Test
    void isChainEndUsesConfiguredMaximumRounds() {
        RttState beforeEnd = new RttState(
                1000L,
                25L,
                IP,
                RttConstants.RTT_MAX_ROUNDS - 1);

        RttState atEnd = new RttState(
                1000L,
                25L,
                IP,
                RttConstants.RTT_MAX_ROUNDS);

        assertFalse(beforeEnd.isChainEnd());
        assertTrue(atEnd.isChainEnd());
    }

    @Test
    void toMapAndFromMapRoundTrip() {
        RttState original = new RttState(
                123456789L,
                42L,
                IP,
                3);

        Map<String, String> serialized = original.toMap();

        assertEquals("123456789", serialized.get(RttConstants.STATE_T_SEND));
        assertEquals("42", serialized.get(RttConstants.STATE_MIN));
        assertEquals(IP, serialized.get(RttConstants.STATE_IP));
        assertEquals("3", serialized.get(RttConstants.STATE_ROUNDS));
        assertEquals(original, RttState.fromMap(serialized));
    }

    @Test
    void fromMapAcceptsNoSampleSentinel() {
        Map<String, String> state = validState();
        state.put(
                RttConstants.STATE_MIN,
                Long.toString(RttConstants.NO_SAMPLE));

        assertEquals(
                new RttState(123456789L, RttConstants.NO_SAMPLE, IP, 3),
                RttState.fromMap(state));
    }

    @Test
    void fromMapRejectsNull() {
        assertNull(RttState.fromMap(null));
    }

    @Test
    void fromMapRejectsMalformedNumber() {
        Map<String, String> state = validState();
        state.put(RttConstants.STATE_T_SEND, "invalid");

        assertNull(RttState.fromMap(state));
    }

    @Test
    void fromMapRejectsMissingKey() {
        Map<String, String> state = validState();
        state.remove(RttConstants.STATE_ROUNDS);

        assertNull(RttState.fromMap(state));
    }

    @Test
    void fromMapRejectsUnresolvedIp() {
        Map<String, String> state = validState();
        state.put(RttConstants.STATE_IP, FeatureValues.UNRESOLVED);

        assertNull(RttState.fromMap(state));
    }

    @Test
    void fromMapRejectsInvalidMinimum() {
        Map<String, String> state = validState();
        state.put(RttConstants.STATE_MIN, "0");

        assertNull(RttState.fromMap(state));

        state.put(RttConstants.STATE_MIN, "-2");

        assertNull(RttState.fromMap(state));
    }

    @Test
    void fromMapRejectsNegativeRounds() {
        Map<String, String> state = validState();
        state.put(RttConstants.STATE_ROUNDS, "-1");

        assertNull(RttState.fromMap(state));
    }

    private Map<String, String> validState() {
        Map<String, String> state = new HashMap<>();
        state.put(RttConstants.STATE_T_SEND, "123456789");
        state.put(RttConstants.STATE_MIN, "42");
        state.put(RttConstants.STATE_IP, IP);
        state.put(RttConstants.STATE_ROUNDS, "3");
        return state;
    }
}