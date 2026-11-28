package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.time.Duration;

import org.jboss.resteasy.specimpl.MultivaluedMapImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import de.jlu.rba.model.RiskSource;
import de.jlu.rba.model.RttMeasurement;
import de.jlu.rba.model.RttReason;
import de.jlu.rba.model.ScoringGate;
import jakarta.ws.rs.core.MultivaluedMap;

class RttMeasurementProviderTest {

    private static final int MAX_PLAUSIBLE_MS = RttConstants.RTT_MAX_PLAUSIBLE_MS;
    private static final int MIN_ROUNDS = RttConstants.RTT_MIN_ROUNDS;
    private static final String CLIENT_IP = "203.0.113.42";
    private static final String VALID_NONCE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk012345";

    private AuthenticationFlowContext context;
    private HttpRequest httpRequest;
    private KeycloakSession session;
    private SingleUseObjectProvider store;
    private MultivaluedMap<String, String> formParams;
    private ScoringGate gate;
    private RttMeasurementProvider provider;

    @BeforeEach
    void setUp() {
        context = mock(AuthenticationFlowContext.class);
        httpRequest = mock(HttpRequest.class);
        session = mock(KeycloakSession.class);
        store = mock(SingleUseObjectProvider.class);
        formParams = new MultivaluedMapImpl<>();
        gate = new ScoringGate();
        provider = new RttMeasurementProvider(MAX_PLAUSIBLE_MS, MIN_ROUNDS);

        when(context.getHttpRequest()).thenReturn(httpRequest);
        when(httpRequest.getDecodedFormParameters()).thenReturn(formParams);
        when(context.getSession()).thenReturn(session);
        when(session.singleUseObjects()).thenReturn(store);
    }

    @Test
    void missingNonceFieldReturnsMissingFieldSentinelWithoutTouchingStore() {
        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.MISSING_FIELD), result);
        assertTrue(gate.canScore());
        verifyNoInteractions(session, store);
    }

    @Test
    void blankNonceFieldReturnsMissingFieldSentinelWithoutTouchingStore() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, "   ");

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.MISSING_FIELD), result);
        assertTrue(gate.canScore());
        verifyNoInteractions(session, store);
    }

    @Test
    void malformedNonceReturnsInvalidNonceSentinelWithoutTouchingStore() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, "invalid-short-nonce");

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.INVALID_NONCE), result);
        assertTrue(gate.canScore());
        verifyNoInteractions(session, store);
    }

    @Test
    void storeExceptionRecordsFailureInGateAndReturnsStoreUnavailableSentinel() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        when(store.remove(anyString())).thenThrow(new IllegalStateException("Infinispan unreachable"));

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.STORE_UNAVAILABLE), result);
        assertFalse(gate.canScore());
        assertEquals(1, gate.getFailures().size());
        assertEquals(RiskSource.RTT_STORE, gate.getFailures().get(0).source());
    }

    @Test
    void emptyStoreEntryReturnsUnknownNonceSentinelAndLeavesGateClean() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(null);

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.UNKNOWN_NONCE), result);
        assertTrue(gate.canScore());
        verify(store).remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE);
    }

    @Test
    void ipMismatchReturnsIpMismatchSentinelBeforeCheckingRounds() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, 42L, "198.51.100.99", 1);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.IP_MISMATCH), result);
        assertTrue(gate.canScore());
    }

    @Test
    void roundsBelowMinimumMinusOneReturnsIncompleteRoundsSentinel() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, 42L, CLIENT_IP, MIN_ROUNDS - 1);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.INCOMPLETE_ROUNDS), result);
        assertTrue(gate.canScore());
    }

    @Test
    void roundsAtExactMinimumSucceeds() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, 42L, CLIENT_IP, MIN_ROUNDS);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.measured(42), result);
        assertTrue(gate.canScore());
    }

    @Test
    void roundsAboveMinimumPlusOneSucceeds() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, 42L, CLIENT_IP, MIN_ROUNDS + 1);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.measured(42), result);
        assertTrue(gate.canScore());
    }

    @Test
    void noSampleEvenAtMaxRoundsReturnsImplausibleSentinel() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, RttConstants.NO_SAMPLE, CLIENT_IP, RttConstants.RTT_MAX_ROUNDS);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.IMPLAUSIBLE), result);
        assertTrue(gate.canScore());
    }

    @Test
    void rttAtExactMaxPlausibleMsSucceeds() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, MAX_PLAUSIBLE_MS, CLIENT_IP, MIN_ROUNDS);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.measured(MAX_PLAUSIBLE_MS), result);
        assertTrue(gate.canScore());
    }

    @Test
    void rttAboveMaxPlausibleMsPlusOneReturnsImplausibleSentinel() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RttState state = new RttState(1_000L, MAX_PLAUSIBLE_MS + 1L, CLIENT_IP, MIN_ROUNDS);
        when(store.remove(RttConstants.STATE_KEY_PREFIX + VALID_NONCE)).thenReturn(state.toMap());

        RttMeasurement result = provider.measure(context, CLIENT_IP, gate);

        assertEquals(RttMeasurement.sentinel(RttReason.IMPLAUSIBLE), result);
        assertTrue(gate.canScore());
    }

    @Test
    @Timeout(2)
    void storeExceptionWithCyclicCauseTerminatesAndRecordsFailure() {
        formParams.putSingle(RttConstants.NONCE_FIELD_NAME, VALID_NONCE);
        RuntimeException first = new RuntimeException("first");
        RuntimeException second = new RuntimeException("second");
        first.initCause(second);
        second.initCause(first);
        when(store.remove(anyString())).thenThrow(first);

        RttMeasurement result = assertTimeoutPreemptively(
                Duration.ofSeconds(1),
                () -> provider.measure(context, CLIENT_IP, gate));

        assertEquals(RttMeasurement.sentinel(RttReason.STORE_UNAVAILABLE), result);
        assertFalse(gate.canScore());
        assertEquals(1, gate.getFailures().size());
        assertEquals(RiskSource.RTT_STORE, gate.getFailures().get(0).source());
    }
}