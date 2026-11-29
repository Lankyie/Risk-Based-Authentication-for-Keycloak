package de.jlu.rba.rtt;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Set;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.SingleUseObjectProvider;

import de.jlu.rba.model.feature.RttMeasurement;
import de.jlu.rba.model.feature.RttReason;
import de.jlu.rba.model.source.RiskSource;
import de.jlu.rba.model.source.ScoringGate;

public class RttMeasurementProvider {

    private static final Logger logger = Logger.getLogger(RttMeasurementProvider.class);

    private final int rttMaxPlausibleMs;
    private final int rttMinRounds;

    public RttMeasurementProvider(int rttMaxPlausibleMs, int rttMinRounds) {
        this.rttMaxPlausibleMs = rttMaxPlausibleMs;
        this.rttMinRounds = rttMinRounds;
    }

    public RttMeasurement measure(AuthenticationFlowContext context, String normalizedIp, ScoringGate gate) {
        String nonce = context.getHttpRequest().getDecodedFormParameters().getFirst(RttConstants.NONCE_FIELD_NAME);

        if (nonce == null || nonce.isBlank()) {
            return RttMeasurement.sentinel(RttReason.MISSING_FIELD);
        }
        if (!RttNonce.isWellFormed(nonce)) {
            return RttMeasurement.sentinel(RttReason.INVALID_NONCE);
        }

        final Map<String, String> raw;
        try {
            SingleUseObjectProvider store = context.getSession().singleUseObjects();
            raw = store.remove(RttConstants.STATE_KEY_PREFIX + nonce);
        } catch (RuntimeException e) {
            logger.errorf("RBA RTT: RTT store remove failed (exception=%s, cause=%s)", e.getClass().getName(),
                    causeType(e));
            gate.record(RiskSource.RTT_STORE, "RBA RTT: RTT store remove failed: " + e.getClass().getSimpleName());
            return RttMeasurement.sentinel(RttReason.STORE_UNAVAILABLE);
        }

        RttState state = RttState.fromMap(raw);
        if (state == null) {
            return RttMeasurement.sentinel(RttReason.UNKNOWN_NONCE);
        }
        if (!state.ip().equals(normalizedIp)) {
            return RttMeasurement.sentinel(RttReason.IP_MISMATCH);
        }
        if (state.rounds() < rttMinRounds) {
            return RttMeasurement.sentinel(RttReason.INCOMPLETE_ROUNDS);
        }

        long min = state.min();
        if (min == RttConstants.NO_SAMPLE || min > rttMaxPlausibleMs) {
            return RttMeasurement.sentinel(RttReason.IMPLAUSIBLE);
        }

        return RttMeasurement.measured((int) min);
    }

    private static String causeType(Throwable t) {
        Set<Throwable> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        visited.add(t);
        Throwable root = null;
        Throwable cause = t.getCause();
        while (cause != null && visited.add(cause)) {
            root = cause;
            cause = cause.getCause();
        }
        return root != null ? root.getClass().getName() : "none";
    }
}