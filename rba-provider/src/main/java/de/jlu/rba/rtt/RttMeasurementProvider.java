package de.jlu.rba.rtt;

import org.keycloak.authentication.AuthenticationFlowContext;

import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.RttBucket;
import de.jlu.rba.model.RttMeasurement;

public class RttMeasurementProvider {

    public RttMeasurement measure (AuthenticationFlowContext context) {
        String raw = readRawRtt(context);

        if (!isPlausible(raw)) {
            return new RttMeasurement(
                FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED);
        }

        int rttMs = Integer.parseInt(raw);
        return new RttMeasurement(raw, RttBucket.of(rttMs));
    }

    private boolean isPlausible (String raw) {
        if (raw == null || raw.isBlank()) {
            return false;
        }

        try {
            return Integer.parseInt(raw) > 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private String readRawRtt (AuthenticationFlowContext context) {
        // RTT source will be connected here
        return FeatureValues.UNRESOLVED;
    }
}