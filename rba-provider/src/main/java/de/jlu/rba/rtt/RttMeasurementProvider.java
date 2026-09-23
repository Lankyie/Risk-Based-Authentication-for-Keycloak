package de.jlu.rba.rtt;

import java.util.OptionalInt;

import org.keycloak.authentication.AuthenticationFlowContext;

import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.RttBucket;
import de.jlu.rba.model.RttMeasurement;

public class RttMeasurementProvider {

    private final int rttMaxPlausibleMs;
    private final int rttMinRounds;

    public RttMeasurementProvider(int rttMaxPlausibleMs, int rttMinRounds) {
        this.rttMaxPlausibleMs = rttMaxPlausibleMs;
        this.rttMinRounds = rttMinRounds;
    }

    public RttMeasurement measure(AuthenticationFlowContext context) {
        String raw = readRawRtt(context);
        OptionalInt parsed = parseChecked(raw);

        if (parsed.isEmpty()) {
            return new RttMeasurement(
                    FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED);
        }

        int rttMs = parsed.getAsInt();

        return new RttMeasurement(Integer.toString(rttMs), RttBucket.of(parsed.getAsInt()));
    }

    private OptionalInt parseChecked(String raw) {
        if (raw == null || raw.isBlank()) {
            return OptionalInt.empty();
        }

        final int ms;

        try {
            ms = Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return OptionalInt.empty();
        }

        if (ms <= 0 || ms > rttMaxPlausibleMs) {
            return OptionalInt.empty();
        }

        return OptionalInt.of(ms);
    }

    private String readRawRtt(AuthenticationFlowContext context) {
        // RTT source will be connected here
        return FeatureValues.UNRESOLVED;
    }
}