package de.jlu.rba.model.engine;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

public final class SimpleRiskEngine implements RiskEngine {

    private static final Set<FeatureKey> MODEL_FEATURES = EnumSet.of(FeatureKey.IP_ADDRESS, FeatureKey.UA_STRING);

    private final Set<FeatureKey> features;

    public SimpleRiskEngine(FeatureWeightings weightings) {
        Objects.requireNonNull(weightings, "Feature weightings must not be null.");

        Set<FeatureKey> scored = EnumSet.noneOf(FeatureKey.class);
        scored.addAll(weightings.features());
        scored.retainAll(MODEL_FEATURES);

        if (scored.isEmpty()) {
            throw new IllegalArgumentException(
                    "RBA: SimpleRiskEngine: none of the configured features is part of the SIMPLE model " + MODEL_FEATURES);
        }

        this.features = Collections.unmodifiableSet(scored);
    }

    @Override
    public RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats) {
        Objects.requireNonNull(loginContext, "Login context must not be null.");
        Objects.requireNonNull(userHistory, "User history must not be null.");

        FeatureValues values = loginContext.features();
        int unmatched = 0;

        for (FeatureKey feature : features) {
            if (!seenBefore(feature, values, userHistory)) {
                unmatched ++;
            }
        }

        return new RiskScore((double) unmatched / features.size());
    }

    @Override 
    public String modelId() {
        return "SIMPLE";
    }

    private static boolean seenBefore(FeatureKey feature, FeatureValues values, UserHistory userHistory) {
        String value = values.getValue(feature);

        if (FeatureValues.UNRESOLVED.equals(value)) {
            return false;
        }

        return userHistory.countValueFrequencyInUserHistory(feature, feature.toAggregateValue(value)) > 0;
    }
}