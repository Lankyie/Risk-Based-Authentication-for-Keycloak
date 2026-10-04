package de.jlu.rba.model;

import java.util.Objects;

public final class FnnRiskEngine implements RiskEngine {

    private final FeatureWeightings weightings;

    public FnnRiskEngine(FeatureWeightings weightings) {
        this.weightings = Objects.requireNonNull(weightings, "Feature weightings must not be null");
    }

    @Override
    public RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats) {
        Objects.requireNonNull(loginContext, "Login context must not be null.");
        Objects.requireNonNull(userHistory, "User history must not be null.");

        // placeholder during implementation
        double value = 0.0;

        return new RiskScore(value);
    }
}
