package de.jlu.rba.model;

import java.util.Objects;

public record ScoringModel (RiskEngine engine, Thresholds thresholds, double score)  {
    
    public ScoringModel {
        Objects.requireNonNull(engine, "Scoring engine must not be null.");
        Objects.requireNonNull(thresholds, "Scoring thresholds must not be null.");
    }
}
