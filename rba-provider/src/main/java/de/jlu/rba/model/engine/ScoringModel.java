package de.jlu.rba.model.engine;

import java.util.Objects;

import de.jlu.rba.model.decision.Thresholds;

public record ScoringModel (RiskEngine engine, Thresholds thresholds)  {
    
    public ScoringModel {
        Objects.requireNonNull(engine, "Scoring engine must not be null.");
        Objects.requireNonNull(thresholds, "Scoring thresholds must not be null.");
    }
}
