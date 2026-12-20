package de.jlu.rba.model.engine;

public record RiskScore(double value) {
    public RiskScore {
        if (Double.isNaN(value) || value < 0.0d || value > 1.0d) {
            throw new IllegalStateException("RiskScore value must be within [0.0, 1.0], got: " + value);
        }
    }
}
