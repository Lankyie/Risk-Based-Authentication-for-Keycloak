package de.jlu.rba.model;

import java.util.Objects;

public record TofuPolicy(TofuMode mode, int threshold, ScoringModel scoringModel) {
    
    public TofuPolicy {
        Objects.requireNonNull(mode, "TOFU mode must not be null.");
        Objects.requireNonNull(scoringModel, "TOFU scoring model must not be null.");

        if (threshold <= 0) {
            throw new IllegalArgumentException("TOFU threshold must be positive, got " + threshold);
        }
    }

    public TofuMode modeFor(UserHistory history) {
        long rows = history.loadedRows();
        if (rows < 0) {
            throw new IllegalStateException("Loaded rows must not be negative, got " + rows);
        }
        return rows < threshold ? mode : TofuMode.OFF;
    }
}