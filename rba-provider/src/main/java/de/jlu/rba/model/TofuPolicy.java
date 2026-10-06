package de.jlu.rba.model;

import java.util.Objects;
import java.util.Optional;

import org.jboss.logging.Logger;

public record TofuPolicy(TofuMode mode, int threshold, ScoringModel scoringModel) {

    private static final Logger logger = Logger.getLogger(TofuPolicy.class);
    
    public TofuPolicy {
        Objects.requireNonNull(mode, "TOFU mode must not be null.");
        Objects.requireNonNull(scoringModel, "TOFU scoring model must not be null.");

        if (threshold <= 0) {
            throw new IllegalArgumentException("TOFU threshold must be positive, got " + threshold);
        }
    }

    public Optional<TofuMode> modeFor(UserHistory history) {
        long rows = history.loadedRows();
        if (rows < 0) {
            throw new IllegalStateException("Loaded rows must not be negative, got " + rows);
        }
        if (rows >= threshold) {
            return Optional.empty();
        }
        if (mode == TofuMode.SIMPLE && rows == 0) {
            logger.debugf("RBA TOFU: configured mode SIMPLE cannot score an empty history, using REQUIRE_MFA");
            return Optional.of(TofuMode.REQUIRE_MFA);
        }
        return Optional.of(mode);
    }
}