package de.jlu.rba.model.feature;

import java.util.Objects;

public record LoginContext(FeatureValues features, EventMetadata metadata) {
    public LoginContext {
        Objects.requireNonNull(features, "Features must not be null.");
        Objects.requireNonNull(metadata, "Metadata must not be null.");
    }
}
