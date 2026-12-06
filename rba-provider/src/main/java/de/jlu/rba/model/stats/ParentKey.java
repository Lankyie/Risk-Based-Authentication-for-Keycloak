package de.jlu.rba.model.stats;

import java.util.Objects;

import de.jlu.rba.model.feature.FeatureKey;

public record ParentKey(FeatureKey parent, String parentAggregateValue) {
    
    public ParentKey {
        Objects.requireNonNull(parent, "Parent feature must not be null.");
        Objects.requireNonNull(parentAggregateValue, "Parent aggregate value must not be null.");
    }
}
