package de.jlu.rba.model.stats;

import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.feature.FeatureKey;

public record ReadSet(Set<NodeKey> nodeKeys, Set<ParentKey> parentKeys, Set<FeatureKey> distinctFeatures) {

    public ReadSet {
        nodeKeys = Set.copyOf(Objects.requireNonNull(nodeKeys, "Node keys must not be null."));
        parentKeys = Set.copyOf(Objects.requireNonNull(parentKeys, "Parent keys must not be null."));
        distinctFeatures = Set.copyOf(Objects.requireNonNull(distinctFeatures, "Distinct features must not be null."));
    }

    public static ReadSet empty() {
        return new ReadSet(Set.of(), Set.of(), Set.of());
    }
}
