package de.jlu.rba.model.stats;

import java.util.Objects;

import de.jlu.rba.model.feature.FeatureKey;

public record NodeKey(String parentDiscriminator, String parentValue, FeatureKey childFeature,
        String childAggregateValue) {

    public NodeKey {
        Objects.requireNonNull(parentDiscriminator, "Parent discriminator must not be null.");
        Objects.requireNonNull(parentValue, "Parent value must not be null.");
        Objects.requireNonNull(childFeature, "Child feature must not be null.");
        Objects.requireNonNull(childAggregateValue, "Child aggregate value must not be null.");

        if (StatEdge.ROOT.equals(parentDiscriminator) && !StatEdge.ROOT.equals(parentValue)) {
            throw new IllegalArgumentException("Root discriminator requires root parentValue, got: " + parentValue);
        }
    }

    public static NodeKey of(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
        Objects.requireNonNull(edge, "StatEdge must not be null.");
        Objects.requireNonNull(childAggregateValue, "Child aggregate value must not be null.");
        String resolvedParentValue = edge.isMarginal() ? StatEdge.ROOT
                : Objects.requireNonNull(parentAggregateValue, "Parent aggregate value must not be null.");
        return new NodeKey(edge.parentDiscriminator(), resolvedParentValue, edge.child(), childAggregateValue);
    }

    public StatEdge edge() {
        if (StatEdge.ROOT.equals(parentDiscriminator())) {
            return StatEdge.marginalEdge(childFeature()).orElseThrow(
                    () -> new IllegalStateException("No marginal StatEdge for childFeature=" + childFeature()));
        }
        FeatureKey parent = FeatureKey.fromKey(parentDiscriminator());
        return StatEdge.conditionalEdge(parent, childFeature()).orElseThrow(() -> new IllegalStateException(
                "No conditional StatEdge for parent=" + parent + ", childFeature=" + childFeature()));
    }
}
