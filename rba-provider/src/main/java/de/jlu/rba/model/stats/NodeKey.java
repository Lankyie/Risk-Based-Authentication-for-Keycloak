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

        boolean rootDiscriminator = StatEdge.ROOT.equals(parentDiscriminator);
        boolean rootValue = StatEdge.ROOT.equals(parentValue);
        if (rootDiscriminator != rootValue) {
            throw new IllegalArgumentException("Inconsistent root discriminator and parent value: discriminator="
                    + parentDiscriminator + " parentValue=" + parentValue);
        }
    }

    public static NodeKey of(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
        Objects.requireNonNull(edge, "StatEdge must not be null.");
        Objects.requireNonNull(childAggregateValue, "Child aggregate value must not be null.");
        String resolvedParentValue = edge.isMarginal() ? StatEdge.ROOT
                : Objects.requireNonNull(parentAggregateValue, "Parent aggregate value must not be null.");
        return new NodeKey(edge.parentDiscriminator(), resolvedParentValue, edge.child(), childAggregateValue);
    }
}
