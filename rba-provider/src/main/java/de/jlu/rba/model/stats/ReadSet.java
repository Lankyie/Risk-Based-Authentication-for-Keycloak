package de.jlu.rba.model.stats;

import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;

public record ReadSet(Set<NodeKey> nodeKeys, Set<ParentKey> parentKeys, Set<FeatureKey> distinctFeatures) {

    public ReadSet {
        nodeKeys = Set.copyOf(Objects.requireNonNull(nodeKeys, "Node keys must not be null."));
        parentKeys = Set.copyOf(Objects.requireNonNull(parentKeys, "Parent keys must not be null."));
        distinctFeatures = Set.copyOf(Objects.requireNonNull(distinctFeatures, "Distinct features must not be null."));
    }

    public static ReadSet empty() {
        return new ReadSet(Set.of(), Set.of(), Set.of());
    }

    public static ReadSet forLogin(FeatureValues values) {
        Objects.requireNonNull(values, "Feature values must not be null.");

        Set<NodeKey> nodeKeys = new LinkedHashSet<>();
        Set<ParentKey> parentKeys = new LinkedHashSet<>();
        Set<FeatureKey> distinctFeatures = EnumSet.noneOf(FeatureKey.class);

        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                addMarginalNodeKey(nodeKeys, values, edge);
            } else {
                distinctFeatures.add(edge.child());
                addConditionalKeys(nodeKeys, parentKeys, values, edge);
            }
        }

        return new ReadSet(nodeKeys, parentKeys, distinctFeatures);
    }

    private static void addMarginalNodeKey(Set<NodeKey> nodeKeys, FeatureValues values, StatEdge marginalEdge) {
        FeatureKey child = marginalEdge.child();
        String rawChild = values.getValue(child);
        if (isUnresolved(rawChild)) {
            return;
        }
        nodeKeys.add(NodeKey.of(marginalEdge, StatEdge.ROOT, child.toAggregateValue(rawChild)));
    }

    private static void addConditionalKeys(Set<NodeKey> nodeKeys, Set<ParentKey> parentKeys, FeatureValues values,
            StatEdge edge) {
        FeatureKey parent = edge.parent();
        FeatureKey child = edge.child();

        String rawParent = values.getValue(parent);
        String rawChild = values.getValue(child);
        if (isUnresolved(rawParent) || isUnresolved(rawChild)) {
            return;
        }

        String parentAggregate = parent.toAggregateValue(rawParent);
        String childAggregate = child.toAggregateValue(rawChild);

        nodeKeys.add(NodeKey.of(edge, parentAggregate, childAggregate));
        parentKeys.add(new ParentKey(child, childAggregate));
    }

    private static boolean isUnresolved(String value) {
        return FeatureValues.UNRESOLVED.equals(value);
    }
}
