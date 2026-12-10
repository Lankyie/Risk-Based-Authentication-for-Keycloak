package de.jlu.rba.model.stats;

import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import de.jlu.rba.model.feature.FeatureKey;

public final class GlobalStatsSnapshot implements GlobalStats {

    public record GlobalRow(StatWindow window, long numGlobal, long numUsers, Map<FeatureKey, Long> observations) {

        public GlobalRow {
            Objects.requireNonNull(window, "Window must not be null.");
            if (numGlobal < 0L) {
                throw new IllegalArgumentException("numGlobal must not be negative.");
            }
            if (numUsers < 0L) {
                throw new IllegalArgumentException("numUsers must not be negative.");
            }
            observations = requireAllObservations(observations);
        }

        private static Map<FeatureKey, Long> requireAllObservations(Map<FeatureKey, Long> observations) {
            Objects.requireNonNull(observations, "Observations must not be null.");
            EnumMap<FeatureKey, Long> copy = new EnumMap<>(FeatureKey.class);
            for (FeatureKey key : FeatureKey.values()) {
                Long value = observations.get(key);
                if (value == null) {
                    throw new IllegalArgumentException("Missing global observation count for feature: " + key);
                }
                if (value < 0L) {
                    throw new IllegalArgumentException(
                            "Negative global observation count for feature " + key + ": " + value);
                }
                copy.put(key, value);
            }
            return Map.copyOf(copy);
        }
    }

    private final GlobalRow globalRow;
    private final Map<NodeKey, Long> nodeCounts;
    private final Map<ParentKey, Long> rawConditionalSums;
    private final Map<FeatureKey, Long> distinctCounts;

    private GlobalStatsSnapshot(Builder builder) {
        this.globalRow = builder.globalRow;

        Map<NodeKey, Long> nodes = new LinkedHashMap<>();
        for (NodeKey key : builder.readSet.nodeKeys()) {
            nodes.put(key, builder.nodeCounts.getOrDefault(key, 0L));
        }
        this.nodeCounts = Map.copyOf(nodes);

        Map<ParentKey, Long> parents = new LinkedHashMap<>();
        for (ParentKey key : builder.readSet.parentKeys()) {
            parents.put(key, builder.rawConditionalSums.getOrDefault(key, 0L));
        }
        this.rawConditionalSums = Map.copyOf(parents);

        Map<FeatureKey, Long> distinct = new EnumMap<>(FeatureKey.class);
        for (FeatureKey feature : builder.readSet.distinctFeatures()) {
            distinct.put(feature, builder.distinctCounts.getOrDefault(feature, 0L));
        }
        this.distinctCounts = Map.copyOf(distinct);
    }

    public Optional<StatWindow> window() {
        return Optional.ofNullable(globalRow).map(GlobalRow::window);
    }

    @Override
    public long numGlobal() {
        return requireGlobalRow().numGlobal();
    }

    @Override
    public long numUsers() {
        return requireGlobalRow().numUsers();
    }

    @Override
    public long observations(FeatureKey key) {
        Objects.requireNonNull(key, "Feature key must not be null.");
        return requireGlobalRow().observations().get(key);
    }

    @Override
    public long count(FeatureKey key, String aggregateValue) {
        Objects.requireNonNull(key, "Feature key must not be null.");
        Objects.requireNonNull(aggregateValue, "Aggregate value must not be null.");
        StatEdge marginalEdge = StatEdge.marginalEdge(key)
                .orElseThrow(() -> new IllegalArgumentException("No marginal StatEdge for feature " + key));
        return nodeCount(marginalEdge, StatEdge.ROOT, aggregateValue);
    }

    @Override
    public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
        NodeKey key = NodeKey.of(edge, parentAggregateValue, childAggregateValue);
        Long value = nodeCounts.get(key);
        if (value == null) {
            throw new IllegalStateException("Node key outside loaded read set for edge " + key.edge());
        }
        return value;
    }

    @Override
    public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
        ParentKey key = new ParentKey(parent, parentAggregateValue);
        Long rawSum = rawConditionalSums.get(key);
        if (rawSum == null) {
            throw new IllegalStateException("Conditional key outside loaded read set for parent " + key.parent());
        }
        return rawSum + 1L;
    }

    @Override
    public long distinct(FeatureKey key) {
        Objects.requireNonNull(key, "Feature key must not be null.");
        Long value = distinctCounts.get(key);
        if (value == null) {
            throw new IllegalStateException("Distinct feature outside loaded read set for feature " + key.name());
        }
        return value;
    }

    private GlobalRow requireGlobalRow() {
        if (globalRow == null) {
            throw new IllegalStateException("Global statistics row is missing.");
        }
        return globalRow;
    }

    public static Builder builder(ReadSet readSet) {
        return new Builder(readSet);
    }

    public static final class Builder {

        private final ReadSet readSet;
        private GlobalRow globalRow;
        private final Map<NodeKey, Long> nodeCounts = new LinkedHashMap<>();
        private final Map<ParentKey, Long> rawConditionalSums = new LinkedHashMap<>();
        private final Map<FeatureKey, Long> distinctCounts = new EnumMap<>(FeatureKey.class);

        private Builder(ReadSet readSet) {
            this.readSet = Objects.requireNonNull(readSet, "ReadSet must not be null.");
        }

        public Builder globalRow(GlobalRow globalRow) {
            this.globalRow = Objects.requireNonNull(globalRow, "GlobalRow must not be null.");
            return this;
        }

        public Builder putNodeCount(NodeKey key, long count) {
            Objects.requireNonNull(key, "Node key must not be null.");
            if (!readSet.nodeKeys().contains(key)) {
                throw new IllegalStateException("Node key outside read set for edge " + key.edge());
            }
            if (count < 0L) {
                throw new IllegalArgumentException("Node count must not be negative (" + count + ").");
            }
            if (nodeCounts.containsKey(key)) {
                throw new IllegalStateException("Duplicate node count for edge " + key.edge());
            }
            nodeCounts.put(key, count);
            return this;
        }

        public Builder putRawConditionalSum(ParentKey key, long rawSum) {
            Objects.requireNonNull(key, "Parent key must not be null.");
            if (!readSet.parentKeys().contains(key)) {
                throw new IllegalStateException("Parent key outside read set for parent " + key.parent());
            }
            if (rawSum < 0L) {
                throw new IllegalArgumentException("rawSum must not be negative (" + rawSum + ").");
            }
            if (rawConditionalSums.containsKey(key)) {
                throw new IllegalStateException("Duplicate conditional sum for parent " + key.parent());
            }
            rawConditionalSums.put(key, rawSum);
            return this;
        }

        public Builder putDistinct(FeatureKey feature, long distinct) {
            Objects.requireNonNull(feature, "Feature must not be null.");
            if (!readSet.distinctFeatures().contains(feature)) {
                throw new IllegalStateException("Distinct feature outside read set.");
            }
            if (distinct < 0L) {
                throw new IllegalArgumentException("Distinct count must not be negative.");
            }
            if (distinctCounts.containsKey(feature)) {
                throw new IllegalStateException("Duplicate distinct count for key.");
            }
            distinctCounts.put(feature, distinct);
            return this;
        }

        public GlobalStatsSnapshot build() {
            return new GlobalStatsSnapshot(this);
        }
    }
}
