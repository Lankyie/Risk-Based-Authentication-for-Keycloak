package de.jlu.rba.model.stats;

import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;

public final class UserHistory {

    private final long totalLogins;
    private final long loadedRows;
    private final boolean truncated;
    private final Map<FeatureKey, Map<String, Long>> marginal;
    private final Map<StatEdge, Map<String, Map<String, Long>>> conditional;
    private final Map<FeatureKey, Long> observations;

    private UserHistory(long totalLogins, long loadedRows, boolean truncated,
            Map<FeatureKey, Map<String, Long>> marginal,
            Map<StatEdge, Map<String, Map<String, Long>>> conditional) {
        this.totalLogins = totalLogins;
        this.loadedRows = loadedRows;
        this.truncated = truncated;
        this.marginal = marginal;
        this.conditional = conditional;
        this.observations = calculateObservations(marginal);
    }

    public static UserHistory empty() {
        return new UserHistory(0L, 0L, false, Map.of(), Map.of());
    }

    public long totalLogins() {
        return totalLogins;
    }

    public long loadedRows() {
        return loadedRows;
    }

    public boolean isTruncated() {
        return truncated;
    }

    public long observations(FeatureKey key) {
        return observations.getOrDefault(key, 0L);
    }

    public long countValueFrequencyInUserHistory(FeatureKey key, String aggregateValue) {
        return marginal.getOrDefault(key, Map.of()).getOrDefault(aggregateValue, 0L);
    }

    public long countEdgeCountPerParentValue(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
        return conditional.getOrDefault(edge, Map.of()).getOrDefault(parentAggregateValue, Map.of())
                .getOrDefault(childAggregateValue, 0L);
    }

    public long distinctChildrenPerParentValue(StatEdge edge, String parentAggregateValue) {
        return conditional.getOrDefault(edge, Map.of()).getOrDefault(parentAggregateValue, Map.of()).size();
    }

    public long countEdgeTotalPerParentValue(StatEdge edge, String parentAggregateValue) {
        if (edge.isMarginal()) {
            return observations(edge.child());
        }
        return conditional.getOrDefault(edge, Map.of()).getOrDefault(parentAggregateValue, Map.of()).values().stream()
                .mapToLong(Long::longValue).sum();
    }

    public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
        long sum = 0;
        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal() && parent == edge.parent()) {
                sum += distinctChildrenPerParentValue(edge, parentAggregateValue);
            }
        }
        return sum + 1;
    }

    public long distinct(FeatureKey key) {
        Objects.requireNonNull(key, "Feature key must not be null");
        return marginal.getOrDefault(key, Map.of()).size();
    }

    private static Map<FeatureKey, Long> calculateObservations(Map<FeatureKey, Map<String, Long>> marginal) {
        EnumMap<FeatureKey, Long> result = new EnumMap<>(FeatureKey.class);

        for (Map.Entry<FeatureKey, Map<String, Long>> entry : marginal.entrySet()) {
            long count = entry.getValue().values().stream().mapToLong(Long::longValue).sum();

            result.put(entry.getKey(), count);
        }

        return Collections.unmodifiableMap(result);
    }

    public static final class Builder {

        private long loadedRows;
        private boolean truncated = false;
        private final Map<FeatureKey, Map<String, Long>> marginal = new EnumMap<>(FeatureKey.class);
        private final Map<StatEdge, Map<String, Map<String, Long>>> conditional = new EnumMap<>(StatEdge.class);

        public Builder setTruncated(boolean truncated) {
            this.truncated = truncated;
            return this;
        }

        public void addRow(Map<FeatureKey, String> row) {
            loadedRows++;
            for (StatEdge edge : StatEdge.values()) {
                String childValue = row.get(edge.child());
                if (isUnresolved(childValue)) {
                    continue;
                }

                if (edge.isMarginal()) {
                    marginal.computeIfAbsent(edge.child(), k -> new HashMap<>()).merge(childValue, 1L, Long::sum);
                    continue;
                }

                String parentValue = row.get(edge.parent());
                if (isUnresolved(parentValue)) {
                    continue;
                }

                conditional.computeIfAbsent(edge, k -> new HashMap<>())
                        .computeIfAbsent(parentValue, k -> new HashMap<>()).merge(childValue, 1L, Long::sum);
            }
        }

        private static boolean isUnresolved(String value) {
            return value == null || FeatureValues.UNRESOLVED.equals(value);
        }

        public UserHistory build(long totalLogins) {
            Map<FeatureKey, Map<String, Long>> immutableMarginal = immutableMarginal();
            Map<StatEdge, Map<String, Map<String, Long>>> immutableConditional = immutableConditional();

            return new UserHistory(totalLogins, loadedRows, truncated, immutableMarginal, immutableConditional);
        }

        private Map<FeatureKey, Map<String, Long>> immutableMarginal() {
            EnumMap<FeatureKey, Map<String, Long>> result = new EnumMap<>(FeatureKey.class);

            for (Map.Entry<FeatureKey, Map<String, Long>> entry : marginal.entrySet()) {
                result.put(entry.getKey(), Collections.unmodifiableMap(new HashMap<>(entry.getValue())));
            }

            return Collections.unmodifiableMap(result);
        }

        private Map<StatEdge, Map<String, Map<String, Long>>> immutableConditional() {
            EnumMap<StatEdge, Map<String, Map<String, Long>>> result = new EnumMap<>(StatEdge.class);

            for (Map.Entry<StatEdge, Map<String, Map<String, Long>>> edgeEntry : conditional.entrySet()) {
                Map<String, Map<String, Long>> parents = new HashMap<>();

                for (Map.Entry<String, Map<String, Long>> parentEntry : edgeEntry.getValue().entrySet()) {
                    parents.put(parentEntry.getKey(),
                            Collections.unmodifiableMap(new HashMap<>(parentEntry.getValue())));
                }
                result.put(edgeEntry.getKey(), Collections.unmodifiableMap(parents));
            }
            return Collections.unmodifiableMap(result);
        }
    }
}
