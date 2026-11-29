package de.jlu.rba.model.engine;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

import de.jlu.rba.model.engine.FeatureWeightings.WeightedSubfeature;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;

final class LikelihoodEstimator {

    private final Side local;
    private final Side global;
    private final LikelihoodConfiguration configuration;

    private static final Map<FeatureKey, Map<FeatureKey, StatEdge>> CHILD_EDGES = childEdges();

    LikelihoodEstimator(UserHistory userHistory, GlobalStats globalStats, LikelihoodConfiguration configuration) {
        this.local = new LocalSide(Objects.requireNonNull(userHistory, "User history must not be null."));
        this.global = new GlobalSide(Objects.requireNonNull(globalStats, "Global stats must not be null."));
        this.configuration = Objects.requireNonNull(configuration, "Likelihood configuration must not be null.");
    }

    double featureLikelihood(FeatureKey feature, FeatureValues values, FeatureWeightings weightings,
            LikelihoodSide side) {
        Objects.requireNonNull(feature, "Feature must not be null");
        Objects.requireNonNull(values, "Feature values must not be null");
        Objects.requireNonNull(weightings, "Feature weightings must not be null");
        Objects.requireNonNull(side, "Likelihood side must not be null.");

        Side statistics = statistics(side);
        boolean smoothing = smoothing(side);
        double result = 0.0;

        for (WeightedSubfeature subfeature : weightings.subfeatures(feature)) {
            result += subfeature.weight()
                    * subLikelihood(statistics, feature, subfeature.feature(), values, smoothing, side);

            smoothing = false;
        }

        return result;
    }

    private double subLikelihood(Side statistics, FeatureKey feature, FeatureKey subFeature, FeatureValues values,
            boolean smoothing, LikelihoodSide side) {
        double marginal = marginalLikelihood(statistics, subFeature, values.getValue(subFeature), smoothing, side);

        if (subFeature == feature) {
            return marginal;
        }

        StatEdge edge = CHILD_EDGES.getOrDefault(feature, Map.of()).get(subFeature);

        if (edge == null) {
            throw new IllegalArgumentException("No StatEdge found for " + feature + " -> " + subFeature);
        }

        return conditionalLikelihood(statistics, edge, values) * marginal;
    }

    double marginalLikelihood(FeatureKey key, String value, LikelihoodSide side) {
        Objects.requireNonNull(key, "Feature key must not be null.");
        Objects.requireNonNull(side, " Likelihood side must not be null");

        return marginalLikelihood(statistics(side), key, value, smoothing(side), side);
    }

    private double marginalLikelihood(Side statistics, FeatureKey key, String value, boolean smoothing,
            LikelihoodSide side) {
        long appearance = isUnresolved(value) ? 0L : statistics.count(key, key.toAggregateValue(value));
        long unseen = smoothing ? marginalUnseen(side, key) : 0L;

        return likelihood(appearance, statistics.observations(key), unseen, smoothing);
    }

    private static double conditionalLikelihood(Side side, StatEdge edge, FeatureValues values) {
        String featureValue = values.getValue(edge.parent());
        String groupValue = values.getValue(edge.child());

        if (isUnresolved(featureValue) || isUnresolved(groupValue)) {
            return 0.0;
        }

        String featureAggregate = edge.parent().toAggregateValue(featureValue);
        String groupAggregate = edge.child().toAggregateValue(groupValue);

        long pair = side.nodeCount(edge, featureAggregate, groupAggregate);
        long group = side.count(edge.child(), groupAggregate);
        long unseen = side.conditionalUnseen(edge.child(), groupAggregate);

        return likelihood(pair, group, unseen, true);
    }

    private static double likelihood(long appearance, long numLogs, long unseen, boolean smoothing) {
        if (appearance < 0 || numLogs < 0 || unseen < 0) {
            throw new IllegalStateException("Counts must not be negative: appearance=" + appearance + ", numLogs="
                    + numLogs + ", unseen=" + unseen);
        }

        if (appearance > numLogs) {
            throw new IllegalStateException(
                    "Appearance (" + appearance + ") exceeds number of observations (" + numLogs + ").");
        }

        if (smoothing && unseen < 1) {
            throw new IllegalStateException("Smoothed likelihood requires unseen >= 1, got " + unseen);
        }

        if (appearance > 0) {
            double result = ((double) appearance / numLogs);
            result *= 1.0 - ((double) unseen / (numLogs + unseen));
            return result;
        }

        return smoothing ? 1.0 / (numLogs + unseen) : 0.0;
    }

    long marginalUnseen(LikelihoodSide side, FeatureKey feature) {
        Objects.requireNonNull(side, "Likelihood must not be null.");
        Objects.requireNonNull(feature, "Feature must not be null.");

        Side statistics = statistics(side);

        return switch (configuration.unseenModel()) {
            case STAR -> {
                long unseen = 1L;

                for (StatEdge edge : StatEdge.values()) {
                    if (!edge.isMarginal() && edge.parent() == feature) {
                        unseen += statistics.distinct(edge.child());
                    }
                }

                yield unseen;
            }

            case CHAIN -> {
                FeatureKey coarser = coarserFeature(feature);

                yield coarser == null ? 1L : Math.max(1L, statistics.distinct(coarser));
            }
        };
    }

    private static boolean isUnresolved(String value) {
        return FeatureValues.UNRESOLVED.equals(value);
    }

    private static Map<FeatureKey, Map<FeatureKey, StatEdge>> childEdges() {
        Map<FeatureKey, Map<FeatureKey, StatEdge>> edges = new EnumMap<>(FeatureKey.class);

        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                continue;
            }

            Map<FeatureKey, StatEdge> children = edges.computeIfAbsent(edge.parent(),
                    key -> new EnumMap<>(FeatureKey.class));

            StatEdge previous = children.put(edge.child(), edge);
            if (previous != null) {
                throw new IllegalStateException("Duplicate StatEdge for " + edge.parent() + " -> " + edge.child() + ": "
                        + previous + ", " + edge);
            }
        }

        Map<FeatureKey, Map<FeatureKey, StatEdge>> immutable = new EnumMap<>(FeatureKey.class);

        for (Map.Entry<FeatureKey, Map<FeatureKey, StatEdge>> entry : edges.entrySet()) {
            immutable.put(entry.getKey(), Collections.unmodifiableMap(entry.getValue()));
        }

        return Collections.unmodifiableMap(immutable);
    }

    private static FeatureKey coarserFeature(FeatureKey feature) {
        return switch (feature) {
            case IP_ADDRESS -> FeatureKey.IP_ASN;
            case IP_ASN -> FeatureKey.IP_COUNTRY;
            case UA_STRING -> FeatureKey.UA_BROWSER;
            case UA_BROWSER -> FeatureKey.UA_OS;
            case UA_OS -> FeatureKey.UA_DEVICE_TYPE;
            case IP_COUNTRY, UA_DEVICE_TYPE, RTT_BUCKET -> null;
        };
    }

    private Side statistics(LikelihoodSide side) {
        return switch (side) {
            case LOCAL -> local;
            case GLOBAL -> global;
        };
    }

    private boolean smoothing(LikelihoodSide side) {
        return switch (side) {
            case LOCAL -> configuration.smoothLocalMarginal();
            case GLOBAL -> configuration.smoothGlobalMarginal();
        };
    }

    private interface Side {

        long count(FeatureKey key, String aggregateValue);

        long observations(FeatureKey key);

        long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue);

        long conditionalUnseen(FeatureKey grouping, String aggregateValue);

        long distinct(FeatureKey key);
    }

    private record LocalSide(UserHistory history) implements Side {

        @Override
        public long count(FeatureKey key, String aggregateValue) {
            return history.countValueFrequencyInUserHistory(key, aggregateValue);
        }

        @Override
        public long observations(FeatureKey key) {
            return history.observations(key);
        }

        @Override
        public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
            return history.countEdgeCountPerParentValue(edge, parentAggregateValue, childAggregateValue);
        }

        @Override
        public long conditionalUnseen(FeatureKey grouping, String aggregateValue) {
            return history.conditionalUnseen(grouping, aggregateValue);
        }

        @Override
        public long distinct(FeatureKey key) {
            return history.distinct(key);
        }
    }

    private record GlobalSide(GlobalStats stats) implements Side {

        @Override
        public long count(FeatureKey key, String aggregateValue) {
            return stats.count(key, aggregateValue);
        }

        @Override
        public long observations(FeatureKey key) {
            return stats.observations(key);
        }

        @Override
        public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
            return stats.nodeCount(edge, parentAggregateValue, childAggregateValue);
        }

        @Override
        public long conditionalUnseen(FeatureKey grouping, String aggregateValue) {
            return stats.conditionalUnseen(grouping, aggregateValue);
        }

        @Override
        public long distinct(FeatureKey key) {
            return stats.distinct(key);
        }
    }
}