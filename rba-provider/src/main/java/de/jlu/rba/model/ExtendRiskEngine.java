package de.jlu.rba.model;

import java.lang.Thread.State;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.FeatureWeightings.WeightedSubfeature;

public final class ExtendRiskEngine implements RiskEngine {

    private static final double UNSEEN_LOCAL_DIVISOR = 4.0;
    private static final boolean SMOOTH_LOCAL_SELF = false;
    // Stands in for Freemans's world level (k = 0): globalUnseen(feature) is
    // M_world, so the global
    // likelihood never reaches 0 and Math.log stays finite. The asymetrie to
    // SMOOTH_LOCAL_SELF is intenden
    private static final boolean SMOOTH_GLOBAL_SELF = true;
    // doubles MIDPOINT and SLOPE will be updated after evaluation on a real world
    // dataset
    private static final double MIDPOINT = 0.0;
    private static final double SLOPE = 1.0;
    private static final Map<FeatureKey, Map<FeatureKey, StatEdge>> CHILD_EDGES = childEdges();

    private final FeatureWeightings weightings;

    public ExtendRiskEngine(FeatureWeightings weightings) {
        this.weightings = Objects.requireNonNull(weightings, "Feature weightings must not be null");

        if (weightings.features().isEmpty()) {
            throw new IllegalArgumentException("EXTEND requires at least one feature.");
        }

        for (FeatureKey feature : weightings.features()) {
            validateHierarchy(feature, weightings.subfeatures(feature));
        }
    }

    @Override
    public RiskScore score(LoginContext loginContext, UserHistory userHistory, GlobalStats globalStats) {
        Objects.requireNonNull(loginContext, "Login context must not be null.");
        Objects.requireNonNull(userHistory, "User history must not be null.");
        Objects.requireNonNull(globalStats, "Global stats must not be null.");

        long userRows = userHistory.loadedRows();
        long numGlobal = globalStats.numGlobal();
        long numUsers = globalStats.numUsers();

        if (numGlobal < 0 || numUsers < 0) {
            throw new IllegalStateException(
                    "Global stats must not be negative: numGlobal=" + numGlobal + ", numUsers=" + numUsers);
        }

        if (numUsers == 0 || numGlobal == 0) {
            throw new IllegalStateException("Global stats must not be empty, scoring with ExtendRiskEngine not possible: numGlobal=" + numGlobal + ", numUsers=" + numUsers);
        }
        if (userRows == 0) {
            return new RiskScore(normalize(Double.POSITIVE_INFINITY));
        }
        if (userRows > numGlobal) {
            throw new IllegalStateException("User history (" + userRows + ") exceeds global history (" + numGlobal
                    + "): statistics window is inconsistent.");
        }

        Side local = new LocalSide(userHistory);
        Side global = new GlobalSide(globalStats);
        FeatureValues values = loginContext.features();

        double raw = 0.0;

        for (FeatureKey feature : weightings.features()) {
            double localLikelihood = featureLikelihood(local, feature, values);
            double globalLikelihood = featureLikelihood(global, feature, values);

            raw += localLikelihood == 0 ? Math.log(UNSEEN_LOCAL_DIVISOR)
                    : Math.log(globalLikelihood) - Math.log(localLikelihood);
        }

        raw += -Math.log(numUsers) - (Math.log(userRows) - Math.log(numGlobal));

        return new RiskScore(normalize(raw));
    }

    private static double normalize(double raw) {
        return 1.0 / (1.0 + Math.exp(-(raw - MIDPOINT) / SLOPE));
    }

    private double featureLikelihood(Side side, FeatureKey feature, FeatureValues values) {
        double result = 0.0;
        boolean smoothing = side.smoothsFirstSubfeature();

        for (WeightedSubfeature subfeature : weightings.subfeatures(feature)) {
            result += subfeature.weight() * subLikelihood(side, feature, subfeature.feature(), values, smoothing);
            smoothing = false;
        }

        return result;
    }

    private static double subLikelihood(Side side, FeatureKey feature, FeatureKey subfeature, FeatureValues values,
            boolean smoothing) {
        double marginal = marginalLikelihood(side, subfeature, values.getValue(subfeature), smoothing);

        if (subfeature == feature) {
            return marginal;
        }

        return conditionalLikelihood(side, CHILD_EDGES.get(feature).get(subfeature), values) * marginal;
    }

    private static double marginalLikelihood(Side side, FeatureKey key, String value, boolean smoothing) {
        long appearance = isUnresolved(value) ? 0 : side.count(key, key.toAggregateValue(value));
        long unseen = smoothing ? side.marginalUnseen(key) : 0;

        return likelihood(appearance, side.observations(key), unseen, smoothing);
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
            double likelihood = (double) appearance / numLogs;
            likelihood *= 1.0 - ((double) unseen / (numLogs + unseen));
            return likelihood;
        }

        return smoothing ? 1.0 / (numLogs + unseen) : 0.0;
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
            StatEdge previous = edges.computeIfAbsent(edge.parent(), key -> new EnumMap<>(FeatureKey.class))
                    .put(edge.child(), edge);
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

    // Deliberately overlaps FeatureWeightings.of: the canonical record constructor
    // only checks the weight sum.
    private static void validateHierarchy(FeatureKey feature, List<WeightedSubfeature> subfeatures) {
        WeightedSubfeature self = subfeatures.get(0);

        if (self.feature() != feature) {
            throw new IllegalArgumentException(
                    "First subfeature of " + feature + " must be the feature itself, got " + self.feature());
        }
        if (self.weight() <= 0.0) {
            throw new IllegalArgumentException("Self weight of " + feature + " must be positive, got " + self.weight());
        }

        Set<FeatureKey> configured = EnumSet.noneOf(FeatureKey.class);
        for (int i = 1; i < subfeatures.size(); i++) {
            if (!configured.add(subfeatures.get(i).feature())) {
                throw new IllegalArgumentException(
                        "Duplicate subfeature " + subfeatures.get(i).feature() + " for feature " + feature);
            }
        }

        Set<FeatureKey> expected = CHILD_EDGES.getOrDefault(feature, Map.of()).keySet();

        if (!configured.equals(expected)) {
            throw new IllegalArgumentException("Subfeatures of " + feature + " must match the StatEdge hierarchy "
                    + expected + ", got " + configured);
        }
    }

    private interface Side {

        long count(FeatureKey key, String aggregateValue);

        long observations(FeatureKey key);

        long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue);

        long conditionalUnseen(FeatureKey grouping, String aggregateValue);

        long marginalUnseen(FeatureKey key);

        boolean smoothsFirstSubfeature();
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
        public long marginalUnseen(FeatureKey key) {
            throw new IllegalStateException(
                    "Local likelihoods are never smoothed, marginal unseen requested for " + key);
        }

        @Override
        public boolean smoothsFirstSubfeature() {
            return SMOOTH_LOCAL_SELF;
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
        public long marginalUnseen(FeatureKey key) {
            return stats.globalUnseen(key);
        }

        @Override
        public boolean smoothsFirstSubfeature() {
            return SMOOTH_GLOBAL_SELF;
        }
    }
}
