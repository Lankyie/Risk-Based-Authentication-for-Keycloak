package de.jlu.rba.model.engine;

import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.engine.FeatureWeightings.WeightedSubfeature;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;

public final class ExtendRiskEngine implements RiskEngine {

    private static final double UNSEEN_LOCAL_DIVISOR = 4.0;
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
            throw new IllegalStateException(
                    "Global stats must not be empty, scoring with ExtendRiskEngine not possible: numGlobal=" + numGlobal
                            + ", numUsers=" + numUsers);
        }
        if (userRows == 0) {
            return new RiskScore(normalize(Double.POSITIVE_INFINITY));
        }
        if (userRows > numGlobal) {
            throw new IllegalStateException("User history (" + userRows + ") exceeds global history (" + numGlobal
                    + "): statistics window is inconsistent.");
        }

        LikelihoodEstimator estimator = new LikelihoodEstimator(userHistory, globalStats, LikelihoodConfiguration.extend());
        FeatureValues values = loginContext.features();
        double raw = 0.0;

        for (FeatureKey feature : weightings.features()) {
            double localLikelihood = estimator.featureLikelihood(feature, values, weightings, LikelihoodSide.LOCAL);
            double globalLikelihood = estimator.featureLikelihood(feature, values, weightings, LikelihoodSide.GLOBAL);

            raw += localLikelihood == 0 ? Math.log(UNSEEN_LOCAL_DIVISOR)
                    : Math.log(globalLikelihood) - Math.log(localLikelihood);
        }

        raw += -Math.log(numUsers) - (Math.log(userRows) - Math.log(numGlobal));

        return new RiskScore(normalize(raw));
    }

    @Override 
    public String modelId() {
        return "EXTEND";
    }

    private static double normalize(double raw) {
        return 1.0 / (1.0 + Math.exp(-(raw - MIDPOINT) / SLOPE));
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
}
