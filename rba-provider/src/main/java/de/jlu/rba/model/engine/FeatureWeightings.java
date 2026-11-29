package de.jlu.rba.model.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.stats.StatEdge;

public record FeatureWeightings(Map<FeatureKey, List<WeightedSubfeature>> weights) {
    private static final double SUM_TOLERANCE = 1.0e-9;

    public FeatureWeightings {
        Objects.requireNonNull(weights, "Feature weights must not be null.");

        Map<FeatureKey, List<WeightedSubfeature>> copy = new LinkedHashMap<>();

        for (Map.Entry<FeatureKey, List<WeightedSubfeature>> entry : weights.entrySet()) {
            FeatureKey feature = Objects.requireNonNull(entry.getKey(), "Feature key must not be null.");

            List<WeightedSubfeature> subfeatures = Objects.requireNonNull(entry.getValue(),
                    "Subfeature weights must not be null.");

            if (subfeatures.isEmpty()) {
                throw new IllegalArgumentException("Feature " + feature + " must contain at least one subfeature.");
            }

            List<WeightedSubfeature> ordered = List.copyOf(subfeatures);

            double sum = 0.0;
            for (WeightedSubfeature subfeature : ordered) {
                Objects.requireNonNull(subfeature, "Weighted subfeature must not be null.");

                sum += subfeature.weight();
            }

            if (Math.abs(sum - 1.0) > SUM_TOLERANCE) {
                throw new IllegalArgumentException("Weights for feature " + feature + " must sum to 1.0, got " + sum);
            }

            copy.put(feature, ordered);
        }

        weights = Collections.unmodifiableMap(copy);
    }

    public Set<FeatureKey> features() {
        return weights.keySet();
    }

    public List<WeightedSubfeature> subfeatures(FeatureKey feature) {
        return weights.getOrDefault(feature, List.of());
    }

    public WeightedSubfeature firstSubfeature(FeatureKey feature) {
        List<WeightedSubfeature> subfeatures = subfeatures(feature);

        if (subfeatures.isEmpty()) {
            throw new IllegalArgumentException("Unknown or empty feature: " + feature);
        }

        return subfeatures.get(0);
    }

    public double weight(FeatureKey feature, FeatureKey subFeature) {
        for (WeightedSubfeature weighted : subfeatures(feature)) {
            if (weighted.feature() == subFeature) {
                return weighted.weight();
            }
        }

        throw new IllegalArgumentException("Unknown subfeature " + subFeature + " for feature " + feature);
    }

    public record WeightedSubfeature(FeatureKey feature, double weight) {

        public WeightedSubfeature {
            Objects.requireNonNull(feature, "Subfeature must not be null.");

            if (!Double.isFinite(weight) || weight < 0.0) {
                throw new IllegalArgumentException("Weight must be finite and non-negative, got " + weight);
            }
        }
    }

    public static FeatureWeightings of(Map<FeatureKey, Map<FeatureKey, Double>> weights) {
        Objects.requireNonNull(weights, "Feature weights must not be null.");

        Map<FeatureKey, List<WeightedSubfeature>> derived = new LinkedHashMap<>();
        Map<FeatureKey, Map<FeatureKey, Double>> input = new EnumMap<>(FeatureKey.class);

        input.putAll(weights);

        for (StatEdge marginal : StatEdge.values()) {
            if (!marginal.isMarginal()) {
                continue;
            }

            FeatureKey feature = marginal.child();

            Map<FeatureKey, Double> featureWeights = input.get(feature);

            if (featureWeights == null) {
                continue;
            }

            List<WeightedSubfeature> ordered = new ArrayList<>();

            Double selfWeight = featureWeights.get(feature);

            if (selfWeight == null) {
                throw new IllegalArgumentException("Missing self weight for feature " + feature);
            }

            ordered.add(new WeightedSubfeature(feature, selfWeight));

            for (StatEdge edge : StatEdge.values()) {
                if (edge.isMarginal() || edge.parent() != feature) {
                    continue;
                }

                Double weight = featureWeights.get(edge.child());

                if (weight == null) {
                    throw new IllegalArgumentException(
                            "Missing weight for subfeature " + edge.child() + " of feature " + feature);
                }

                ordered.add(new WeightedSubfeature(edge.child(), weight));
            }

            if (ordered.size() != featureWeights.size()) {
                throw new IllegalArgumentException("Unknown subfeature configured for feature " + feature);
            }

            derived.put(feature, ordered);
        }

        if (derived.size() != input.size()) {
            throw new IllegalArgumentException("Weights contain a feature without a corresponding StatEdge hierarchy.");
        }

        return new FeatureWeightings(derived);
    }
}
