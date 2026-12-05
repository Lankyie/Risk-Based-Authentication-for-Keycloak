package de.jlu.rba.model.stats;

import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;

public enum StatEdge {
    IP_ADDRESS_MARGINAL(null, FeatureKey.IP_ADDRESS),
    IP_COUNTRY_MARGINAL(null, FeatureKey.IP_COUNTRY),
    IP_ASN_MARGINAL(null, FeatureKey.IP_ASN),
    UA_STRING_MARGINAL(null, FeatureKey.UA_STRING),
    UA_BROWSER_MARGINAL(null, FeatureKey.UA_BROWSER),
    UA_OS_MARGINAL(null, FeatureKey.UA_OS),
    UA_DEVICE_TYPE_MARGINAL(null, FeatureKey.UA_DEVICE_TYPE),
    RTT_BUCKET_MARGINAL(null, FeatureKey.RTT_BUCKET),

    COUNTRY_GIVEN_IP(FeatureKey.IP_ADDRESS, FeatureKey.IP_COUNTRY),
    ASN_GIVEN_IP(FeatureKey.IP_ADDRESS, FeatureKey.IP_ASN),
    BROWSER_GIVEN_UA(FeatureKey.UA_STRING, FeatureKey.UA_BROWSER),
    OS_GIVEN_UA(FeatureKey.UA_STRING, FeatureKey.UA_OS),
    DEVICE_GIVEN_UA(FeatureKey.UA_STRING, FeatureKey.UA_DEVICE_TYPE),

    ASN_GIVEN_COUNTRY(FeatureKey.IP_COUNTRY, FeatureKey.IP_ASN),
    BROWSER_GIVEN_OS(FeatureKey.UA_OS, FeatureKey.UA_BROWSER),
    OS_GIVEN_DEVICE(FeatureKey.UA_DEVICE_TYPE, FeatureKey.UA_OS),
    BROWSER_GIVEN_DEVICE(FeatureKey.UA_DEVICE_TYPE, FeatureKey.UA_BROWSER);

    public static final String ROOT = "__root__";

    private final FeatureKey parent;
    private final FeatureKey child;

    private static final Map<FeatureKey, Map<FeatureKey, StatEdge>> CONDITIONAL_EDGES = buildConditionalEdges(
            List.of(values()));
    private static final Map<FeatureKey, StatEdge> MARGINAL_EDGES = buildMarginalEdges(List.of(values()));

    StatEdge(FeatureKey parent, FeatureKey child) {
        this.child = Objects.requireNonNull(child, "(StatEdge) Child must not be null.");
        this.parent = parent;
    }

    public FeatureKey child() {
        return child;
    }

    public FeatureKey parent() {
        return parent;
    }

    public boolean isMarginal() {
        return parent == null;
    }

    public String parentDiscriminator() {
        return isMarginal() ? ROOT : parent.getKey();
    }

    public String parentValue(FeatureValues features) {
        return isMarginal() ? ROOT : parent.toAggregateValue(features.getValue(parent));
    }

    public static Map<FeatureKey, StatEdge> childrenOf(FeatureKey parent) {
        Objects.requireNonNull(parent, "Parent feature must not be null.");
        return CONDITIONAL_EDGES.getOrDefault(parent, Map.of());
    }

    public static Optional<StatEdge> conditionalEdge(FeatureKey parent, FeatureKey child) {
        Objects.requireNonNull(parent, "Parent feature must not be null.");
        Objects.requireNonNull(child, "Child feature must not be null.");
        return Optional.ofNullable(childrenOf(parent).get(child));
    }

    public static Optional<StatEdge> marginalEdge(FeatureKey feature) {
        Objects.requireNonNull(feature, "Feature must not be null.");
        return Optional.ofNullable(MARGINAL_EDGES.get(feature));
    }

    static Map<FeatureKey, Map<FeatureKey, StatEdge>> buildConditionalEdges(Iterable<? extends StatEdge> edges) {
        Objects.requireNonNull(edges, "Edges must not be null.");
        Map<FeatureKey, Map<FeatureKey, StatEdge>> byParent = new EnumMap<>(FeatureKey.class);

        for (StatEdge edge : edges) {
            Objects.requireNonNull(edge, "Edge must not be null.");
            if (edge.isMarginal()) {
                continue;
            }
            StatEdge previous = byParent.computeIfAbsent(edge.parent(), key -> new EnumMap<>(FeatureKey.class))
                    .put(edge.child(), edge);
            if (previous != null) {
                throw new IllegalStateException("Duplicate StatEdge for " + edge.parent() + " -> " + edge.child() + ": "
                        + previous + ", " + edge);
            }
        }

        Map<FeatureKey, Map<FeatureKey, StatEdge>> immutable = new EnumMap<>(FeatureKey.class);
        for (Map.Entry<FeatureKey, Map<FeatureKey, StatEdge>> entry : byParent.entrySet()) {
            immutable.put(entry.getKey(), Collections.unmodifiableMap(entry.getValue()));
        }
        return Collections.unmodifiableMap(immutable);
    }

    static Map<FeatureKey, StatEdge> buildMarginalEdges(Iterable<? extends StatEdge> edges) {
        Objects.requireNonNull(edges, "Edges must not be null.");
        Map<FeatureKey, StatEdge> byChild = new EnumMap<>(FeatureKey.class);

        for (StatEdge edge : edges) {
            Objects.requireNonNull(edge, "Edges must not be null.");
            if (!edge.isMarginal()) {
                continue;
            }
            StatEdge previous = byChild.put(edge.child(), edge);
            if (previous != null) {
                throw new IllegalStateException(
                        "Duplicate marginal StatEdge for " + edge.child() + ": " + previous + ", " + edge);
            }
        }
        return Collections.unmodifiableMap(byChild);
    }
}