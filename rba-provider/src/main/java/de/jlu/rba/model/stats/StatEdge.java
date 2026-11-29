package de.jlu.rba.model.stats;

import java.util.Objects;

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
}