
package de.jlu.rba.model.feature;

public enum FeatureKey {
    IP_ADDRESS("ip_address", FeatureLength.IP_ADDRESS),
    IP_ASN("ip_asn", FeatureLength.IP_ASN),
    IP_COUNTRY("ip_country", FeatureLength.IP_COUNTRY),

    UA_STRING("ua_string", "ua_string_h", FeatureLength.UA_STRING),
    UA_BROWSER("ua_browser", FeatureLength.UA_BROWSER),
    UA_OS("ua_os", FeatureLength.UA_OS),
    UA_DEVICE_TYPE("ua_device_type", FeatureLength.UA_DEVICE_TYPE),

    RTT_BUCKET("rtt_bucket", FeatureLength.RTT_BUCKET);

    private final String key;
    private final String aggregateColumn;
    private final int maxLength;

    FeatureKey(String key, int maxLength) {
        this(key, key, maxLength);
    }

    FeatureKey(String key, String aggregateColumn, int maxLength) {
        this.key = key;
        this.aggregateColumn = aggregateColumn;
        this.maxLength = maxLength;
    }

    public String getKey() {
        return key;
    }

    public String getAggregateColumn() {
        return aggregateColumn;
    }

    public int getMaxLength() {
        return maxLength;
    }

    public int getAggregateMaxLength() {
        return this == UA_STRING ? FeatureLength.UA_STRING_SURROGATE : maxLength;
    }

    public String getGlobalObservationCountColumn() {
        return "NUM_GLOBAL_" + name();
    }

    public String toAggregateValue (String rawValue) {
        return this == UA_STRING ? ValueSurrogate.of(rawValue) : rawValue;
    }

    public static FeatureKey fromKey(String key) {
        for (FeatureKey fk : values()) {
            if (fk.key.equals(key)) {
                return fk;
            }
        }
        throw new IllegalArgumentException("Unknown FeatureKey: " + key);
    }
}