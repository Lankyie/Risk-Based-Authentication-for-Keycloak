package de.jlu.rba.model;

public enum FeatureKey {
    IP_ADDRESS("ip_address"),
    IP_ASN("ip_asn"),
    IP_COUNTRY("ip_country"),

    UA_STRING("ua_string", "ua_string_h"),
    UA_BROWSER("ua_browser"),
    UA_OS("ua_os"),
    UA_DEVICE_TYPE("ua_device_type"),
    RTT_BUCKET("rtt_bucket");

    private final String key;
    private final String aggregateColumn;

    FeatureKey(String key) {
        this(key, key);
    }

    FeatureKey(String key, String aggregateColumn) {
        this.key = key;
        this.aggregateColumn = aggregateColumn;
    }

    public String getKey() {
        return key;
    }

    public String getAggregateColumn() {
        return aggregateColumn;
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