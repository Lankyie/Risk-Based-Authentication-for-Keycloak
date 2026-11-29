package de.jlu.rba.model.feature;

public final class FeatureLength {
    
    public static final int IP_ADDRESS = 45;
    public static final int IP_ASN = 32;
    public static final int IP_COUNTRY = 64;

    public static final int UA_STRING = 512;
    public static final int UA_BROWSER = 64;
    public static final int UA_OS = 64;
    public static final int UA_DEVICE_TYPE = 32;

    public static final int RTT_BUCKET = 32;
    public static final int RTT_RAW = 32;

    public static final int AGGREGATE_VALUE = 64;
    public static final int UA_STRING_SURROGATE = 64;

    private FeatureLength() {
    }
}
