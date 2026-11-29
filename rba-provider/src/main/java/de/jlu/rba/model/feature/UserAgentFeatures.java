package de.jlu.rba.model.feature;

public record UserAgentFeatures(String browser, String os, String deviceType) {

    public UserAgentFeatures {
        browser = browser == null ? FeatureValues.UNRESOLVED : browser;
        deviceType = deviceType == null ? FeatureValues.UNRESOLVED : deviceType;
        os = os == null ? FeatureValues.UNRESOLVED : os;
    }

    public static UserAgentFeatures unresolved() {

        return new UserAgentFeatures(FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED);
    }
}
