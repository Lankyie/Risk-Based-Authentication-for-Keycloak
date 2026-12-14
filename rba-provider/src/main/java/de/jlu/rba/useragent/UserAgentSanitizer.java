package de.jlu.rba.useragent;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;

public class UserAgentSanitizer {
    public String sanitize(String rawUserAgent) {
        if (rawUserAgent == null || rawUserAgent.isBlank() || FeatureValues.UNRESOLVED.equals(rawUserAgent)) {
            return null;
        }
        return rawUserAgent.length() > FeatureKey.UA_STRING.getMaxLength() ? rawUserAgent.substring(0, FeatureKey.UA_STRING.getMaxLength()) : rawUserAgent;
    }
}
