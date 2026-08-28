package de.jlu.rba.userAgent;

import de.jlu.rba.model.FeatureValues;

public class UserAgentSanitizer {
    private static final int MAX_UA_LENGTH = 500;

    public String sanitize (String rawUserAgent) {
        if (rawUserAgent == null || rawUserAgent.isBlank() || FeatureValues.UNRESOLVED.equals(rawUserAgent)) {
            return null;
        }
        return rawUserAgent.length() > MAX_UA_LENGTH ? rawUserAgent.substring(0, MAX_UA_LENGTH) : rawUserAgent;
    }
}
