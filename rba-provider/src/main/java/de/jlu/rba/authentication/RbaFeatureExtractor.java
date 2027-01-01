package de.jlu.rba.authentication;

import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.IpAddressNormalizer;
import jakarta.ws.rs.core.HttpHeaders;

public class RbaFeatureExtractor {

    private static final Logger logger = Logger.getLogger(RbaFeatureExtractor.class);

    public String normalizeIpAddress(String rawIP) {
        return IpAddressNormalizer.normalize(rawIP);
    }

    public String extractUserAgent(KeycloakSession session) {
        if (session == null || session.getContext() == null) {
            return FeatureValues.UNRESOLVED;
        }

        HttpHeaders headers = session.getContext().getHttpRequest().getHttpHeaders();
        List<String> userAgentHeaders = headers.getRequestHeader("User-Agent");
        return userAgentOrSentinelList(userAgentHeaders);
    }

    public String userAgentOrSentinelList(List<String> userAgentHeaders) {
        if (userAgentHeaders != null && !userAgentHeaders.isEmpty()) {
            return (userAgentOrSentinel(userAgentHeaders.get(0)));
        }
        return FeatureValues.UNRESOLVED;
    }

    public String userAgentOrSentinel(String rawUserAgent) {
        if (rawUserAgent == null) {
            return FeatureValues.UNRESOLVED;
        }
        String trimmedUserAgent = rawUserAgent.trim();
        if (trimmedUserAgent.isEmpty()) {
            return FeatureValues.UNRESOLVED;
        }

        int maxLength = FeatureKey.UA_STRING.getMaxLength();

        if (trimmedUserAgent.length() > maxLength) {
            logger.debugf("RBA UserAgent truncated from %d to %d characters.", trimmedUserAgent.length(), maxLength);
            return trimmedUserAgent.substring(0, maxLength);
        }

        return trimmedUserAgent;
    }
}
