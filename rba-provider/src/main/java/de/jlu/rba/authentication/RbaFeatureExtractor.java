package de.jlu.rba.authentication;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.regex.Pattern;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import jakarta.ws.rs.core.HttpHeaders;

public class RbaFeatureExtractor {

    private static final Logger logger = Logger.getLogger(RbaFeatureExtractor.class);
    private static final Pattern LITERAL_CANDIDATE_PATTERN = Pattern
            .compile("^[0-9a-fA-F:.%]+$|^\\[[0-9a-fA-F:.%]+\\]$");

    public String normalizeIpAddress(String rawIp) {
        if (rawIp == null) {
            return FeatureValues.UNRESOLVED;
        }

        String trimmedIp = rawIp.trim();

        int zoneIndex = trimmedIp.indexOf('%');
        if (zoneIndex != -1) {
            trimmedIp = trimmedIp.substring(0, zoneIndex);
        }

        if (trimmedIp.isEmpty() || !isLiteralCandidate(trimmedIp)) {
            logger.debugf("IP Address is not a literal candidate: %s", rawIp);
            return FeatureValues.UNRESOLVED;
        }

        try {
            String cleanIP = trimmedIp;
            if (cleanIP.startsWith("[") && cleanIP.endsWith("]")) {
                cleanIP = cleanIP.substring(1, cleanIP.length() - 1);
            }

            InetAddress inetAddress = InetAddress.getByName(cleanIP);
            return inetAddress.getHostAddress();
        } catch (UnknownHostException e) {
            logger.debugf("IP Address resolution failed: %s", rawIp);
            return FeatureValues.UNRESOLVED;
        }
    }

    public boolean isLiteralCandidate(String ip) {
        if (ip.length() < 2 || ip.length() > 45) {
            return false;
        }

        if (!LITERAL_CANDIDATE_PATTERN.matcher(ip).matches()) {
            return false;
        }

        boolean hasLetters = ip.chars().anyMatch(c -> (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
        boolean hasColon = ip.indexOf(':') != -1;
        if (hasLetters && !hasColon) {
            return false;
        }

        if (!hasColon) {
            long dotCount = ip.chars().filter(c -> c == '.').count();
            if (dotCount != 3) {
                return false;
            }

            String[] parts = ip.split("\\.");
            if (parts.length != 4) {
                return false;
            }

            for (String part : parts) {
                if (part.isEmpty() || part.length() > 3) {
                    return false;
                }
                try {
                    int val = Integer.parseInt(part);
                    if (val < 0 || val > 255) {
                        return false;
                    }
                } catch (NumberFormatException e) {
                    return false;
                }
            }
        }

        return true;
    }

    public String extractUserAgent(KeycloakSession session) {
        if (session == null || session.getContext() == null) {
            return FeatureValues.UNRESOLVED;
        }

        HttpHeaders headers = session.getContext().getRequestHeaders();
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
            logger.debugf("RBA: user agent truncated from %d to %d characters.", trimmedUserAgent.length(), maxLength);
            return trimmedUserAgent.substring(0, maxLength);
        }

        return trimmedUserAgent;
    }
}
