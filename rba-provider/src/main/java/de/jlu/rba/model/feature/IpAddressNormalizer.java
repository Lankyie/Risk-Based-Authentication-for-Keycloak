package de.jlu.rba.model.feature;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Optional;
import java.util.regex.Pattern;

import org.jboss.logging.Logger;

public final class IpAddressNormalizer {

    private static final Logger logger = Logger.getLogger(IpAddressNormalizer.class);
    private static final Pattern LITERAL_CANDIDATE_PATTERN = Pattern
            .compile("^[0-9a-fA-F:.%]+$|^\\[[0-9a-fA-F:.%]+\\]$");

    private IpAddressNormalizer() {
    }

    public static Optional<InetAddress> parse(String rawIp) {
        if (rawIp == null) {
            return Optional.empty();
        }

        String trimmedIp = rawIp.trim();

        int zoneIndex = trimmedIp.indexOf('%');
        if (zoneIndex != -1) {
            trimmedIp = trimmedIp.substring(0, zoneIndex);
        }

        if (trimmedIp.isEmpty() || !isLiteralCandidate(trimmedIp)) {
            logger.debugf("RBA IP address is not a literal candidate: %s", rawIp);
            return Optional.empty();
        }

        try {
            String cleanIP = trimmedIp;
            if (cleanIP.startsWith("[") && cleanIP.endsWith("]")) {
                cleanIP = cleanIP.substring(1, cleanIP.length() - 1);
            }

            return Optional.of(InetAddress.getByName(cleanIP));
        } catch (UnknownHostException e) {
            logger.debugf("RBA IP address resolution failed: %s", rawIp);
            return Optional.empty();
        }
    }

    public static String normalize(String raw) {
        return parse(raw).map(InetAddress::getHostAddress).orElse(FeatureValues.UNRESOLVED);
    }

    public static boolean isResolved(String ip) {
        return ip != null && !ip.isBlank() && !FeatureValues.UNRESOLVED.equals(ip);
    }

    private static boolean isLiteralCandidate(String ip) {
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
}
