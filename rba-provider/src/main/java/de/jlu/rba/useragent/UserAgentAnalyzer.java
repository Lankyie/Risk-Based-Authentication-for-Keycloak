package de.jlu.rba.useragent;

import org.jboss.logging.Logger;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.UserAgentFeatures;

public class UserAgentAnalyzer {

    private static final Logger logger = Logger.getLogger(UserAgentAnalyzer.class);

    private final UserAgentSanitizer sanitizer;
    private final UserAgentParserAdapter parserAdapter;
    private final DeviceTypeResolver deviceTypeResolver;

    public UserAgentAnalyzer(UserAgentSanitizer sanitizer, UserAgentParserAdapter parserAdapter,
            DeviceTypeResolver deviceTypeResolver) {
        this.sanitizer = sanitizer;
        this.parserAdapter = parserAdapter;
        this.deviceTypeResolver = deviceTypeResolver;
    }

    public UserAgentFeatures analyze(String rawUserAgent) {
        String cleanedUa = sanitizer.sanitize(rawUserAgent);
        if (cleanedUa == null) {
            return new UserAgentFeatures(FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED);
        }

        ParsedUserAgent parsedUa = parserAdapter.parse(cleanedUa);

        String browser = formatBrowser(parsedUa);
        String os = formatOs(parsedUa);
        String deviceType = deviceTypeResolver.resolve(parsedUa, cleanedUa);

        return new UserAgentFeatures(browser, os, deviceType);
    }

    private String formatBrowser(ParsedUserAgent parsed) {
        if (parsed == null || !parsed.hasBrowser() || "Other".equals(parsed.getBrowserFamily())) {
            return FeatureValues.UNRESOLVED;
        }

        String family = parsed.getBrowserFamily();
        String full = joinVersion(family, parsed.getBrowserMajor(), parsed.getBrowserMinor());

        return fitVersion(full, family, FeatureKey.UA_BROWSER.getMaxLength());
    }

    private String formatOs(ParsedUserAgent parsed) {
        if (parsed == null || !parsed.hasOs() || "Other".equals(parsed.getOsFamily())) {
            return FeatureValues.UNRESOLVED;
        }

        String family = parsed.getOsFamily();
        String full = joinVersion(family, parsed.getOsMajor());
        return fitVersion(full, family, FeatureKey.UA_OS.getMaxLength());
    }

    private String fitVersion(String full, String family, int maxLength) {
        if (full.length() <= maxLength) {
            return full;
        }

        if (family.length() <= maxLength) {
            logger.debugf("RBA UserAgent version dropped for %s: %d > %d", family, full.length(), maxLength);
            return family;
        }

        return FeatureValues.UNRESOLVED;
    }

    private String joinVersion(String family, String... parts) {
        StringBuilder sb = new StringBuilder(family);
        for (String p : parts) {
            if (p == null || p.isBlank() || "Other".equals(p)) {
                break;
            }
            sb.append(".").append(p.trim());
        }
        return sb.toString();
    }
}