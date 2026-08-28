package de.jlu.rba.userAgent;

import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.UserAgentFeatures;

public class UserAgentAnalyzer {
    private final UserAgentSanitizer sanitizer;
    private final UserAgentParserAdapter parserAdapter;
    private final DeviceTypeResolver deviceTypeResolver;

    public UserAgentAnalyzer (UserAgentSanitizer sanitizer, UserAgentParserAdapter parserAdapter, DeviceTypeResolver deviceTypeResolver) {
        this.sanitizer = sanitizer;
        this.parserAdapter = parserAdapter;
        this.deviceTypeResolver = deviceTypeResolver;
    }

    public UserAgentFeatures analyze (String rawUserAgent) {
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
        return joinVersion(parsed.getBrowserFamily(), parsed.getBrowserMajor(), parsed.getBrowserMinor());
    }

    private String formatOs(ParsedUserAgent parsed) {
        if (parsed == null || !parsed.hasOs() || "Other".equals(parsed.getOsFamily())) {
            return FeatureValues.UNRESOLVED;           
        }
        return joinVersion(parsed.getOsFamily(), parsed.getOsMajor());
    }

    private String joinVersion(String family, String...parts) {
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