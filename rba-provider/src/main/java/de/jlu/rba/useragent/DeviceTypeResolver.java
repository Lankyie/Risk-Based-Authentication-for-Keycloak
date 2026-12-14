package de.jlu.rba.useragent;

import java.util.Set;

import de.jlu.rba.model.feature.FeatureValues;

public class DeviceTypeResolver {
    private static final Set<String> DESKTOP_OS = Set.of("Windows", "Mac OS X", "Linux", "Ubuntu", "Chrome OS");

    public String resolve(ParsedUserAgent parsed, String rawUa) {
        if (parsed == null) {
            return FeatureValues.UNRESOLVED;
        }

        if (parsed.isSpider()) {
            return "Bot";
        }
        if (parsed.isIos()) {
            return parsed.isIpad() ? "Tablet" : "Mobile";
        }
        if (parsed.isAndroid()) {
            return rawUa.contains("Mobile") ? "Mobile" : "Tablet";
        }
        if (parsed.isDesktop(DESKTOP_OS)) {
            return "Desktop";
        }
        return FeatureValues.UNRESOLVED;
    }
}
