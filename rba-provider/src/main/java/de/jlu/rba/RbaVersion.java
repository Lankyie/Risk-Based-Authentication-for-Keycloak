package de.jlu.rba;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

import org.jboss.logging.Logger;

public final class RbaVersion {

    static final String RESOURCE_PATH = "/de/jlu/rba/rba-version.properties";
    static final String FALLBACK_VERSION = "unknown";

    private static final Logger logger = Logger.getLogger(RbaVersion.class);
    private static final String VERSION = loadVersion();

    private RbaVersion() {
    }

    public static String current() {
        return VERSION;
    }

    static String loadVersion() {
        return loadVersionFrom(RbaVersion.class.getResourceAsStream(RESOURCE_PATH));
    }

    static String loadVersionFrom(InputStream stream) {
        if (stream == null) {
            return fallback("resource not found", null);
        }

        Properties properties = new Properties();
        try (InputStream input = stream) {
            properties.load(input);
        } catch (IOException e) {
            return fallback("failed to read resource", e);
        }

        String value = properties.getProperty("version");
        if (value == null || value.isBlank()) {
            return fallback("missing or blank version property", null);
        }
        return value.trim();
    }

    private static String fallback(String reason, Throwable cause) {
        if (cause != null) {
            logger.warnf(cause, "RBA Version unavailable (%s), using %s", reason, FALLBACK_VERSION);
        } else {
            logger.warnf("RBA Version unavailable (%s), using %s", reason, FALLBACK_VERSION);
        }
        return FALLBACK_VERSION;
    }
}
