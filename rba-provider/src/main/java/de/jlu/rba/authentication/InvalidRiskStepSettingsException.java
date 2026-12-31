package de.jlu.rba.authentication;

import java.util.Objects;

public final class InvalidRiskStepSettingsException extends RuntimeException {

    private final String key;
    private final String rawValue;

    public InvalidRiskStepSettingsException(String key, String rawValue, String expected) {
        super(formatMessage(key, rawValue, expected));
        this.key = Objects.requireNonNull(key, "key must not be null");
        this.rawValue = rawValue;
    }

    public InvalidRiskStepSettingsException(String key, String rawValue, String expected, Throwable cause) {
        super(formatMessage(key, rawValue, expected), cause);
        this.key = Objects.requireNonNull(key, "key must not be null");
        this.rawValue = rawValue;
    }

    private static String formatMessage(String key, String rawValue, String expected) {
        return key + ": '" + rawValue + "' is not " + expected;
    }

    public String key() {
        return key;
    }

    public String rawValue() {
        return rawValue;
    }
}