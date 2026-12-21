package de.jlu.rba.authentication;

import java.util.Locale;

public enum EngineKind {
    EXTEND,
    FNN,
    SIMPLE;

    public static EngineKind parse(String key, String raw) {
        String normalized = raw.trim().toUpperCase(Locale.ROOT);
        try {
            return EngineKind.valueOf(normalized);
        } catch (IllegalArgumentException e) {
            throw new InvalidRiskStepSettingsException(key, raw,
                    "a valid engine kind (" + RiskStepSettings.formatAllowed(values()) + ")", e);
        }
    }
}
