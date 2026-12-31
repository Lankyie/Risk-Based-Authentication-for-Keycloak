package de.jlu.rba.authentication;

import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

import de.jlu.rba.model.decision.Thresholds;
import de.jlu.rba.model.decision.TofuMode;

public record RiskStepSettings(
        EngineKind engine,
        Thresholds thresholds,
        TofuMode tofuMode,
        int tofuThreshold,
        Thresholds tofuThresholds) {

    public static final String KEY_MODEL = "rba-model";
    public static final String KEY_THRESHOLD_MFA = "risk-threshold-mfa";
    public static final String KEY_THRESHOLD_REJECT_ENABLED = "risk-threshold-reject-logins-activated";
    public static final String KEY_THRESHOLD_REJECT = "risk-threshold-reject-logins";

    public static final String KEY_TOFU_MODE = "tofu-mode";
    public static final String KEY_TOFU_THRESHOLD = "tofu-threshold";
    public static final String KEY_TOFU_THRESHOLD_MFA = "tofu-risk-threshold-mfa";

    public static final RiskStepSettings BUILT_IN_DEFAULTS = new RiskStepSettings(EngineKind.EXTEND,
            new Thresholds(0.5, 0.8, false), TofuMode.REQUIRE_MFA, 12, new Thresholds(0.5, 0.8, false));

    public RiskStepSettings {
        Objects.requireNonNull(engine, "engine must not be null");
        Objects.requireNonNull(thresholds, "thresholds must not be null");
        Objects.requireNonNull(tofuMode, "tofuMode must not be null");
        Objects.requireNonNull(tofuThresholds, "tofuThresholds must not be null");
        if (tofuThreshold <= 0) {
            throw new IllegalArgumentException("RBA Config tofuThreshold must be > 0, got " + tofuThreshold + ".");
        }
    }

    public static RiskStepSettings parse(Function<String, String> lookup, RiskStepSettings fallback) {
        Objects.requireNonNull(lookup, "lookup must not be null");
        Objects.requireNonNull(fallback, "fallback must not be null");

        EngineKind engine = parseEngine(lookup, fallback);

        ParsedDouble mfa = parseDouble(lookup, KEY_THRESHOLD_MFA, fallback.thresholds().mfaThreshold());
        boolean rejectActivated = parseBoolean(lookup, KEY_THRESHOLD_REJECT_ENABLED,
                fallback.thresholds().rejectThresholdEnabled());
        ParsedDouble reject = rejectActivated
                ? parseDouble(lookup, KEY_THRESHOLD_REJECT, fallback.thresholds().rejectThreshold())
                : null;
        Thresholds thresholds = buildThresholds(KEY_THRESHOLD_MFA, KEY_THRESHOLD_REJECT, mfa, rejectActivated, reject,
                fallback.thresholds().rejectThreshold());

        TofuMode tofuMode = parseTofuMode(lookup, fallback);
        int tofuThreshold = parsePositiveInt(lookup, KEY_TOFU_THRESHOLD, fallback.tofuThreshold());

        ParsedDouble tofuMfa = parseDouble(lookup, KEY_TOFU_THRESHOLD_MFA, fallback.tofuThresholds().mfaThreshold());
        Thresholds tofuThresholds = new Thresholds(tofuMfa.value(), fallback.tofuThresholds().rejectThreshold(), false);

        return new RiskStepSettings(engine, thresholds, tofuMode, tofuThreshold, tofuThresholds);
    }

    private static EngineKind parseEngine(Function<String, String> lookup, RiskStepSettings fallback) {
        String raw = nonBlankOrNull(lookup.apply(KEY_MODEL));
        return raw == null ? fallback.engine() : EngineKind.parse(KEY_MODEL, raw);
    }

    private static TofuMode parseTofuMode(Function<String, String> lookup, RiskStepSettings fallback) {
        String raw = nonBlankOrNull(lookup.apply(KEY_TOFU_MODE));
        if (raw == null) {
            return fallback.tofuMode();
        }
        try {
            return TofuMode.valueOf(raw.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            String allowed = formatAllowed(TofuMode.values());
            throw new InvalidRiskStepSettingsException(KEY_TOFU_MODE, raw, "a valid tofuMode (" + allowed + ")", e);
        }
    }

    private static boolean parseBoolean(Function<String, String> lookup, String key, boolean fallback) {
        String raw = nonBlankOrNull(lookup.apply(key));
        if (raw == null) {
            return fallback;
        }
        return switch (raw.toLowerCase(Locale.ROOT)) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new InvalidRiskStepSettingsException(key, raw, "true or false");
        };
    }

    private static int parsePositiveInt(Function<String, String> lookup, String key, int fallback) {
        String raw = nonBlankOrNull(lookup.apply(key));
        if (raw == null) {
            return fallback;
        }
        try {
            int value = Integer.parseInt(raw);
            if (value <= 0) {
                throw new InvalidRiskStepSettingsException(key, raw, "an integer greater than 0");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new InvalidRiskStepSettingsException(key, raw, "an integer greater than 0", e);
        }
    }

    private static ParsedDouble parseDouble(Function<String, String> lookup, String key, double fallback) {
        String raw = nonBlankOrNull(lookup.apply(key));
        if (raw == null) {
            return new ParsedDouble(fallback, Double.toString(fallback));
        }
        double value;
        try {
            value = Double.parseDouble(raw);
        } catch (NumberFormatException e) {
            throw new InvalidRiskStepSettingsException(key, raw, thresholdRangeExpected(), e);
        }
        try {
            Thresholds.requireInRange(key, value);
        } catch (IllegalArgumentException e) {
            throw new InvalidRiskStepSettingsException(key, raw, thresholdRangeExpected(), e);
        }
        return new ParsedDouble(value, raw);
    }

    private static Thresholds buildThresholds(String mfaKey, String rejectKey, ParsedDouble mfa,
            boolean rejectActivated,
            ParsedDouble reject, double rejectFallback) {
        if (!rejectActivated) {
            return new Thresholds(mfa.value(), rejectFallback, false);
        }
        Objects.requireNonNull(reject, "reject must not be null when rejectActivated is true");
        if (reject.value() <= mfa.value()) {
            String expected = String.format(Locale.ROOT, "greater than %s (%s=%s, %s=%s)", mfaKey, mfaKey, mfa.raw(),
                    rejectKey, reject.raw());
            throw new InvalidRiskStepSettingsException(rejectKey, reject.raw(), expected);
        }
        return new Thresholds(mfa.value(), reject.value(), true);
    }

    private static String thresholdRangeExpected() {
        return String.format(Locale.ROOT, "a number between %.2f and %.2f", Thresholds.MIN, Thresholds.MAX);
    }

    private static String nonBlankOrNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    static <E extends Enum<E>> String formatAllowed(E[] values) {
        return Arrays.stream(values).map(Enum::name).collect(Collectors.joining(", "));
    }

    private record ParsedDouble(double value, String raw) {
    }
}
