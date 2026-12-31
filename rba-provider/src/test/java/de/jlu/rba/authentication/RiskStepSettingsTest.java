package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import de.jlu.rba.model.decision.Thresholds;
import de.jlu.rba.model.decision.TofuMode;

class RiskStepSettingsTest {

    @Test
    void builtInDefaultsMatchDocumentedValues() {
        RiskStepSettings defaults = RiskStepSettings.BUILT_IN_DEFAULTS;

        assertAll(
                () -> assertEquals(EngineKind.EXTEND, defaults.engine()),
                () -> assertEquals(0.5, defaults.thresholds().mfaThreshold()),
                () -> assertEquals(0.8, defaults.thresholds().rejectThreshold()),
                () -> assertFalse(defaults.thresholds().rejectThresholdEnabled()),
                () -> assertEquals(TofuMode.REQUIRE_MFA, defaults.tofuMode()),
                () -> assertEquals(12, defaults.tofuThreshold()),
                () -> assertEquals(0.5, defaults.tofuThresholds().mfaThreshold()),
                () -> assertEquals(0.8, defaults.tofuThresholds().rejectThreshold()),
                () -> assertFalse(defaults.tofuThresholds().rejectThresholdEnabled()));
    }

    @Test
    void emptyLookupReturnsFallbackUnchanged() {
        RiskStepSettings fallback = new RiskStepSettings(
                EngineKind.FNN,
                new Thresholds(0.4, 0.9, true),
                TofuMode.LOG_AND_ALLOW,
                7,
                new Thresholds(0.6, 0.85, false));

        RiskStepSettings parsed = RiskStepSettings.parse(key -> null, fallback);

        assertEquals(fallback, parsed);
    }

    @Test
    void emptyLookupPreservesDormantRejectFallback() {
        RiskStepSettings fallback = new RiskStepSettings(
                EngineKind.EXTEND,
                new Thresholds(0.4, 0.9, false),
                TofuMode.REQUIRE_MFA,
                12,
                new Thresholds(0.5, 0.8, false));

        RiskStepSettings parsed = RiskStepSettings.parse(key -> null, fallback);

        assertEquals(fallback, parsed);
    }

    @ParameterizedTest
    @MethodSource("blankValuesForAllKeys")
    void blankValuesForAnyKeyFallBackToFallback(String key, String blankValue) {
        RiskStepSettings fallback = new RiskStepSettings(
                EngineKind.FNN,
                new Thresholds(0.4, 0.9, true),
                TofuMode.LOG_AND_ALLOW,
                7,
                new Thresholds(0.6, 0.85, false));
        Map<String, String> values = Map.of(key, blankValue);

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, fallback);

        assertEquals(fallback, parsed);
    }

    static Stream<Arguments> blankValuesForAllKeys() {
        String[] keys = {
                RiskStepSettings.KEY_MODEL,
                RiskStepSettings.KEY_THRESHOLD_MFA,
                RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED,
                RiskStepSettings.KEY_THRESHOLD_REJECT,
                RiskStepSettings.KEY_TOFU_MODE,
                RiskStepSettings.KEY_TOFU_THRESHOLD,
                RiskStepSettings.KEY_TOFU_THRESHOLD_MFA
        };
        String[] blanks = { "", "  " };
        return Stream.of(keys).flatMap(key -> Stream.of(blanks).map(raw -> Arguments.of(key, raw)));
    }

    @Test
    void singleKeyOverridesOnlyItself() {
        RiskStepSettings fallback = new RiskStepSettings(
                EngineKind.SIMPLE,
                new Thresholds(0.4, 0.9, true),
                TofuMode.REQUIRE_MFA,
                12,
                new Thresholds(0.5, 0.8, false));
        Map<String, String> values = Map.of(RiskStepSettings.KEY_TOFU_THRESHOLD, "20");

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, fallback);

        assertAll(
                () -> assertEquals(fallback.engine(), parsed.engine()),
                () -> assertEquals(fallback.thresholds(), parsed.thresholds()),
                () -> assertEquals(fallback.tofuMode(), parsed.tofuMode()),
                () -> assertEquals(20, parsed.tofuThreshold()),
                () -> assertEquals(fallback.tofuThresholds(), parsed.tofuThresholds()));
    }

    @Test
    void engineIsTrimmedAndCaseInsensitive() {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_MODEL, " extend ");

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS);

        assertEquals(EngineKind.EXTEND, parsed.engine());
    }

    @Test
    void booleanAndTofuModeAreTrimmedAndCaseInsensitive() {
        Map<String, String> values = Map.of(
                RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "TRUE",
                RiskStepSettings.KEY_THRESHOLD_REJECT, "0.9",
                RiskStepSettings.KEY_TOFU_MODE, "log_and_allow");

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS);

        assertTrue(parsed.thresholds().rejectThresholdEnabled());
        assertEquals(0.9, parsed.thresholds().rejectThreshold());
        assertEquals(TofuMode.LOG_AND_ALLOW, parsed.tofuMode());

        RiskStepSettings disabledParsed = RiskStepSettings.parse(
                Map.of(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, " false ")::get,
                parsed);

        assertFalse(disabledParsed.thresholds().rejectThresholdEnabled());
    }

    @Test
    void rejectValueIsIgnoredWhenRejectIsDisabled() {
        Map<String, String> values = Map.of(
                RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "false",
                RiskStepSettings.KEY_THRESHOLD_REJECT, "not-a-number");

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS);

        assertFalse(parsed.thresholds().rejectThresholdEnabled());
        assertEquals(0.5, parsed.thresholds().mfaThreshold());
        assertEquals(0.8, parsed.thresholds().rejectThreshold());
    }

    @Test
    void rejectEnabledWithExplicitValueUsesConfiguredValue() {
        Map<String, String> values = Map.of(
                RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "true",
                RiskStepSettings.KEY_THRESHOLD_REJECT, "0.75");

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS);

        assertTrue(parsed.thresholds().rejectThresholdEnabled());
        assertEquals(0.5, parsed.thresholds().mfaThreshold());
        assertEquals(0.75, parsed.thresholds().rejectThreshold());
    }

    @Test
    void rejectEnabledWithoutValueFallsBackToBuiltInDefault() {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "true");

        RiskStepSettings parsed = RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS);

        assertTrue(parsed.thresholds().rejectThresholdEnabled());
        assertEquals(0.5, parsed.thresholds().mfaThreshold());
        assertEquals(0.8, parsed.thresholds().rejectThreshold());
    }

    @Test
    void mergedThresholdsRejectInvalidCombinationAcrossFallbackAndStep() {
        RiskStepSettings fallback = new RiskStepSettings(
                EngineKind.EXTEND,
                new Thresholds(0.4, 0.8, true),
                TofuMode.REQUIRE_MFA,
                12,
                new Thresholds(0.5, 0.8, false));
        Map<String, String> values = Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "0.85");

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, fallback));

        assertEquals(RiskStepSettings.KEY_THRESHOLD_REJECT, ex.key());
        assertEquals("0.8", ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_THRESHOLD_MFA), ex::getMessage);
        assertTrue(ex.getMessage().contains("0.85"), ex::getMessage);
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_THRESHOLD_REJECT), ex::getMessage);
        assertTrue(ex.getMessage().contains("0.8"), ex::getMessage);
    }

    @Test
    void mergedThresholdsPreserveRawInputValueInErrorMessage() {
        Map<String, String> values = Map.of(
                RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "true",
                RiskStepSettings.KEY_THRESHOLD_MFA, "0.8",
                RiskStepSettings.KEY_THRESHOLD_REJECT, "0.80");

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_THRESHOLD_REJECT, ex.key());
        assertEquals("0.80", ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_THRESHOLD_REJECT), ex::getMessage);
        assertTrue(ex.getMessage().contains("0.80"), ex::getMessage);
    }

    @ParameterizedTest
    @ValueSource(strings = { "abc", "0,5", "NaN", "Infinity", "0.05", "1.0" })
    void invalidThresholdValuesThrowWithKeyAndRawValue(String raw) {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, raw);

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_THRESHOLD_MFA, ex.key());
        assertEquals(raw, ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_THRESHOLD_MFA), ex::getMessage);
        assertTrue(ex.getMessage().contains(raw), ex::getMessage);
    }

    @ParameterizedTest
    @ValueSource(strings = { "abc", "0,5", "NaN", "Infinity", "0.05", "1.0" })
    void invalidTofuThresholdMfaValuesThrowWithKeyAndRawValue(String raw) {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_TOFU_THRESHOLD_MFA, raw);

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_TOFU_THRESHOLD_MFA, ex.key());
        assertEquals(raw, ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_TOFU_THRESHOLD_MFA), ex::getMessage);
        assertTrue(ex.getMessage().contains(raw), ex::getMessage);
    }

    @Test
    void invalidBooleanThrowsWithKeyAndRawValue() {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, "yes");

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, ex.key());
        assertEquals("yes", ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED), ex::getMessage);
        assertTrue(ex.getMessage().contains("yes"), ex::getMessage);
    }

    @Test
    void invalidEngineThrowsWithKeyAndRawValue() {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_MODEL, "FOO");

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_MODEL, ex.key());
        assertEquals("FOO", ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_MODEL), ex::getMessage);
        assertTrue(ex.getMessage().contains("FOO"), ex::getMessage);
        for (EngineKind engine : EngineKind.values()) {
            assertTrue(ex.getMessage().contains(engine.name()), ex::getMessage);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "0", "-1", "12.5" })
    void invalidTofuThresholdValuesThrowWithKeyAndRawValue(String raw) {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_TOFU_THRESHOLD, raw);

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_TOFU_THRESHOLD, ex.key());
        assertEquals(raw, ex.rawValue());
        assertTrue(ex.getMessage().contains(RiskStepSettings.KEY_TOFU_THRESHOLD), ex::getMessage);
    }

    @Test
    void invalidTofuModeListsAllowedValuesInErrorMessage() {
        Map<String, String> values = Map.of(RiskStepSettings.KEY_TOFU_MODE, "INVALID_MODE");

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> RiskStepSettings.parse(values::get, RiskStepSettings.BUILT_IN_DEFAULTS));

        assertEquals(RiskStepSettings.KEY_TOFU_MODE, ex.key());
        assertEquals("INVALID_MODE", ex.rawValue());
        for (TofuMode mode : TofuMode.values()) {
            assertTrue(ex.getMessage().contains(mode.name()), ex::getMessage);
        }
    }
}