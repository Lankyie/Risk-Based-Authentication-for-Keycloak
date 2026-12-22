package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import de.jlu.rba.authentication.StepSettingsResolver.ResolvedStep;
import de.jlu.rba.model.decision.Thresholds;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.RiskScore;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.UserHistory;

class StepSettingsResolverTest {

    private static RiskEngine stubEngine(String id) {
        return new RiskEngine() {
            @Override
            public String modelId() {
                return id;
            }

            @Override
            public RiskScore score(LoginContext ctx, UserHistory history, GlobalStats stats) {
                return null;
            }
        };
    }

    private static EnumMap<EngineKind, RiskEngine> engines(
            RiskEngine simple, RiskEngine extend, RiskEngine fnn) {
        EnumMap<EngineKind, RiskEngine> map = new EnumMap<>(EngineKind.class);
        map.put(EngineKind.SIMPLE, simple);
        map.put(EngineKind.EXTEND, extend);
        map.put(EngineKind.FNN, fnn);
        return map;
    }

    @Test
    void emptyConfigUsesServerDefaultsAndSeparateSimpleEngineForTofu() {
        RiskEngine simple = stubEngine("simple");
        RiskEngine extend = stubEngine("extend");
        RiskEngine fnn = stubEngine("fnn");
        RiskStepSettings serverDefaults = new RiskStepSettings(
                EngineKind.EXTEND,
                new Thresholds(0.4, 0.85, true),
                TofuMode.LOG_AND_ALLOW,
                5,
                new Thresholds(0.6, 0.8, false));

        StepSettingsResolver resolver = new StepSettingsResolver(serverDefaults, engines(simple, extend, fnn));
        ResolvedStep resolved = resolver.resolve(Map.of());

        assertSame(extend, resolved.scoringModel().engine());
        assertSame(simple, resolved.tofuPolicy().scoringModel().engine());
        assertEquals(0.4, resolved.scoringModel().thresholds().mfaThreshold());
        assertEquals(0.85, resolved.scoringModel().thresholds().rejectThreshold());
        assertTrue(resolved.scoringModel().thresholds().rejectThresholdEnabled());
        assertEquals(TofuMode.LOG_AND_ALLOW, resolved.tofuPolicy().mode());
        assertEquals(5, resolved.tofuPolicy().threshold());
        assertEquals(0.6, resolved.tofuPolicy().scoringModel().thresholds().mfaThreshold());
    }

    @Test
    void stepOverridesServerDefaultsAndSelectsFnnEngineWhileKeepingSimpleForTofu() {
        RiskEngine simple = stubEngine("simple");
        RiskEngine extend = stubEngine("extend");
        RiskEngine fnn = stubEngine("fnn");
        StepSettingsResolver resolver = new StepSettingsResolver(
                RiskStepSettings.BUILT_IN_DEFAULTS,
                engines(simple, extend, fnn));

        ResolvedStep resolved = resolver.resolve(Map.of(
                RiskStepSettings.KEY_MODEL, "FNN",
                RiskStepSettings.KEY_THRESHOLD_MFA, "0.3",
                RiskStepSettings.KEY_TOFU_MODE, "REQUIRE_MFA",
                RiskStepSettings.KEY_TOFU_THRESHOLD, "1"));

        assertSame(fnn, resolved.scoringModel().engine());
        assertSame(simple, resolved.tofuPolicy().scoringModel().engine());
        assertEquals(0.3, resolved.scoringModel().thresholds().mfaThreshold());
        assertEquals(1, resolved.tofuPolicy().threshold());
    }

    @Test
    void invalidStepValueThrowsInvalidRiskStepSettingsException() {
        RiskEngine stub = stubEngine("stub");
        StepSettingsResolver resolver = new StepSettingsResolver(
                RiskStepSettings.BUILT_IN_DEFAULTS,
                engines(stub, stub, stub));

        InvalidRiskStepSettingsException ex = assertThrows(
                InvalidRiskStepSettingsException.class,
                () -> resolver.resolve(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "invalid")));

        assertEquals(RiskStepSettings.KEY_THRESHOLD_MFA, ex.key());
    }

    @Test
    void missingEngineInMapIsRejectedOnConstruction() {
        EnumMap<EngineKind, RiskEngine> incomplete = new EnumMap<>(EngineKind.class);
        incomplete.put(EngineKind.SIMPLE, stubEngine("simple"));

        assertThrows(
                IllegalArgumentException.class,
                () -> new StepSettingsResolver(RiskStepSettings.BUILT_IN_DEFAULTS, incomplete));
    }
}