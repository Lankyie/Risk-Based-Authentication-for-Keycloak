package de.jlu.rba.authentication;

import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.ScoringModel;

public final class StepSettingsResolver {

    public record ResolvedStep(ScoringModel scoringModel, TofuPolicy tofuPolicy) {
        public ResolvedStep {
            Objects.requireNonNull(scoringModel, "scoringModel must not be null");
            Objects.requireNonNull(tofuPolicy, "tofuPolicy must not be null");
        }
    }

    private final RiskStepSettings serverDefaults;
    private final EnumMap<EngineKind, RiskEngine> engines;

    public StepSettingsResolver(RiskStepSettings serverDefaults, Map<EngineKind, RiskEngine> engines) {
        this.serverDefaults = Objects.requireNonNull(serverDefaults, "serverDefaults must not be null");
        Objects.requireNonNull(engines, "engines must not be null");

        EnumMap<EngineKind, RiskEngine> copy = new EnumMap<>(EngineKind.class);
        for (EngineKind kind : EngineKind.values()) {
            RiskEngine engine = engines.get(kind);
            if (engine == null) {
                throw new IllegalArgumentException("Missing RiskEngine for " + kind);
            }
            copy.put(kind, engine);
        }
        this.engines = copy;
    }

    public ResolvedStep resolve(Map<String, String> stepConfig) {
        Map<String, String> effectiveConfig = stepConfig == null ? Map.of() : stepConfig;
        RiskStepSettings settings = RiskStepSettings.parse(effectiveConfig::get, serverDefaults);

        RiskEngine engine = engines.get(settings.engine());
        RiskEngine tofuEngine = engines.get(EngineKind.SIMPLE);

        ScoringModel scoringModel = new ScoringModel(engine, settings.thresholds());
        TofuPolicy tofuPolicy = new TofuPolicy(settings.tofuMode(), settings.tofuThreshold(), new ScoringModel(tofuEngine, settings.tofuThresholds()));

        return new ResolvedStep(scoringModel, tofuPolicy);
    }
}
