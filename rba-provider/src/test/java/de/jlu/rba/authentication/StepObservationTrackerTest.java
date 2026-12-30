package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import de.jlu.rba.authentication.StepSettingsResolver.ResolvedStep;
import de.jlu.rba.model.decision.Thresholds;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.model.engine.ExtendRiskEngine;
import de.jlu.rba.model.engine.FnnRiskEngine;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.ScoringModel;
import de.jlu.rba.model.engine.SimpleRiskEngine;

class StepObservationTrackerTest {

    private static ResolvedStep step(
            RiskEngine mainEngine,
            RiskEngine tofuEngine,
            double mfaThreshold,
            double rejectThreshold,
            boolean rejectEnabled,
            TofuMode mode,
            int tofuThreshold) {
        ScoringModel main = new ScoringModel(mainEngine, new Thresholds(mfaThreshold, rejectThreshold, rejectEnabled));
        ScoringModel tofu = new ScoringModel(tofuEngine, new Thresholds(0.5, 0.9, false));
        return new ResolvedStep(main, new TofuPolicy(mode, tofuThreshold, tofu));
    }

    @Test
    void unchangedWhenSeparatelyBuiltStepsAreEqual() {
        StepObservationTracker tracker = new StepObservationTracker();
        RiskEngine mainEngine = mock(RiskEngine.class);
        RiskEngine tofuEngine = mock(RiskEngine.class);

        ResolvedStep first = step(mainEngine, tofuEngine, 0.5, 0.9, true, TofuMode.REQUIRE_MFA, 12);
        ResolvedStep second = step(mainEngine, tofuEngine, 0.5, 0.9, true, TofuMode.REQUIRE_MFA, 12);

        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-1", first));
        assertEquals(StepObservationTracker.Observation.UNCHANGED, tracker.observe("exec-1", second));
    }

    @Test
    void changedWhenStepDiffers() {
        StepObservationTracker tracker = new StepObservationTracker();
        RiskEngine mainEngine = mock(RiskEngine.class);
        RiskEngine tofuEngine = mock(RiskEngine.class);

        ResolvedStep first = step(mainEngine, tofuEngine, 0.5, 0.9, true, TofuMode.REQUIRE_MFA, 12);
        ResolvedStep second = step(mainEngine, tofuEngine, 0.7, 0.9, true, TofuMode.REQUIRE_MFA, 12);

        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-1", first));
        assertEquals(StepObservationTracker.Observation.CHANGED, tracker.observe("exec-1", second));
    }

    @Test
    void unchangedWhenRejectThresholdChangesWhileRejectIsDisabled() {
        EnumMap<EngineKind, RiskEngine> engines = new EnumMap<>(EngineKind.class);
        engines.put(EngineKind.SIMPLE, mock(SimpleRiskEngine.class));
        engines.put(EngineKind.EXTEND, mock(ExtendRiskEngine.class));
        engines.put(EngineKind.FNN, mock(FnnRiskEngine.class));

        StepSettingsResolver resolver = new StepSettingsResolver(RiskStepSettings.BUILT_IN_DEFAULTS, engines);
        StepObservationTracker tracker = new StepObservationTracker();

        ResolvedStep first = resolver.resolve(Map.of(RiskStepSettings.KEY_THRESHOLD_REJECT, "0.7"));
        ResolvedStep second = resolver.resolve(Map.of(RiskStepSettings.KEY_THRESHOLD_REJECT, "0.95"));

        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-1", first));
        assertEquals(StepObservationTracker.Observation.UNCHANGED, tracker.observe("exec-1", second));
    }

    @Test
    void resolverProducesUnchangedForIdenticalStepConfigs() {
        EnumMap<EngineKind, RiskEngine> engines = new EnumMap<>(EngineKind.class);
        engines.put(EngineKind.SIMPLE, mock(SimpleRiskEngine.class));
        engines.put(EngineKind.EXTEND, mock(ExtendRiskEngine.class));
        engines.put(EngineKind.FNN, mock(FnnRiskEngine.class));

        StepSettingsResolver resolver = new StepSettingsResolver(RiskStepSettings.BUILT_IN_DEFAULTS, engines);
        StepObservationTracker tracker = new StepObservationTracker();

        Map<String, String> config = Map.of(
                RiskStepSettings.KEY_MODEL, "EXTEND",
                RiskStepSettings.KEY_THRESHOLD_MFA, "0.6");

        ResolvedStep first = resolver.resolve(config);
        ResolvedStep second = resolver.resolve(config);

        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-1", first));
        assertEquals(StepObservationTracker.Observation.UNCHANGED, tracker.observe("exec-1", second));
    }

    @Test
    void revertingToDefaultsIsObservedAsChanged() {
        StepObservationTracker tracker = new StepObservationTracker();
        RiskEngine mainEngine = mock(RiskEngine.class);
        RiskEngine tofuEngine = mock(RiskEngine.class);

        ResolvedStep defaults = step(mainEngine, tofuEngine, 0.5, 0.9, true, TofuMode.REQUIRE_MFA, 12);
        ResolvedStep custom = step(mainEngine, tofuEngine, 0.8, 0.95, true, TofuMode.LOG_AND_ALLOW, 3);

        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-1", defaults));
        assertEquals(StepObservationTracker.Observation.CHANGED, tracker.observe("exec-1", custom));
        assertEquals(StepObservationTracker.Observation.CHANGED, tracker.observe("exec-1", defaults));
    }

    @Test
    void executionsAreTrackedIndependently() {
        StepObservationTracker tracker = new StepObservationTracker();
        RiskEngine mainEngine = mock(RiskEngine.class);
        RiskEngine tofuEngine = mock(RiskEngine.class);

        ResolvedStep stepA = step(mainEngine, tofuEngine, 0.5, 0.9, true, TofuMode.REQUIRE_MFA, 12);
        ResolvedStep stepB = step(mainEngine, tofuEngine, 0.6, 0.9, true, TofuMode.SIMPLE, 5);

        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-a", stepA));
        assertEquals(StepObservationTracker.Observation.NEW, tracker.observe("exec-b", stepB));
        assertEquals(StepObservationTracker.Observation.UNCHANGED, tracker.observe("exec-a", stepA));
        assertEquals(StepObservationTracker.Observation.UNCHANGED, tracker.observe("exec-b", stepB));
    }

    @Test
    void concurrentFirstObservationsProduceExactlyOneNew() throws Exception {
        StepObservationTracker tracker = new StepObservationTracker();
        RiskEngine mainEngine = mock(RiskEngine.class);
        RiskEngine tofuEngine = mock(RiskEngine.class);
        ResolvedStep s = step(mainEngine, tofuEngine, 0.5, 0.9, true, TofuMode.REQUIRE_MFA, 12);

        int threads = 8;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger newCount = new AtomicInteger();

        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            Callable<Void> task = () -> {
                ready.countDown();
                start.await(5, TimeUnit.SECONDS);
                if (tracker.observe("exec-concurrent", s) == StepObservationTracker.Observation.NEW) {
                    newCount.incrementAndGet();
                }
                return null;
            };

            var futures = IntStream.range(0, threads)
                    .mapToObj(i -> pool.submit(task))
                    .toList();

            assertEquals(true, ready.await(5, TimeUnit.SECONDS));
            start.countDown();
            for (Future<Void> f : futures) {
                f.get(5, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }

        assertEquals(1, newCount.get());
    }
}