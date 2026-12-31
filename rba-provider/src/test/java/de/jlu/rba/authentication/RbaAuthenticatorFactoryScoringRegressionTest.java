package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.util.Map;

import org.junit.jupiter.api.Test;

import de.jlu.rba.TestConfigScope;
import de.jlu.rba.authentication.StepSettingsResolver.ResolvedStep;
import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.model.engine.ExtendRiskEngine;
import de.jlu.rba.model.engine.FnnRiskEngine;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.ScoringModel;
import de.jlu.rba.model.engine.SimpleRiskEngine;

class RbaAuthenticatorFactoryScoringRegressionTest {

        private static final String RBA_MODEL = RiskStepSettings.KEY_MODEL;

        private static final String RISK_THRESHOLD_MFA = RiskStepSettings.KEY_THRESHOLD_MFA;
        private static final String RISK_THRESHOLD_REJECT_LOGINS = RiskStepSettings.KEY_THRESHOLD_REJECT;
        private static final String RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED = RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED;

        private static final double MAIN_MFA_THRESHOLD = 0.31;
        private static final double MAIN_REJECT_THRESHOLD = 0.67;

        @Test
        void defaultsToExtendModel() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                assertInstanceOf(
                                ExtendRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void selectsSimpleModel() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                ResolvedStep step = resolver(factory).resolve(Map.of(RBA_MODEL, "SIMPLE"));

                assertInstanceOf(SimpleRiskEngine.class, step.scoringModel().engine());
        }

        @Test
        void selectsExtendModel() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                ResolvedStep step = resolver(factory).resolve(Map.of(RBA_MODEL, "EXTEND"));

                assertInstanceOf(ExtendRiskEngine.class, step.scoringModel().engine());
        }

        @Test
        void selectsFnnModel() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                ResolvedStep step = resolver(factory).resolve(Map.of(RBA_MODEL, "FNN"));

                assertInstanceOf(FnnRiskEngine.class, step.scoringModel().engine());
        }

        @Test
        void mainAndTofuUseSeparateScoringModelsAndThresholds() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                ResolvedStep step = resolver(factory).resolve(Map.of(
                                RBA_MODEL, "EXTEND",
                                RISK_THRESHOLD_MFA, Double.toString(MAIN_MFA_THRESHOLD),
                                RISK_THRESHOLD_REJECT_LOGINS, Double.toString(MAIN_REJECT_THRESHOLD),
                                RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED, "true"));

                ScoringModel mainModel = step.scoringModel();
                ScoringModel tofuModel = step.tofuPolicy().scoringModel();

                assertNotSame(mainModel, tofuModel);
                assertNotSame(mainModel.engine(), tofuModel.engine());
                assertInstanceOf(ExtendRiskEngine.class, mainModel.engine());
                assertInstanceOf(SimpleRiskEngine.class, tofuModel.engine());

                assertNotEquals(mainModel.thresholds(), tofuModel.thresholds());

                assertEquals(
                                MAIN_MFA_THRESHOLD,
                                mainModel.thresholds().mfaThreshold(),
                                1e-12);

                assertEquals(
                                MAIN_REJECT_THRESHOLD,
                                mainModel.thresholds().rejectThreshold(),
                                1e-12);

                assertTrue(mainModel.thresholds().rejectThresholdEnabled());
        }

        @Test
        void initializesAllRequiredScoringState() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                StepSettingsResolver resolver = resolver(factory);
                Map<EngineKind, RiskEngine> engines = engines(resolver);

                assertNotNull(engines.get(EngineKind.SIMPLE));
                assertNotNull(engines.get(EngineKind.EXTEND));
                assertNotNull(engines.get(EngineKind.FNN));
                assertNotNull(scoringModel(factory));
                assertNotNull(scoringModel(factory).engine());
                assertNotNull(scoringModel(factory).thresholds());
                assertNotNull(tofuPolicy(factory));
                assertNotNull(tofuPolicy(factory).scoringModel());
        }

        private static RbaAuthenticatorFactory initializedFactory(
                        TestConfigScope config) {

                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();
                factory.init(config);
                return factory;
        }

        @SuppressWarnings("unchecked")
        private static Map<EngineKind, RiskEngine> engines(
                        StepSettingsResolver resolver) throws Exception {

                return (Map<EngineKind, RiskEngine>) readField(resolver, "engines");
        }

        private static ResolvedStep resolvedStep(
                        RbaAuthenticatorFactory factory) throws Exception {

                return resolver(factory).resolve(Map.of());
        }

        private static ScoringModel scoringModel(
                        RbaAuthenticatorFactory factory) throws Exception {

                return resolvedStep(factory).scoringModel();
        }

        private static TofuPolicy tofuPolicy(
                        RbaAuthenticatorFactory factory) throws Exception {

                return resolvedStep(factory).tofuPolicy();
        }

        private static Object readField(
                        Object target,
                        String fieldName) throws Exception {

                Class<?> current = target.getClass();
                while (current != null) {
                        try {
                                Field field = current.getDeclaredField(fieldName);
                                field.setAccessible(true);
                                return field.get(target);
                        } catch (NoSuchFieldException ignored) {
                                current = current.getSuperclass();
                        }
                }
                throw new NoSuchFieldException(fieldName + " on " + target.getClass().getName());
        }

        private static StepSettingsResolver resolver(
                        RbaAuthenticatorFactory factory) throws Exception {

                return (StepSettingsResolver) readField(factory, "settingsResolver");
        }
}