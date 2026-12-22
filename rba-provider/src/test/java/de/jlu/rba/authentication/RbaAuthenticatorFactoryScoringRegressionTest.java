package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, "SIMPLE"));

                assertInstanceOf(
                                SimpleRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void selectsExtendModel() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, "EXTEND"));

                assertInstanceOf(
                                ExtendRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void selectsFnnModel() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, "FNN"));

                assertInstanceOf(
                                FnnRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void modelNameIsCaseInsensitive() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, "fnn"));

                assertInstanceOf(
                                FnnRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void trimsWhitespaceFromModelName() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, "  EXTEND  "));

                assertInstanceOf(
                                ExtendRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void rejectsUnknownModelName() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .with(RBA_MODEL, "DOES_NOT_EXIST")));

                InvalidRiskStepSettingsException cause = assertInstanceOf(
                                InvalidRiskStepSettingsException.class,
                                exception.getCause());
                assertEquals(RBA_MODEL, cause.key());
                assertEquals("DOES_NOT_EXIST", cause.rawValue());
                assertTrue(exception.getMessage().contains(RBA_MODEL));
                assertTrue(exception.getMessage().contains("DOES_NOT_EXIST"));
        }

        @Test
        void mainAndTofuUseSeparateScoringModelsAndThresholds()
                        throws Exception {

                TestConfigScope config = new TestConfigScope()
                                .with(RBA_MODEL, "EXTEND")
                                .with(
                                                RISK_THRESHOLD_MFA,
                                                Double.toString(MAIN_MFA_THRESHOLD))
                                .with(
                                                RISK_THRESHOLD_REJECT_LOGINS,
                                                Double.toString(MAIN_REJECT_THRESHOLD))
                                .with(
                                                RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED,
                                                "true");

                RbaAuthenticatorFactory factory = initializedFactory(config);

                ScoringModel mainModel = scoringModel(factory);
                ScoringModel tofuModel = tofuPolicy(factory).scoringModel();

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

        @Test
        void blankModelNameFallsBackToBuiltInDefault() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, "   "));

                assertInstanceOf(
                                ExtendRiskEngine.class,
                                scoringModel(factory).engine());
        }

        @Test
        void nullModelNameFallsBackToBuiltInDefault() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().with(RBA_MODEL, null));

                assertInstanceOf(
                                ExtendRiskEngine.class,
                                scoringModel(factory).engine());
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