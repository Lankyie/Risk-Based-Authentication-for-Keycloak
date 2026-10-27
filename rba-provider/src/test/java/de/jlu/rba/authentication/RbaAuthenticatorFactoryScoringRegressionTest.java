package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;

import org.junit.jupiter.api.Test;

import de.jlu.rba.TestConfigScope;
import de.jlu.rba.model.ExtendRiskEngine;
import de.jlu.rba.model.FnnRiskEngine;
import de.jlu.rba.model.ScoringModel;
import de.jlu.rba.model.SimpleRiskEngine;
import de.jlu.rba.model.TofuPolicy;

class RbaAuthenticatorFactoryScoringRegressionTest {

    private static final String SCORING_ENGINE = "scoring-engine";

    private static final String RISK_THRESHOLD_MFA = "risk-threshold-mfa";
    private static final String RISK_THRESHOLD_REJECT_LOGINS = "risk-threshold-reject-logins";
    private static final String RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED = "risk-threshold-reject-logins-activated";

    private static final double MAIN_MFA_THRESHOLD = 0.31;
    private static final double MAIN_REJECT_THRESHOLD = 0.67;

    @Test
    void defaultScoringEngineIsExtend() throws Exception {
        RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

        ScoringModel scoringModel = scoringModel(factory);

        assertInstanceOf(ExtendRiskEngine.class, scoringModel.engine());
    }

    @Test
    void configuredScoringEngineSelectsSimple() throws Exception {
        TestConfigScope config = new TestConfigScope();
        config.with(SCORING_ENGINE, "SIMPLE");

        RbaAuthenticatorFactory factory = initializedFactory(config);

        assertInstanceOf(SimpleRiskEngine.class, scoringModel(factory).engine());
    }

    @Test
    void configuredScoringEngineSelectsExtend() throws Exception {
        TestConfigScope config = new TestConfigScope();
        config.with(SCORING_ENGINE, "EXTEND");

        RbaAuthenticatorFactory factory = initializedFactory(config);

        assertInstanceOf(ExtendRiskEngine.class, scoringModel(factory).engine());
    }

    @Test
    void configuredScoringEngineSelectsFnn() throws Exception {
        TestConfigScope config = new TestConfigScope();
        config.with(SCORING_ENGINE, "FNN");

        RbaAuthenticatorFactory factory = initializedFactory(config);

        assertInstanceOf(FnnRiskEngine.class, scoringModel(factory).engine());
    }

    @Test
    void unknownScoringEngineFailsDuringInitialization() {
        TestConfigScope config = new TestConfigScope();
        config.with(SCORING_ENGINE, "DOES_NOT_EXIST");

        RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> factory.init(config));

        assertEquals(
                "RBA: unknown scoring-engine 'DOES_NOT_EXIST'",
                exception.getMessage());
    }

    @Test
    void mainAndTofuUseSeparateScoringModelsAndThresholds() throws Exception {
        TestConfigScope config = new TestConfigScope();
        config.with(SCORING_ENGINE, "EXTEND");
        config.with(RISK_THRESHOLD_MFA, Double.toString(MAIN_MFA_THRESHOLD));
        config.with(RISK_THRESHOLD_REJECT_LOGINS, Double.toString(MAIN_REJECT_THRESHOLD));
        config.with(RISK_THRESHOLD_REJECT_LOGINS_ACTIVATED, "true");

        RbaAuthenticatorFactory factory = initializedFactory(config);

        ScoringModel mainModel = scoringModel(factory);
        TofuPolicy tofuPolicy = tofuPolicy(factory);
        ScoringModel tofuModel = tofuPolicy.scoringModel();

        assertNotSame(mainModel, tofuModel);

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

    private static RbaAuthenticatorFactory initializedFactory(TestConfigScope config) {
        RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();
        factory.init(config);
        return factory;
    }

    private static ScoringModel scoringModel(RbaAuthenticatorFactory factory) throws Exception {
        return (ScoringModel) readField(factory, "scoringModel");
    }

    private static TofuPolicy tofuPolicy(RbaAuthenticatorFactory factory) throws Exception {
        return (TofuPolicy) readField(factory, "tofuPolicy");
    }

    private static Object readField(Object target, String fieldName) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.get(target);
    }
}