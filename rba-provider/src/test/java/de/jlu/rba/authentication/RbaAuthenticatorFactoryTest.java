package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;

import java.lang.reflect.Field;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.mockito.MockedConstruction;

import de.jlu.rba.TestConfigScope;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.persistence.TransactionRunner;
import ua_parser.Parser;

class RbaAuthenticatorFactoryTest {

        private static final String MAX_HISTORY_ROWS = "max-history-rows";
        private static final String TOFU_THRESHOLD = RiskStepSettings.KEY_TOFU_THRESHOLD;
        private static final String TOFU_MODE = RiskStepSettings.KEY_TOFU_MODE;
        private static final String GEOIP_INTERVAL = "geoip-reload-interval-minutes";
        private static final String RTT_ENABLED = "rtt-enabled";

        @Test
        void usesDefaultMaxHistoryRows() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope());

                assertEquals(10_000, readInt(factory, "maxHistoryRows"));
        }

        @Test
        void acceptsPositiveMaxHistoryRows() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().withInt(MAX_HISTORY_ROWS, 1));

                assertEquals(1, readInt(factory, "maxHistoryRows"));
        }

        @Test
        void rejectsZeroMaxHistoryRows() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .withInt(MAX_HISTORY_ROWS, 0)));

                assertEquals(
                                "RBA: max-history-rows must be positive, got 0",
                                exception.getMessage());
        }

        @Test
        void rejectsNegativeMaxHistoryRows() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .withInt(MAX_HISTORY_ROWS, -1)));

                assertEquals(
                                "RBA: max-history-rows must be positive, got -1",
                                exception.getMessage());
        }

        @Test
        void usesDefaultTofuThreshold() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope());

                assertEquals(
                                RiskStepSettings.BUILT_IN_DEFAULTS.tofuThreshold(),
                                tofuPolicy(factory).threshold());
        }

        @Test
        void acceptsTofuThresholdOne() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().withInt(TOFU_THRESHOLD, 1));

                assertEquals(1, tofuPolicy(factory).threshold());
        }

        @Test
        void rejectsZeroTofuThreshold() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .withInt(TOFU_THRESHOLD, 0)));

                InvalidRiskStepSettingsException cause = assertInstanceOf(
                                InvalidRiskStepSettingsException.class,
                                exception.getCause());
                assertEquals(TOFU_THRESHOLD, cause.key());
                assertEquals("0", cause.rawValue());
                assertTrue(exception.getMessage().contains(TOFU_THRESHOLD));
        }

        @Test
        void rejectsNegativeTofuThreshold() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .withInt(TOFU_THRESHOLD, -1)));

                InvalidRiskStepSettingsException cause = assertInstanceOf(
                                InvalidRiskStepSettingsException.class,
                                exception.getCause());
                assertEquals(TOFU_THRESHOLD, cause.key());
                assertEquals("-1", cause.rawValue());
                assertTrue(exception.getMessage().contains(TOFU_THRESHOLD));
        }

        @Test
        void usesDefaultGeoIpReloadInterval() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope());

                assertEquals(
                                15 * 60_000L,
                                readLong(factory, "geoIpReloadIntervalMs"));
        }

        @Test
        void rejectsZeroGeoIpReloadInterval() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .withInt(GEOIP_INTERVAL, 0)));

                assertEquals(
                                "RBA: geoip-reload-interval-minutes must be positive, got 0",
                                exception.getMessage());
        }

        @Test
        void rejectsNegativeGeoIpReloadInterval() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .withInt(GEOIP_INTERVAL, -1)));

                assertEquals(
                                "RBA: geoip-reload-interval-minutes must be positive, got -1",
                                exception.getMessage());
        }

        @Test
        void usesDefaultTofuMode() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope());

                assertEquals(
                                RiskStepSettings.BUILT_IN_DEFAULTS.tofuMode(),
                                tofuPolicy(factory).mode());
        }

        @Test
        void acceptsConfiguredTofuMode() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope()
                                                .with(TOFU_MODE, TofuMode.LOG_AND_ALLOW.name()));

                assertEquals(TofuMode.LOG_AND_ALLOW, tofuPolicy(factory).mode());
        }

        @Test
        void rejectsUnknownTofuMode() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .with(TOFU_MODE, "UNKNOWN_MODE")));

                InvalidRiskStepSettingsException cause = assertInstanceOf(
                                InvalidRiskStepSettingsException.class,
                                exception.getCause());
                assertEquals(TOFU_MODE, cause.key());
                assertEquals("UNKNOWN_MODE", cause.rawValue());
                assertTrue(exception.getMessage().contains(TOFU_MODE));
        }

        @Test
        void rejectsNonStrictBooleanRejectActivated() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(
                                                new TestConfigScope()
                                                                .with(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED,
                                                                                "yes")));

                InvalidRiskStepSettingsException cause = assertInstanceOf(
                                InvalidRiskStepSettingsException.class,
                                exception.getCause());
                assertEquals(RiskStepSettings.KEY_THRESHOLD_REJECT_ENABLED, cause.key());
                assertEquals("yes", cause.rawValue());
        }

        @Test
        void createWithRttDisabledHasNoRttProvider() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().withBoolean(RTT_ENABLED, false));
                TransactionRunner runner = task -> {
                };
                setTransactionRunner(factory, runner);

                RbaAuthenticator authenticator = (RbaAuthenticator) factory.create(
                                mock(KeycloakSession.class));

                assertFalse(readBoolean(authenticator, "rttEnabled"));
                assertNull(readField(authenticator, "rttMeasurementProvider"));
                assertNotNull(readField(authenticator, "userAgentComponent"));
                assertNotNull(readField(authenticator, "geoIpComponent"));
                assertNotNull(readField(authenticator, "settingsResolver"));
                assertEquals(runner, readField(authenticator, "transactionRunner"));
        }

        @Test
        void createWithRttEnabledHasRttProvider() throws Exception {
                RbaAuthenticatorFactory factory = initializedFactory(
                                new TestConfigScope().withBoolean(RTT_ENABLED, true));
                TransactionRunner runner = task -> {
                };
                setTransactionRunner(factory, runner);

                RbaAuthenticator authenticator = (RbaAuthenticator) factory.create(
                                mock(KeycloakSession.class));

                assertTrue(readBoolean(authenticator, "rttEnabled"));
                assertNotNull(readField(authenticator, "rttMeasurementProvider"));
                assertNotNull(readField(authenticator, "userAgentComponent"));
                assertNotNull(readField(authenticator, "geoIpComponent"));
                assertNotNull(readField(authenticator, "settingsResolver"));
                assertEquals(runner, readField(authenticator, "transactionRunner"));
        }

        @Test
        void createWithoutTransactionRunnerThrowsNpe() {
                RbaAuthenticatorFactory factory = initializedFactory(new TestConfigScope());

                assertThrows(
                                NullPointerException.class,
                                () -> factory.create(mock(KeycloakSession.class)));
        }

        @Test
        void initFailsWhenUserAgentParserConstructionThrows() {
                try (MockedConstruction<Parser> ignored = mockConstruction(
                                Parser.class,
                                (mock, context) -> {
                                        throw new IllegalStateException("missing regexes.yaml");
                                })) {
                        RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                        IllegalStateException ex = assertThrows(
                                        IllegalStateException.class,
                                        () -> factory.init(new TestConfigScope()));

                        assertEquals("RBA: failed to initialize UserAgentAnalyzer.", ex.getMessage());
                        assertNotNull(ex.getCause());
                }
        }

        private static RbaAuthenticatorFactory initializedFactory(
                        TestConfigScope config) {

                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();
                factory.init(config);
                return factory;
        }

        private static void setTransactionRunner(
                        RbaAuthenticatorFactory factory,
                        TransactionRunner runner) throws Exception {

                Field field = RbaAuthenticatorFactory.class.getDeclaredField("transactionRunner");
                field.setAccessible(true);
                field.set(factory, runner);
        }

        private static int readInt(
                        Object target,
                        String fieldName) throws Exception {

                return readField(target, fieldName, int.class).getInt(target);
        }

        private static long readLong(
                        Object target,
                        String fieldName) throws Exception {

                return readField(target, fieldName, long.class).getLong(target);
        }

        private static boolean readBoolean(
                        Object target,
                        String fieldName) throws Exception {

                return readField(target, fieldName, boolean.class).getBoolean(target);
        }

        private static Object readField(
                        Object target,
                        String fieldName) throws Exception {

                Field field = target.getClass().getDeclaredField(fieldName);
                field.setAccessible(true);
                return field.get(target);
        }

        private static Field readField(
                        Object target,
                        String fieldName,
                        Class<?> expectedType) throws Exception {

                Field field = target.getClass().getDeclaredField(fieldName);
                field.setAccessible(true);

                assertEquals(
                                expectedType,
                                field.getType(),
                                "Unexpected type of field " + fieldName);

                return field;
        }

        private static TofuPolicy tofuPolicy(
                        RbaAuthenticatorFactory factory) throws Exception {
                return resolver(factory).resolve(Map.of()).tofuPolicy();
        }

        private static StepSettingsResolver resolver(
                        RbaAuthenticatorFactory factory) throws Exception {

                return (StepSettingsResolver) readField(factory, "settingsResolver");
        }
}