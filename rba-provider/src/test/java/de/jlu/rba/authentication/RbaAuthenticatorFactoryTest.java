package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import java.lang.reflect.Field;

import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;

import de.jlu.rba.TestConfigScope;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.model.TofuPolicy;

class RbaAuthenticatorFactoryTest {

        private static final String MAX_HISTORY_ROWS = "max-history-rows";
        private static final String TOFU_THRESHOLD = "tofu-threshold";
        private static final String TOFU_MODE = "tofu-mode";
        private static final String GEOIP_INTERVAL = "geoip-reload-interval-minutes";
        private static final String RTT_ENABLED = "rtt-enabled";

        @Test
        void usesDefaultMaxHistoryRows() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope());

                assertEquals(10_000, getStaticInt("maxHistoryRows"));
        }

        @Test
        void acceptsPositiveMaxHistoryRows() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope()
                                .withInt(MAX_HISTORY_ROWS, 1));

                assertEquals(1, getStaticInt("maxHistoryRows"));
        }

        @Test
        void rejectsZeroMaxHistoryRows() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(new TestConfigScope()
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
                                () -> factory.init(new TestConfigScope()
                                                .withInt(MAX_HISTORY_ROWS, -1)));

                assertEquals(
                                "RBA: max-history-rows must be positive, got -1",
                                exception.getMessage());
        }

        @Test
        void usesDefaultTofuThreshold() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope());

                assertEquals(12, tofuPolicy().threshold());
        }

        @Test
        void acceptsTofuThresholdOne() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope()
                                .withInt(TOFU_THRESHOLD, 1));

                assertEquals(1, tofuPolicy().threshold());
        }

        @Test
        void rejectsZeroTofuThreshold() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(new TestConfigScope()
                                                .withInt(TOFU_THRESHOLD, 0)));

                assertEquals(
                                "RBA: tofu-threshold must be positive, got 0",
                                exception.getMessage());
        }

        @Test
        void rejectsNegativeTofuThreshold() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(new TestConfigScope()
                                                .withInt(TOFU_THRESHOLD, -1)));

                assertEquals(
                                "RBA: tofu-threshold must be positive, got -1",
                                exception.getMessage());
        }

        @Test
        void usesDefaultGeoIpReloadInterval() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope());

                assertEquals(
                                15 * 60_000L,
                                getStaticLong("geoIpReloadIntervalMs"));
        }

        @Test
        void rejectsZeroGeoIpReloadInterval() {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                IllegalStateException exception = assertThrows(
                                IllegalStateException.class,
                                () -> factory.init(new TestConfigScope()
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
                                () -> factory.init(new TestConfigScope()
                                                .withInt(GEOIP_INTERVAL, -1)));

                assertEquals(
                                "RBA: geoip-reload-interval-minutes must be positive, got -1",
                                exception.getMessage());
        }

        @Test
        void usesDefaultTofuMode() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope());

                assertEquals(TofuMode.LOG_AND_ALLOW, tofuPolicy().mode());
        }

        @Test
        void acceptsConfiguredTofuMode() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope()
                                .with(TOFU_MODE, TofuMode.LOG_AND_ALLOW.name()));

                assertEquals(TofuMode.LOG_AND_ALLOW, tofuPolicy().mode());
        }

        @Test
        void createAfterInitWithRttDisabledHasNoRttProvider() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope()
                                .withBoolean(RTT_ENABLED, false));

                RbaAuthenticator authenticator = (RbaAuthenticator) factory.create(mock(KeycloakSession.class));

                assertEquals(false, readField(authenticator, "rttEnabled"));
                assertNull(readField(authenticator, "rttMeasurementProvider"));
                assertNotNull(readField(authenticator, "userAgentComponent"));
                assertNotNull(readField(authenticator, "geoIpComponent"));
                assertNotNull(readField(authenticator, "scoringModel"));
        }

        @Test
        void createAfterInitWithRttEnabledHasRttProvider() throws Exception {
                RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

                factory.init(new TestConfigScope()
                                .withBoolean(RTT_ENABLED, true));

                RbaAuthenticator authenticator = (RbaAuthenticator) factory.create(mock(KeycloakSession.class));

                assertEquals(true, readField(authenticator, "rttEnabled"));
                assertNotNull(readField(authenticator, "rttMeasurementProvider"));
                assertNotNull(readField(authenticator, "userAgentComponent"));
                assertNotNull(readField(authenticator, "geoIpComponent"));
                assertNotNull(readField(authenticator, "scoringModel"));
        }

        private static int getStaticInt(String fieldName) throws Exception {
                Field field = RbaAuthenticatorFactory.class.getDeclaredField(fieldName);
                field.setAccessible(true);
                return field.getInt(null);
        }

        private static long getStaticLong(String fieldName) throws Exception {
                Field field = RbaAuthenticatorFactory.class.getDeclaredField(fieldName);
                field.setAccessible(true);
                return field.getLong(null);
        }

        private static Object getStatic(String fieldName) throws Exception {
                Field field = RbaAuthenticatorFactory.class.getDeclaredField(fieldName);
                field.setAccessible(true);
                return field.get(null);
        }

        private static Object readField(Object target, String fieldName) {
                try {
                        Field field = target.getClass().getDeclaredField(fieldName);
                        field.setAccessible(true);
                        return field.get(target);
                } catch (ReflectiveOperationException e) {
                        throw new AssertionError("Could not read field: " + fieldName, e);
                }
        }

        private static TofuPolicy tofuPolicy() {
                try {
                        return (TofuPolicy) getStatic("tofuPolicy");
                } catch (Exception e) {
                        throw new AssertionError("Could not read static field tofuPolicy", e);
                }
        }
}