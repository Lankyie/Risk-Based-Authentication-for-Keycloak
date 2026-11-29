package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.feature.RttMeasurement;
import de.jlu.rba.model.feature.RttReason;

class RbaAuthenticatorAssemblyTest {

      private static final Instant TS = Instant.parse("2026-03-01T12:00:00Z");

      @Test
      void shouldMapEveryValueToItsOwnKeyWithoutSwapping() {
            RttMeasurement rttMeasurement = RttMeasurement.measured(42);

            LoginContext loginContext = RbaAuthenticator.assemble(
                        "81.2.69.160",
                        "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0",
                        "Firefox",
                        "Linux",
                        "Desktop",
                        "GB",
                        "20712",
                        "realm-1",
                        "user-123",
                        TS,
                        rttMeasurement);

            FeatureValues features = loginContext.features();

            assertEquals("81.2.69.160", features.getValue(FeatureKey.IP_ADDRESS));
            assertEquals("GB", features.getValue(FeatureKey.IP_COUNTRY));
            assertEquals("20712", features.getValue(FeatureKey.IP_ASN));
            assertEquals("Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0", features.getValue(FeatureKey.UA_STRING));
            assertEquals("Firefox", features.getValue(FeatureKey.UA_BROWSER));
            assertEquals("Linux", features.getValue(FeatureKey.UA_OS));
            assertEquals("Desktop", features.getValue(FeatureKey.UA_DEVICE_TYPE));
            assertEquals("25", features.getValue(FeatureKey.RTT_BUCKET));

            assertEquals("42", loginContext.metadata().rttRaw());
      }

      @Test
      void shouldPopulateEveryFeatureKeyEvenWhenAllValuesAreUnresolved() {
            RttMeasurement rttMeasurement = RttMeasurement.sentinel(RttReason.MISSING_FIELD);

            LoginContext loginContext = RbaAuthenticator.assemble(
                        FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED,
                        "realm-1",
                        "user-123",
                        TS,
                        rttMeasurement);

            for (FeatureKey key : FeatureKey.values()) {
                  assertNotNull(loginContext.features().getValue(key), "Missing value for key " + key);
                  assertEquals(FeatureValues.UNRESOLVED, loginContext.features().getValue(key));
            }

            assertEquals(FeatureValues.UNRESOLVED, loginContext.metadata().rttRaw());
      }

      @Test
      void shouldCarryRealmIdAndUserIdIntoMetadata() {
            RttMeasurement rttMeasurement = RttMeasurement.measured(42);

            LoginContext loginContext = RbaAuthenticator.assemble(
                        "81.2.69.160",
                        "ua",
                        "Firefox",
                        "Linux",
                        "Desktop",
                        "GB",
                        "20712",
                        "realm-1",
                        "user-123",
                        TS,
                        rttMeasurement);

            assertEquals("realm-1", loginContext.metadata().realmId());
            assertEquals("user-123", loginContext.metadata().userId());
            assertEquals(TS, loginContext.metadata().timestamp());
            assertEquals("42", loginContext.metadata().rttRaw());
      }

      @Test
      void shouldKeepRttRawOutOfFeatures() {
            RttMeasurement rttMeasurement = RttMeasurement.measured(42);

            LoginContext loginContext = RbaAuthenticator.assemble(
                        "81.2.69.160",
                        "ua",
                        "Firefox",
                        "Linux",
                        "Desktop",
                        "GB",
                        "20712",
                        "realm-1",
                        "user-123",
                        TS,
                        rttMeasurement);

            assertEquals("25", loginContext.features().getValue(FeatureKey.RTT_BUCKET));
            assertEquals("42", loginContext.metadata().rttRaw());
      }
}