package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.LoginContext;

class RbaAuthenticatorAssemblyTest {

   private static final Instant TS = Instant.parse("2026-03-01T12:00:00Z");

   @Test
   void shouldMapEveryValueToItsOwnKeyWithoutSwapping() {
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
            TS);

      FeatureValues features = loginContext.features();
      assertEquals("81.2.69.160", features.getValue(FeatureKey.IP_ADDRESS));
      assertEquals("GB", features.getValue(FeatureKey.IP_COUNTRY));
      assertEquals("20712", features.getValue(FeatureKey.IP_ASN));
      assertEquals("Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0", features.getValue(FeatureKey.UA_STRING));
      assertEquals("Firefox", features.getValue(FeatureKey.UA_BROWSER));
      assertEquals("Linux", features.getValue(FeatureKey.UA_OS));
      assertEquals("Desktop", features.getValue(FeatureKey.UA_DEVICE_TYPE));
   }

   @Test
   void shouldPopulateEveryFeatureKeyEvenWhenAllValuesAreUnresolved() {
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
            TS);

      for (FeatureKey key : FeatureKey.values()) {
         assertNotNull(loginContext.features().getValue(key), "Missing value for key " + key);
         assertEquals(FeatureValues.UNRESOLVED, loginContext.features().getValue(key));
      }
   }

   @Test
   void shouldCarryRealmIdAndUserIdIntoMetadata() {
      LoginContext loginContext = RbaAuthenticator.assemble(
            "81.2.69.160", "ua", "Firefox", "Linux", "Desktop", "GB", "20712",
            "realm-1", "user-123", TS);

      assertEquals("realm-1", loginContext.metadata().realmId());
      assertEquals("user-123", loginContext.metadata().userId());
      assertEquals(TS, loginContext.metadata().timestamp());
   }
}