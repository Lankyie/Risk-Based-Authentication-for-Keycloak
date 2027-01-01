package de.jlu.rba.geoip;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.Config.Scope;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.mockito.InOrder;

import de.jlu.rba.authentication.RbaAuthenticatorFactory;
import de.jlu.rba.authentication.RbaErrorCodes;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.persistence.TransactionRunner;
import jakarta.ws.rs.core.HttpHeaders;

class GeoIpFixtureTest {

   private static final String COUNTRY_TEST_IP = "81.2.69.160";
   private static final String ASN_TEST_IP = "1.128.0.0";
   private static final String EXPECTED_ASN = "1221";

   @TempDir
   File tempDir;

   private File loadResourceToFile(String resourceName) throws IOException {
      InputStream in = getClass().getClassLoader().getResourceAsStream(resourceName);
      assertNotNull(in, "Test resource missing in classpath: " + resourceName);
      File tempFile = new File(tempDir, resourceName);
      try (in; FileOutputStream out = new FileOutputStream(tempFile)) {
         in.transferTo(out);
      }
      return tempFile;
   }

   private GeoIpService openFixtures() throws IOException {
      File countryFile = loadResourceToFile("GeoLite2-Country-Test.mmdb");
      File asnFile = loadResourceToFile("GeoLite2-ASN-Test.mmdb");
      return GeoIpService.open(countryFile, asnFile);
   }

   private File corruptedDatabaseFile() throws IOException {
      File file = new File(tempDir, "corrupted.mmdb");
      Files.write(file.toPath(), "this is not a MaxMind database".getBytes(StandardCharsets.UTF_8));
      return file;
   }

   @Test
   void shouldResolveCountryFromCountryDatabase() throws Exception {
      try (GeoIpService service = openFixtures()) {
         GeoIpComponent component = new GeoIpComponent(service, null, null);
         assertTrue(component.isAvailable());
         assertEquals("GB", component.getCountryCode(InetAddress.getByName(COUNTRY_TEST_IP)));
      }
   }

   @Test
   void shouldResolveAsnFromAsnDatabase() throws Exception {
      try (GeoIpService service = openFixtures()) {
         GeoIpComponent component = new GeoIpComponent(service, null, null);
         assertEquals(EXPECTED_ASN, component.getAsn(InetAddress.getByName(ASN_TEST_IP)));
      }
   }

   @Test
   void shouldReturnSentinelForAddressNotInAsnDatabase() throws Exception {
      try (GeoIpService service = openFixtures()) {
         GeoIpComponent component = new GeoIpComponent(service, null, null);
         assertEquals(FeatureValues.UNRESOLVED, component.getAsn(InetAddress.getByName(COUNTRY_TEST_IP)));
      }
   }

   @Test
   void shouldRejectCorruptedDatabaseFile() throws Exception {
      File validCountryFile = loadResourceToFile("GeoLite2-Country-Test.mmdb");
      File corruptAsnFile = corruptedDatabaseFile();

      assertThrows(IOException.class, () -> GeoIpService.open(validCountryFile, corruptAsnFile));
   }

   @Test
   void shouldFailClosedWhenFactoryStartsWithCorruptedDatabase() throws Exception {
      File validCountryFile = loadResourceToFile("GeoLite2-Country-Test.mmdb");
      File corruptAsnFile = corruptedDatabaseFile();

      Scope configScope = mock(Scope.class);

      when(configScope.get(anyString(), anyString())).thenAnswer(inv -> inv.getArgument(1));
      when(configScope.getInt(anyString(), anyInt())).thenAnswer(inv -> inv.getArgument(1));
      when(configScope.getBoolean(anyString(), anyBoolean())).thenAnswer(inv -> inv.getArgument(1));

      when(configScope.get(
            "country-db-path",
            "/opt/keycloak/data/geoip/GeoLite2-Country.mmdb"))
            .thenReturn(validCountryFile.getAbsolutePath());

      when(configScope.get(
            "asn-db-path",
            "/opt/keycloak/data/geoip/GeoLite2-ASN.mmdb"))
            .thenReturn(corruptAsnFile.getAbsolutePath());

      RbaAuthenticatorFactory factory = new RbaAuthenticatorFactory();

      try {
         factory.init(configScope);
         setTransactionRunner(factory, task -> {
         });

         Authenticator authenticator = factory.create(mock(KeycloakSession.class));

         HttpHeaders httpHeaders = mock(HttpHeaders.class);

         when(httpHeaders.getRequestHeader("User-Agent"))
               .thenReturn(List.of("Mozilla/5.0"));

         AuthenticationFlowContext context = mock(
               AuthenticationFlowContext.class,
               RETURNS_DEEP_STUBS);

         when(context.getExecution().getId())
               .thenReturn("exec-geoip-test");

         when(context.getConnection().getRemoteAddr())
               .thenReturn(COUNTRY_TEST_IP);

         when(context.getSession()
               .getContext()
               .getHttpRequest().getHttpHeaders())
               .thenReturn(httpHeaders);

         when(context.getRealm().getId())
               .thenReturn("realm-1");

         when(context.getUser().getId())
               .thenReturn("user-123");

         EventBuilder eventBuilder = context.getEvent();

         authenticator.authenticate(context);

         InOrder inOrder = inOrder(eventBuilder, context);
         inOrder.verify(eventBuilder).error(RbaErrorCodes.RBA_SOURCE_UNAVAILABLE);
         inOrder.verify(context).forkWithErrorMessage(argThat(message -> "password".equals(message.getField())
               && "invalidUserMessage".equals(message.getMessage())));

         verify(context, never()).failure(any(AuthenticationFlowError.class));
         verify(context, never()).failure(any(AuthenticationFlowError.class), any());
         verify(context, never()).success();
      } finally {
         factory.close();
      }
   }

   private static void setTransactionRunner(
         RbaAuthenticatorFactory factory,
         TransactionRunner runner) {
      try {
         Field field = RbaAuthenticatorFactory.class.getDeclaredField("transactionRunner");
         field.setAccessible(true);
         field.set(factory, runner);
      } catch (ReflectiveOperationException e) {
         throw new AssertionError("Failed to inject transactionRunner", e);
      }
   }
}