package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;

import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.geoIp.GeoIpService;
import de.jlu.rba.model.UserAgentFeatures;
import de.jlu.rba.userAgent.DeviceTypeResolver;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;
import de.jlu.rba.userAgent.UserAgentParserAdapter;
import de.jlu.rba.userAgent.UserAgentSanitizer;
import jakarta.ws.rs.core.HttpHeaders;
import ua_parser.Parser;

class RbaAuthenticatorIntegrationTest {

   private static final String TEST_IP = "81.2.69.160";
   private static final String TEST_UA = "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0";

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

   private UserAgentAnalyzerComponent realUserAgentComponent() {
      UserAgentAnalyzer analyzer = new UserAgentAnalyzer(
            new UserAgentSanitizer(),
            new UserAgentParserAdapter(new Parser()),
            new DeviceTypeResolver());
      return new UserAgentAnalyzerComponent(analyzer, true);
   }

   private AuthenticationFlowContext mockFlowContext() {
      AuthenticationFlowContext context = mock(AuthenticationFlowContext.class, RETURNS_DEEP_STUBS);
      HttpHeaders httpHeaders = mock(HttpHeaders.class);
      when(httpHeaders.getRequestHeader("User-Agent")).thenReturn(List.of(TEST_UA));

      when(context.getConnection().getRemoteAddr()).thenReturn(TEST_IP);
      when(context.getSession().getContext().getRequestHeaders()).thenReturn(httpHeaders);
      when(context.getRealm().getId()).thenReturn("realm-1");
      when(context.getRealm().getName()).thenReturn("test-realm");
      when(context.getUser().getId()).thenReturn("user-123");
      when(context.getUser().getUsername()).thenReturn("testuser");
      return context;
   }

   @Test
   void shouldSucceedWithAllComponentsAvailable() throws Exception {
      try (GeoIpService geoIpService = openFixtures()) {
         RbaAuthenticator authenticator = new RbaAuthenticator(
               new RbaFeatureExtractor(),
               realUserAgentComponent(),
               new GeoIpComponent(geoIpService, true));

         AuthenticationFlowContext context = mockFlowContext();
         authenticator.authenticate(context);

         verify(context).success();
         verify(context, never()).failure(any());
      }
   }

   @Test
   void shouldFailClosedWhenUserAgentComponentIsUnavailable() throws Exception {
      try (GeoIpService geoIpService = openFixtures()) {
         RbaAuthenticator authenticator = new RbaAuthenticator(
               new RbaFeatureExtractor(),
               new UserAgentAnalyzerComponent(null, false),
               new GeoIpComponent(geoIpService, true));

         AuthenticationFlowContext context = mockFlowContext();
         authenticator.authenticate(context);

         verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
         verify(context, never()).success();
      }
   }

   @Test
   void shouldFailClosedWhenGeoIpComponentIsUnavailable() {
      RbaAuthenticator authenticator = new RbaAuthenticator(
            new RbaFeatureExtractor(),
            realUserAgentComponent(),
            new GeoIpComponent(null, false));

      AuthenticationFlowContext context = mockFlowContext();
      authenticator.authenticate(context);

      verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
      verify(context, never()).success();
   }

   @Test
   void realAnalyzerShouldProduceFeatures() {
      UserAgentAnalyzerComponent component = realUserAgentComponent();
      assertTrue(component.isAvailable());
      UserAgentFeatures features = component.getAnalyzer().orElseThrow().analyze(TEST_UA);
      assertNotNull(features);
   }
}