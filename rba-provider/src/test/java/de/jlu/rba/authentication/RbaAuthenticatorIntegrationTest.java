package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Answers.RETURNS_DEEP_STUBS;
import static org.mockito.Answers.RETURNS_SELF;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.sessions.AuthenticationSessionModel;

import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.geoIp.GeoIpService;
import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.RttMeasurement;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.model.UserAgentFeatures;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.userAgent.DeviceTypeResolver;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;
import de.jlu.rba.userAgent.UserAgentParserAdapter;
import de.jlu.rba.userAgent.UserAgentSanitizer;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import jakarta.ws.rs.core.HttpHeaders;
import ua_parser.Parser;

class RbaAuthenticatorIntegrationTest {

      private static final String TEST_IP = "81.2.69.160";
      private static final String TEST_UA = "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0";

      private static final int MAX_HISTORY_ROWS = 10_000;
      private static final int TOFU_THRESHOLD = 12;
      private static final long WINDOW_START = Instant.parse("2026-01-01T00:00:00Z").toEpochMilli();
      private static final long WINDOW_END = Instant.parse("2026-03-01T00:00:00Z").toEpochMilli();

      @TempDir
      File tempDir;

      private AuthenticationSessionModel authSession;

      private File loadResourceToFile(String resourceName) throws IOException {
            InputStream in = getClass().getClassLoader().getResourceAsStream(resourceName);

            assertNotNull(
                        in,
                        "Test resource missing in classpath: " + resourceName);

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

      private RttMeasurementProvider rttMeasurementProvider() {
            RttMeasurementProvider provider = mock(RttMeasurementProvider.class);

            when(provider.measure(any(AuthenticationFlowContext.class)))
                        .thenReturn(new RttMeasurement("42", "25"));

            return provider;
      }

      private RbaAuthenticator authenticator(
                  UserAgentAnalyzerComponent uaComponent,
                  GeoIpComponent geoIpComponent,
                  TofuMode tofuMode) {

            return new RbaAuthenticator(
                        new RbaFeatureExtractor(),
                        uaComponent,
                        geoIpComponent,
                        rttMeasurementProvider(),
                        MAX_HISTORY_ROWS,
                        tofuMode,
                        TOFU_THRESHOLD);
      }

      private AuthenticationFlowContext mockFlowContext() {
            return mockFlowContext(TEST_IP, TEST_UA, true);
      }

      private AuthenticationFlowContext mockFlowContext(
                  String remoteAddr,
                  String userAgent) {

            return mockFlowContext(remoteAddr, userAgent, true);
      }

      private AuthenticationFlowContext mockFlowContext(
                  String remoteAddr,
                  String userAgent,
                  boolean statisticsAvailable) {

            AuthenticationFlowContext context = mock(AuthenticationFlowContext.class, RETURNS_DEEP_STUBS);

            HttpHeaders httpHeaders = mock(HttpHeaders.class);

            when(httpHeaders.getRequestHeader("User-Agent"))
                        .thenReturn(userAgent == null ? null : List.of(userAgent));

            KeycloakContext keycloakContext = mock(KeycloakContext.class);
            when(keycloakContext.getRequestHeaders()).thenReturn(httpHeaders);

            EntityManager em = mock(EntityManager.class);

            Query windowQuery = queryReturning(
                        statisticsAvailable
                                    ? List.<Object[]>of(new Object[] { WINDOW_START, WINDOW_END })
                                    : List.of());

            Query historyQuery = queryReturning(List.of());

            when(em.createNativeQuery(contains("RBA_STAT_GLOBAL")))
                        .thenReturn(windowQuery);

            when(em.createNativeQuery(contains("RBA_LOGIN_HISTORY")))
                        .thenReturn(historyQuery);

            JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);
            when(jpa.getEntityManager()).thenReturn(em);

            KeycloakSession session = mock(KeycloakSession.class);

            when(session.getContext()).thenReturn(keycloakContext);
            when(session.getProvider(JpaConnectionProvider.class))
                        .thenReturn(jpa);

            when(context.getSession()).thenReturn(session);
            when(context.getConnection().getRemoteAddr()).thenReturn(remoteAddr);

            when(context.getRealm().getId())
                        .thenReturn("realm-" + System.identityHashCode(context));

            when(context.getRealm().getName()).thenReturn("test-realm");

            when(context.getRealm().getEventsListenersStream())
                        .thenReturn(Stream.of("rba-history-writer"));

            when(context.getUser().getId()).thenReturn("user-123");
            when(context.getUser().getUsername()).thenReturn("testuser");

            authSession = mock(AuthenticationSessionModel.class);
            when(context.getAuthenticationSession()).thenReturn(authSession);

            return context;
      }

      @SuppressWarnings({ "rawtypes", "unchecked" })
      private Query queryReturning(List rows) {
            Query query = mock(Query.class, RETURNS_SELF);
            when(query.getResultList()).thenReturn(rows);
            return query;
      }

      @Test
      void succeedsWithAllComponentsAvailable() throws Exception {
            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void succeedsWithUnresolvableRemoteAddress() throws Exception {
            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext("not-an-ip", TEST_UA);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void succeedsWithMissingUserAgentHeader() throws Exception {
            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(TEST_IP, null);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void succeedsWithHostileUserAgent() throws Exception {
            String hostile = "'; DROP TABLE RBA_LOGIN_HISTORY;-- | \u0000 <script>";

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(TEST_IP, hostile);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(context).success();

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());
            }
      }

      @Test
      void failsClosedWhenUserAgentComponentIsUnavailable()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              new UserAgentAnalyzerComponent(null, false),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(context).failure(
                              AuthenticationFlowError.INTERNAL_ERROR);

                  verify(context, never()).success();
            }
      }

      @Test
      void failsClosedWhenGeoIpComponentIsUnavailable() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        realUserAgentComponent(),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF).authenticate(context);

            verify(context).failure(
                        AuthenticationFlowError.INTERNAL_ERROR);

            verify(context, never()).success();
      }

      @Test
      void failsClosedWhenBothComponentsAreUnavailable() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        new UserAgentAnalyzerComponent(null, false),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF).authenticate(context);

            verify(context).failure(
                        AuthenticationFlowError.INTERNAL_ERROR);

            verify(context, never()).success();
      }

      @Test
      void writesNoNoteWhenFailingClosed() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        realUserAgentComponent(),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF).authenticate(context);

            verify(authSession, never())
                        .setUserSessionNote(anyString(), anyString());
      }

      @Test
      void doesNotAccessJpaWhenFailingClosed() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        realUserAgentComponent(),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF).authenticate(context);

            verify(context.getSession(), never())
                        .getProvider(JpaConnectionProvider.class);
      }

      @Test
      void marksFeaturesAndModeWhenStatisticsAreAvailable()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());

                  verify(authSession).setUserSessionNote(
                              RbaEventListenerProvider.MODE_NOTE,
                              TofuMode.OFF.name());

                  verify(context).success();
            }
      }

      @Test
      void marksLogOnlyModeWhenStatisticsAreAvailable()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.LOG_ONLY).authenticate(context);

                  verify(authSession).setUserSessionNote(
                              RbaEventListenerProvider.MODE_NOTE,
                              TofuMode.LOG_ONLY.name());

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());

                  verify(context).success();
            }
      }

      @Test
      void writesExactlyOneFeaturesNotePerLogin()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());
            }
      }

      @Test
      void writesHistoryWithoutScoringWhenStatisticsAreEmpty()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(TEST_IP, TEST_UA, false);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.LOG_ONLY).authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());

                  verify(authSession, never()).setUserSessionNote(
                              eq(RbaEventListenerProvider.MODE_NOTE),
                              anyString());
            }
      }

      @Test
      void succeedsWhenStatisticsAreAvailable()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(TEST_IP, TEST_UA, true);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(geoIpService, null, null),
                              TofuMode.OFF).authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void realAnalyzerProducesFeatures() {
            UserAgentAnalyzerComponent component = realUserAgentComponent();

            assertTrue(component.isAvailable());

            assertNotNull(
                        component.getAnalyzer()
                                    .orElseThrow()
                                    .analyze(TEST_UA));
      }

      @Test
      void unresolvedUserAgentFeaturesContainSentinels() {
            UserAgentFeatures unresolved = UserAgentFeatures.unresolved();

            assertNotNull(unresolved);

            assertTrue(
                        FeatureValues.UNRESOLVED.equals(
                                    unresolved.browser()));

            assertTrue(
                        FeatureValues.UNRESOLVED.equals(
                                    unresolved.os()));

            assertTrue(
                        FeatureValues.UNRESOLVED.equals(
                                    unresolved.deviceType()));
      }

      @Test
      void assembleCreatesCompleteLoginContext() {
            Instant now = Instant.parse("2026-02-15T12:34:56Z");

            var loginContext = RbaAuthenticator.assemble(
                        TEST_IP,
                        TEST_UA,
                        "Firefox",
                        "Linux",
                        "DESKTOP",
                        "DE",
                        "AS680",
                        "realm-1",
                        "user-123",
                        now,
                        new RttMeasurement("42", "25"));

            assertNotNull(loginContext);
            assertNotNull(loginContext.features());
            assertNotNull(loginContext.metadata());

            assertTrue(
                        TEST_IP.equals(
                                    loginContext.features()
                                                .values()
                                                .get(FeatureKey.IP_ADDRESS)));

            assertTrue(
                        TEST_UA.equals(
                                    loginContext.features()
                                                .values()
                                                .get(FeatureKey.UA_STRING)));

            assertEquals(
                        "25",
                        loginContext.features()
                                    .values()
                                    .get(FeatureKey.RTT_BUCKET));

            assertEquals(
                        "42",
                        loginContext.metadata().rttRaw());
      }
}