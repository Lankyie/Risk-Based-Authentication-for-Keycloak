package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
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
import org.keycloak.common.ClientConnection;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.geoIp.GeoIpService;
import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.RiskEngine;
import de.jlu.rba.model.RiskScore;
import de.jlu.rba.model.RttMeasurement;
import de.jlu.rba.model.ScoringModel;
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

      private ScoringModel scoringModel() {
            RiskEngine engine = mock(RiskEngine.class);
            ScoringModel model = mock(ScoringModel.class);

            when(model.engine()).thenReturn(engine);
            when(engine.score(any(), any()))
                        .thenReturn(mock(RiskScore.class));

            return model;
      }

      private RbaAuthenticator authenticator(
                  UserAgentAnalyzerComponent uaComponent,
                  GeoIpComponent geoIpComponent,
                  TofuMode tofuMode) {

            return authenticator(
                        uaComponent,
                        geoIpComponent,
                        tofuMode,
                        false,
                        rttMeasurementProvider(),
                        scoringModel());
      }

      private RbaAuthenticator authenticator(
                  UserAgentAnalyzerComponent uaComponent,
                  GeoIpComponent geoIpComponent,
                  TofuMode tofuMode,
                  boolean rttEnabled,
                  RttMeasurementProvider rttMeasurementProvider,
                  ScoringModel scoringModel) {

            return new RbaAuthenticator(
                        new RbaFeatureExtractor(),
                        uaComponent,
                        geoIpComponent,
                        rttMeasurementProvider,
                        rttEnabled,
                        scoringModel,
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

            AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);

            ClientConnection connection = mock(ClientConnection.class);

            KeycloakContext keycloakContext = mock(KeycloakContext.class);

            AuthenticationSessionModel authenticationSession = mock(AuthenticationSessionModel.class);

            RealmModel realm = mock(RealmModel.class);

            UserModel user = mock(UserModel.class);

            KeycloakSession session = mock(KeycloakSession.class);

            HttpHeaders httpHeaders = mock(HttpHeaders.class);

            when(connection.getRemoteAddr())
                        .thenReturn(remoteAddr);

            when(httpHeaders.getRequestHeader("User-Agent"))
                        .thenReturn(
                                    userAgent == null
                                                ? null
                                                : List.of(userAgent));

            when(keycloakContext.getRequestHeaders())
                        .thenReturn(httpHeaders);

            EntityManager em = mock(EntityManager.class);

            Query windowQuery = queryReturning(
                        statisticsAvailable
                                    ? List.<Object[]>of(
                                                new Object[] {
                                                            WINDOW_START,
                                                            WINDOW_END
                                                })
                                    : List.of());

            Query historyQuery = queryReturning(List.of());

            when(em.createNativeQuery(contains("RBA_STAT_GLOBAL")))
                        .thenReturn(windowQuery);

            when(em.createNativeQuery(contains("RBA_LOGIN_HISTORY")))
                        .thenReturn(historyQuery);

            JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);

            when(jpa.getEntityManager())
                        .thenReturn(em);

            when(session.getContext())
                        .thenReturn(keycloakContext);

            when(session.getProvider(JpaConnectionProvider.class))
                        .thenReturn(jpa);

            when(context.getSession())
                        .thenReturn(session);

            when(context.getConnection())
                        .thenReturn(connection);

            when(context.getRealm())
                        .thenReturn(realm);

            when(context.getUser())
                        .thenReturn(user);

            when(realm.getId())
                        .thenReturn(
                                    "realm-" + System.identityHashCode(context));

            when(realm.getName())
                        .thenReturn("test-realm");

            when(realm.getEventsListenersStream())
                        .thenReturn(
                                    Stream.of("rba-history-writer"));

            when(user.getId())
                        .thenReturn("user-123");

            when(user.getUsername())
                        .thenReturn("testuser");

            authSession = authenticationSession;

            when(context.getAuthenticationSession())
                        .thenReturn(authenticationSession);

            return context;
      }

      @SuppressWarnings({ "rawtypes", "unchecked" })
      private Query queryReturning(List rows) {
            Query query = mock(Query.class);

            when(query.setParameter(anyString(), any()))
                        .thenReturn(query);

            when(query.setMaxResults(anyInt()))
                        .thenReturn(query);

            when(query.setHint(anyString(), any()))
                        .thenReturn(query);

            when(query.getResultList())
                        .thenReturn(rows);

            when(query.getResultStream())
                        .thenAnswer(invocation -> rows.stream());

            return query;
      }

      @Test
      void succeedsWithAllComponentsAvailable() throws Exception {
            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void succeedsWithUnresolvableRemoteAddress()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(
                              "not-an-ip",
                              TEST_UA);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void succeedsWithMissingUserAgentHeader()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(
                              TEST_IP,
                              null);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

                  verify(context).success();
                  verify(context, never()).failure(any());
            }
      }

      @Test
      void succeedsWithHostileUserAgent()
                  throws Exception {

            String hostile = "'; DROP TABLE RBA_LOGIN_HISTORY;-- | \u0000 <script>";

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(
                              TEST_IP,
                              hostile);

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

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
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

                  verify(context).failure(
                              AuthenticationFlowError.INTERNAL_ERROR);

                  verify(context, never()).success();

                  verify(authSession, never())
                              .setUserSessionNote(
                                          anyString(),
                                          anyString());
            }
      }

      @Test
      void failsClosedWhenGeoIpComponentIsUnavailable() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        realUserAgentComponent(),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF)
                        .authenticate(context);

            verify(context).failure(
                        AuthenticationFlowError.INTERNAL_ERROR);

            verify(context, never()).success();

            verify(authSession, never())
                        .setUserSessionNote(
                                    anyString(),
                                    anyString());
      }

      @Test
      void failsClosedWhenBothComponentsAreUnavailable() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        new UserAgentAnalyzerComponent(null, false),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF)
                        .authenticate(context);

            verify(context).failure(
                        AuthenticationFlowError.INTERNAL_ERROR);

            verify(context, never()).success();

            verify(authSession, never())
                        .setUserSessionNote(
                                    anyString(),
                                    anyString());
      }

      @Test
      void doesNotAccessJpaWhenFailingClosed() {
            AuthenticationFlowContext context = mockFlowContext();

            authenticator(
                        realUserAgentComponent(),
                        new GeoIpComponent(null, null, null),
                        TofuMode.OFF)
                        .authenticate(context);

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
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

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

                  RbaAuthenticator authenticator = authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.LOG_ONLY);

                  authenticator.authenticate(context);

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
      void doesNotScoreInLogOnlyMode()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  ScoringModel scoringModel = scoringModel();

                  RiskEngine engine = scoringModel.engine();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.LOG_ONLY,
                              false,
                              rttMeasurementProvider(),
                              scoringModel)
                              .authenticate(context);

                  verify(engine, never())
                              .score(any(), any());

                  verify(context).success();
            }
      }

      @Test
      void scoresWhenStatisticsAreAvailableAndModeIsNotLogOnly()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  ScoringModel scoringModel = scoringModel();

                  RiskEngine engine = scoringModel.engine();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF,
                              false,
                              rttMeasurementProvider(),
                              scoringModel)
                              .authenticate(context);

                  verify(engine).score(any(), any());
                  verify(context).success();
            }
      }

      @Test
      void writesHistoryWithoutScoringWhenStatisticsAreEmpty()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext(
                              TEST_IP,
                              TEST_UA,
                              false);

                  ScoringModel scoringModel = scoringModel();

                  RiskEngine engine = scoringModel.engine();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF,
                              false,
                              rttMeasurementProvider(),
                              scoringModel)
                              .authenticate(context);

                  verify(context).success();

                  verify(context, never())
                              .failure(any());

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());

                  verify(authSession, never())
                              .setUserSessionNote(
                                          eq(RbaEventListenerProvider.MODE_NOTE),
                                          anyString());

                  verify(engine, never())
                              .score(any(), any());
            }
      }

      @Test
      void writesExactlyOneFeaturesNotePerLogin()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF)
                              .authenticate(context);

                  verify(authSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              anyString());
            }
      }

      @Test
      void doesNotMeasureRttWhenRttIsDisabled()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  RttMeasurementProvider rttProvider = rttMeasurementProvider();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF,
                              false,
                              rttProvider,
                              scoringModel())
                              .authenticate(context);

                  verify(rttProvider, never())
                              .measure(any(AuthenticationFlowContext.class));

                  verify(context).success();
            }
      }

      @Test
      void measuresRttExactlyOnceWhenRttIsEnabled()
                  throws Exception {

            try (GeoIpService geoIpService = openFixtures()) {
                  AuthenticationFlowContext context = mockFlowContext();

                  RttMeasurementProvider rttProvider = rttMeasurementProvider();

                  authenticator(
                              realUserAgentComponent(),
                              new GeoIpComponent(
                                          geoIpService,
                                          null,
                                          null),
                              TofuMode.OFF,
                              true,
                              rttProvider,
                              scoringModel())
                              .authenticate(context);

                  verify(rttProvider).measure(context);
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

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        unresolved.browser());

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        unresolved.os());

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        unresolved.deviceType());
      }

      @Test
      void assembleCreatesCompleteLoginContextWithRtt() {
            Instant now = Instant.parse("2026-02-15T12:34:56Z");

            LoginContext loginContext = RbaAuthenticator.assemble(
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

            assertEquals(
                        TEST_IP,
                        loginContext.features()
                                    .values()
                                    .get(FeatureKey.IP_ADDRESS));

            assertEquals(
                        TEST_UA,
                        loginContext.features()
                                    .values()
                                    .get(FeatureKey.UA_STRING));

            assertEquals(
                        "25",
                        loginContext.features()
                                    .values()
                                    .get(FeatureKey.RTT_BUCKET));

            assertEquals(
                        "42",
                        loginContext.metadata().rttRaw());
      }

      @Test
      void assembleWithoutRttDoesNotCreateRttFeature() {
            Instant now = Instant.parse("2026-02-15T12:34:56Z");

            LoginContext loginContext = RbaAuthenticator.assemble(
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
                        null);

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        loginContext.features().values().get(FeatureKey.RTT_BUCKET));

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        loginContext.metadata().rttRaw());
      }
}