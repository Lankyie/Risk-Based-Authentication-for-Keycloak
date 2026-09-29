package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.net.InetAddress;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.FeatureWeightings;
import de.jlu.rba.model.FeatureWeightingsFactory;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.RiskEngine;
import de.jlu.rba.model.RiskScore;
import de.jlu.rba.model.RiskSource;
import de.jlu.rba.model.ScoringModel;
import de.jlu.rba.model.Thresholds;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.model.UserAgentFeatures;
import de.jlu.rba.model.UserHistory;
import de.jlu.rba.persistence.StatRepository;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.userAgent.UserAgentAnalyzer;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;
import jakarta.persistence.EntityManager;

class RbaAuthenticatorIntegrationTest {

      private static final String REALM_ID = "realm-1";
      private static final String USER_ID = "user-1";
      private static final String REMOTE_ADDR = "81.2.69.160";
      private static final String USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0";

      private static final String COUNTRY = "DE";
      private static final String ASN = "AS680";
      private static final String BROWSER = "Firefox";
      private static final String OS = "Linux";
      private static final String DEVICE_TYPE = "Desktop";

      private AuthenticationFlowContext context;
      private AuthenticationSessionModel authenticationSession;
      private KeycloakSession session;
      private RealmModel realm;
      private UserModel user;
      private UserAgentAnalyzerComponent userAgentComponent;
      private GeoIpComponent geoIpComponent;
      private RttMeasurementProvider rttMeasurementProvider;
      private RiskEngine riskEngine;
      private EntityManager entityManager;

      @BeforeEach
      void setUp() {
            context = mock(AuthenticationFlowContext.class, RETURNS_DEEP_STUBS);
            authenticationSession = mock(AuthenticationSessionModel.class);
            session = mock(KeycloakSession.class);
            realm = mock(RealmModel.class);
            user = mock(UserModel.class);
            userAgentComponent = mock(UserAgentAnalyzerComponent.class);
            geoIpComponent = mock(GeoIpComponent.class);
            rttMeasurementProvider = mock(RttMeasurementProvider.class);
            riskEngine = mock(RiskEngine.class);
            entityManager = mock(EntityManager.class);

            when(context.getSession()).thenReturn(session);
            when(context.getRealm()).thenReturn(realm);
            when(context.getUser()).thenReturn(user);
            when(context.getAuthenticationSession()).thenReturn(authenticationSession);
            when(context.getConnection().getRemoteAddr()).thenReturn(REMOTE_ADDR);

            when(realm.getId()).thenReturn(REALM_ID);
            when(realm.getEventsListenersStream())
                        .thenReturn(java.util.stream.Stream.of("rba-history-writer"));

            when(user.getId()).thenReturn(USER_ID);

            when(userAgentComponent.isAvailable()).thenReturn(true);
            when(userAgentComponent.source())
                        .thenReturn(RiskSource.USER_AGENT_PARSER);

            UserAgentAnalyzer analyzer = mock(UserAgentAnalyzer.class);

            when(userAgentComponent.getAnalyzer())
                        .thenReturn(Optional.of(analyzer));

            UserAgentFeatures userAgentFeatures = mock(UserAgentFeatures.class);

            when(userAgentFeatures.browser()).thenReturn(BROWSER);
            when(userAgentFeatures.os()).thenReturn(OS);
            when(userAgentFeatures.deviceType()).thenReturn(DEVICE_TYPE);

            when(analyzer.analyze(USER_AGENT))
                        .thenReturn(userAgentFeatures);

            when(geoIpComponent.isAvailable()).thenReturn(true);
            when(geoIpComponent.source()).thenReturn(RiskSource.GEOIP);

            configureGeoIp();

            org.keycloak.connections.jpa.JpaConnectionProvider jpaConnectionProvider = mockJpaConnectionProvider();

            when(session.getProvider(
                        org.keycloak.connections.jpa.JpaConnectionProvider.class))
                        .thenReturn(jpaConnectionProvider);

            when(riskEngine.score(any(LoginContext.class), any(UserHistory.class)))
                        .thenReturn(mock(RiskScore.class));
      }

      @Test
      void authenticateSucceedsWithoutStatistics() {
            ScoringModel scoringModel = scoringModel();

            try (var ignored = mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.window(REALM_ID))
                                          .thenReturn(Optional.empty());
                        })) {

                  RbaAuthenticator authenticator = authenticator(scoringModel);

                  assertDoesNotThrow(() -> authenticator.authenticate(context));

                  verify(context).success();
                  verify(context, never()).failure(any(AuthenticationFlowError.class));
                  verify(riskEngine, never())
                              .score(any(LoginContext.class), any(UserHistory.class));

                  ArgumentCaptor<String> keyCaptor = ArgumentCaptor.forClass(String.class);

                  ArgumentCaptor<String> valueCaptor = ArgumentCaptor.forClass(String.class);

                  verify(authenticationSession)
                              .setUserSessionNote(keyCaptor.capture(), valueCaptor.capture());

                  assertEquals(
                              RbaEventListenerProvider.FEATURES_NOTE,
                              keyCaptor.getValue());

                  assertNotNull(valueCaptor.getValue());
                  assertTrue(valueCaptor.getValue().isBlank() == false);
            }
      }

      @Test
      void authenticateScoresExistingUserHistory() {
            ScoringModel scoringModel = scoringModel();

            UserHistory history = mock(UserHistory.class);

            when(history.totalLogins()).thenReturn(20L);
            when(history.isTruncated()).thenReturn(false);

            try (var ignored = mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.window(REALM_ID))
                                          .thenReturn(Optional.of(mock()));
                              when(repository.loadUserHistory(REALM_ID, USER_ID))
                                          .thenReturn(history);
                        })) {

                  RbaAuthenticator authenticator = authenticator(scoringModel);

                  assertDoesNotThrow(() -> authenticator.authenticate(context));

                  verify(riskEngine)
                              .score(any(LoginContext.class), any(UserHistory.class));

                  verify(context).success();

                  verify(context, never())
                              .failure(any(AuthenticationFlowError.class));

                  verify(authenticationSession).setUserSessionNote(
                              RbaEventListenerProvider.MODE_NOTE,
                              TofuMode.OFF.name());

                  verify(authenticationSession).setUserSessionNote(
                              eq(RbaEventListenerProvider.FEATURES_NOTE),
                              any(String.class));
            }
      }

      @Test
      void authenticateUsesLogOnlyBelowTofuThreshold() {
            ScoringModel scoringModel = scoringModel();

            UserHistory history = mock(UserHistory.class);

            when(history.totalLogins()).thenReturn(5L);
            when(history.isTruncated()).thenReturn(false);

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        newFeatureExtractor(),
                        userAgentComponent,
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        scoringModel,
                        10_000,
                        TofuMode.LOG_ONLY,
                        12);

            try (var ignored = mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.window(REALM_ID))
                                          .thenReturn(Optional.of(mock()));
                              when(repository.loadUserHistory(REALM_ID, USER_ID))
                                          .thenReturn(history);
                        })) {

                  assertDoesNotThrow(() -> authenticator.authenticate(context));

                  verify(riskEngine, never())
                              .score(any(LoginContext.class), any(UserHistory.class));

                  verify(context).success();

                  verify(authenticationSession).setUserSessionNote(
                              RbaEventListenerProvider.MODE_NOTE,
                              TofuMode.LOG_ONLY.name());

                  verify(authenticationSession).setUserSessionNote(
                              org.mockito.ArgumentMatchers.eq(
                                          RbaEventListenerProvider.FEATURES_NOTE),
                              any(String.class));
            }
      }

      @Test
      void authenticateDisablesTofuAfterThreshold() {
            ScoringModel scoringModel = scoringModel();

            UserHistory history = mock(UserHistory.class);

            when(history.totalLogins()).thenReturn(12L);
            when(history.isTruncated()).thenReturn(false);

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        newFeatureExtractor(),
                        userAgentComponent,
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        scoringModel,
                        10_000,
                        TofuMode.LOG_ONLY,
                        12);

            try (var ignored = mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.window(REALM_ID))
                                          .thenReturn(Optional.of(mock()));
                              when(repository.loadUserHistory(REALM_ID, USER_ID))
                                          .thenReturn(history);
                        })) {

                  assertDoesNotThrow(() -> authenticator.authenticate(context));

                  verify(riskEngine)
                              .score(any(LoginContext.class), any(UserHistory.class));

                  verify(authenticationSession).setUserSessionNote(
                              RbaEventListenerProvider.MODE_NOTE,
                              TofuMode.OFF.name());

                  verify(context).success();
            }
      }

      @Test
      void authenticateFailsClosedWhenUserAgentComponentIsUnavailable() {
            when(userAgentComponent.isAvailable()).thenReturn(false);

            RbaAuthenticator authenticator = authenticator(scoringModel());

            assertDoesNotThrow(() -> authenticator.authenticate(context));

            verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
            verify(context, never()).success();
            verify(riskEngine, never())
                        .score(any(LoginContext.class), any(UserHistory.class));

            verify(authenticationSession, never())
                        .setUserSessionNote(any(String.class), any(String.class));
      }

      @Test
      void authenticateFailsClosedWhenGeoIpComponentIsUnavailable() {
            when(geoIpComponent.isAvailable()).thenReturn(false);

            RbaAuthenticator authenticator = authenticator(scoringModel());

            assertDoesNotThrow(() -> authenticator.authenticate(context));

            verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
            verify(context, never()).success();
            verify(riskEngine, never())
                        .score(any(LoginContext.class), any(UserHistory.class));

            verify(authenticationSession, never())
                        .setUserSessionNote(any(String.class), any(String.class));
      }

      @Test
      void authenticateFailsClosedWhenUserAgentAnalysisFails() {
            UserAgentAnalyzer analyzer = mock(UserAgentAnalyzer.class);

            when(userAgentComponent.isAvailable()).thenReturn(true);
            when(userAgentComponent.getAnalyzer())
                        .thenReturn(Optional.of(analyzer));

            when(analyzer.analyze(USER_AGENT))
                        .thenThrow(new IllegalStateException("parser failure"));

            RbaAuthenticator authenticator = authenticator(scoringModel());

            assertDoesNotThrow(() -> authenticator.authenticate(context));

            verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
            verify(context, never()).success();
            verify(riskEngine, never())
                        .score(any(LoginContext.class), any(UserHistory.class));

            verify(authenticationSession, never())
                        .setUserSessionNote(any(String.class), any(String.class));
      }

      @Test
      void assembleWithoutRttUsesUnresolvedRttValues() {
            Instant now = Instant.parse("2026-03-01T12:00:00Z");

            LoginContext result = RbaAuthenticator.assemble(
                        REMOTE_ADDR,
                        USER_AGENT,
                        BROWSER,
                        OS,
                        DEVICE_TYPE,
                        COUNTRY,
                        ASN,
                        REALM_ID,
                        USER_ID,
                        now,
                        null);

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        result.features().getValue(FeatureKey.RTT_BUCKET));

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        result.metadata().rttRaw());

            assertEquals(
                        REMOTE_ADDR,
                        result.features().getValue(FeatureKey.IP_ADDRESS));

            assertEquals(
                        USER_AGENT,
                        result.features().getValue(FeatureKey.UA_STRING));

            assertEquals(
                        COUNTRY,
                        result.features().getValue(FeatureKey.IP_COUNTRY));

            assertEquals(
                        ASN,
                        result.features().getValue(FeatureKey.IP_ASN));

            assertEquals(
                        BROWSER,
                        result.features().getValue(FeatureKey.UA_BROWSER));

            assertEquals(
                        OS,
                        result.features().getValue(FeatureKey.UA_OS));

            assertEquals(
                        DEVICE_TYPE,
                        result.features().getValue(FeatureKey.UA_DEVICE_TYPE));
      }

      @Test
      void assembleWithRttStoresRawAndBucket() {
            Instant now = Instant.parse("2026-03-01T12:00:00Z");

            de.jlu.rba.model.RttMeasurement measurement = new de.jlu.rba.model.RttMeasurement(" 42 ", "25");

            LoginContext result = RbaAuthenticator.assemble(
                        REMOTE_ADDR,
                        USER_AGENT,
                        BROWSER,
                        OS,
                        DEVICE_TYPE,
                        COUNTRY,
                        ASN,
                        REALM_ID,
                        USER_ID,
                        now,
                        measurement);

            assertEquals(
                        "25",
                        result.features().getValue(FeatureKey.RTT_BUCKET));

            assertEquals(
                        " 42 ",
                        result.metadata().rttRaw());
      }

      @Test
      void assembleContainsExpectedFeatures() {
            LoginContext result = RbaAuthenticator.assemble(
                        REMOTE_ADDR,
                        USER_AGENT,
                        BROWSER,
                        OS,
                        DEVICE_TYPE,
                        COUNTRY,
                        ASN,
                        REALM_ID,
                        USER_ID,
                        Instant.parse("2026-03-01T12:00:00Z"),
                        null);

            assertEquals(
                        Set.of(
                                    FeatureKey.IP_COUNTRY,
                                    FeatureKey.IP_ASN,
                                    FeatureKey.UA_BROWSER,
                                    FeatureKey.UA_DEVICE_TYPE,
                                    FeatureKey.UA_OS,
                                    FeatureKey.IP_ADDRESS,
                                    FeatureKey.UA_STRING,
                                    FeatureKey.RTT_BUCKET),
                        result.features().values().keySet());
      }

      @Test
      void scoringModelRejectsNullEngine() {
            assertThrows(
                        NullPointerException.class,
                        () -> new ScoringModel(
                                    null,
                                    new Thresholds(0.5, 0.9, true),
                                    testWeightings()));
      }

      @Test
      void scoringModelRejectsNullThresholds() {
            assertThrows(
                        NullPointerException.class,
                        () -> new ScoringModel(
                                    riskEngine,
                                    null,
                                    testWeightings()));
      }

      @Test
      void scoringModelRejectsNullWeightings() {
            assertThrows(
                        NullPointerException.class,
                        () -> new ScoringModel(
                                    riskEngine,
                                    new Thresholds(0.5, 0.9, true),
                                    null));
      }

      @Test
      void scoringModelExposesConfiguredValues() {
            Thresholds thresholds = new Thresholds(0.5, 0.9, true);
            FeatureWeightings weightings = testWeightings();

            ScoringModel model = new ScoringModel(riskEngine, thresholds, weightings);

            assertEquals(riskEngine, model.engine());
            assertEquals(thresholds, model.thresholds());
            assertEquals(weightings, model.weightings());
      }

      @Test
      void authenticateSucceedsWithDefaultWeightingsWhenRttIsDisabled() {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            RiskEngine riskEngine = mock(RiskEngine.class);
            ScoringModel scoringModel = new ScoringModel(
                        riskEngine,
                        new Thresholds(0.5, 0.9, true),
                        weightings);

            UserHistory history = mock(UserHistory.class);
            when(history.totalLogins()).thenReturn(13L);
            when(history.isTruncated()).thenReturn(false);

            RiskScore riskScore = mock(RiskScore.class);
            when(riskEngine.score(any(LoginContext.class), eq(history)))
                        .thenReturn(riskScore);

            try (MockedConstruction<StatRepository> ignored = mockConstruction(StatRepository.class,
                        (repository, constructionContext) -> {
                              when(repository.window(REALM_ID)).thenReturn(Optional.of(mock()));
                              when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
                        })) {

                  RbaAuthenticator authenticator = authenticator(scoringModel);

                  assertDoesNotThrow(() -> authenticator.authenticate(context));

                  verify(riskEngine).score(
                              any(LoginContext.class),
                              eq(history));
                  verify(context, never()).failure(any(AuthenticationFlowError.class));
            }
      }

      private RbaFeatureExtractor newFeatureExtractor() {
            RbaFeatureExtractor extractor = mock(RbaFeatureExtractor.class);

            when(extractor.extractUserAgent(session))
                        .thenReturn(USER_AGENT);

            when(extractor.normalizeIpAddress(REMOTE_ADDR))
                        .thenReturn(REMOTE_ADDR);

            return extractor;
      }

      private void configureGeoIp() {
            try {
                  when(geoIpComponent.getCountryCode(any(InetAddress.class)))
                              .thenReturn(COUNTRY);

                  when(geoIpComponent.getAsn(any(InetAddress.class)))
                              .thenReturn(ASN);
            } catch (IOException | GeoIp2Exception e) {
                  throw new AssertionError("Failed to configure GeoIP mock", e);
            }
      }

      private org.keycloak.connections.jpa.JpaConnectionProvider mockJpaConnectionProvider() {

            org.keycloak.connections.jpa.JpaConnectionProvider provider = mock(
                        org.keycloak.connections.jpa.JpaConnectionProvider.class);

            when(provider.getEntityManager())
                        .thenReturn(entityManager);

            return provider;
      }

      private ScoringModel scoringModel() {
            return new ScoringModel(
                        riskEngine,
                        new Thresholds(0.5, 0.9, true),
                        testWeightings());
      }

      private FeatureWeightings testWeightings() {
            Map<FeatureKey, List<FeatureWeightings.WeightedSubfeature>> weights = new EnumMap<>(FeatureKey.class);

            weights.put(
                        FeatureKey.IP_COUNTRY,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.IP_COUNTRY, 1.0)));

            weights.put(
                        FeatureKey.IP_ASN,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.IP_ASN, 1.0)));

            weights.put(
                        FeatureKey.UA_BROWSER,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.UA_BROWSER, 1.0)));

            weights.put(
                        FeatureKey.UA_DEVICE_TYPE,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.UA_DEVICE_TYPE, 1.0)));

            weights.put(
                        FeatureKey.UA_OS,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.UA_OS, 1.0)));

            weights.put(
                        FeatureKey.IP_ADDRESS,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.IP_ADDRESS, 1.0)));

            weights.put(
                        FeatureKey.UA_STRING,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.UA_STRING, 1.0)));

            weights.put(
                        FeatureKey.RTT_BUCKET,
                        List.of(new FeatureWeightings.WeightedSubfeature(
                                    FeatureKey.RTT_BUCKET, 1.0)));

            return new FeatureWeightings(weights);
      }

      private RbaAuthenticator authenticator(ScoringModel scoringModel) {
            return new RbaAuthenticator(
                        newFeatureExtractor(),
                        userAgentComponent,
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        scoringModel,
                        10_000,
                        TofuMode.OFF,
                        12);
      }

}