package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.TestConfigScope;
import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.FeatureWeightings;
import de.jlu.rba.model.FeatureWeightingsFactory;
import de.jlu.rba.model.GlobalStats;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.RiskDecision;
import de.jlu.rba.model.RiskEngine;
import de.jlu.rba.model.RiskScore;
import de.jlu.rba.model.RiskSource;
import de.jlu.rba.model.RttMeasurement;
import de.jlu.rba.model.ScoringModel;
import de.jlu.rba.model.Thresholds;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.model.TofuPolicy;
import de.jlu.rba.model.UserAgentFeatures;
import de.jlu.rba.model.UserHistory;
import de.jlu.rba.persistence.RepositoryGlobalStats;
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

      private static final int MAX_HISTORY_ROWS = 10_000;
      private static final int TOFU_THRESHOLD = 12;
      private static final double MFA = 0.5;
      private static final double REJECT = 0.9;
      private static final String GEOIP_INTERVAL = "geoip-reload-interval-minutes";

      private AuthenticationFlowContext context;
      private AuthenticationSessionModel authenticationSession;
      private KeycloakSession session;
      private RealmModel realm;
      private UserModel user;
      private UserAgentComponentFixture userAgent;
      private GeoIpComponent geoIpComponent;
      private RttMeasurementProvider rttMeasurementProvider;
      private RiskEngine riskEngine;
      private RiskEngine tofuEngine;
      private EntityManager entityManager;

      private record UserAgentComponentFixture(UserAgentAnalyzerComponent component, UserAgentAnalyzer analyzer) {
      }

      @BeforeEach
      void setUp() throws Exception {
            context = mock(AuthenticationFlowContext.class, RETURNS_DEEP_STUBS);
            authenticationSession = mock(AuthenticationSessionModel.class);
            session = mock(KeycloakSession.class);
            realm = mock(RealmModel.class);
            user = mock(UserModel.class);
            geoIpComponent = mock(GeoIpComponent.class);
            rttMeasurementProvider = mock(RttMeasurementProvider.class);
            riskEngine = mock(RiskEngine.class);
            tofuEngine = mock(RiskEngine.class);
            entityManager = mock(EntityManager.class);

            when(context.getSession()).thenReturn(session);
            when(context.getRealm()).thenReturn(realm);
            when(context.getUser()).thenReturn(user);
            when(context.getAuthenticationSession()).thenReturn(authenticationSession);
            when(context.getConnection().getRemoteAddr()).thenReturn(REMOTE_ADDR);

            when(realm.getId()).thenReturn(REALM_ID);
            when(realm.getEventsListenersStream()).thenAnswer(invocation -> Stream.of("rba-history-writer"));
            when(user.getId()).thenReturn(USER_ID);

            UserAgentAnalyzerComponent component = mock(UserAgentAnalyzerComponent.class);
            UserAgentAnalyzer analyzer = mock(UserAgentAnalyzer.class);
            when(component.isAvailable()).thenReturn(true);
            when(component.source()).thenReturn(RiskSource.USER_AGENT_PARSER);
            when(component.getAnalyzer()).thenReturn(Optional.of(analyzer));

            UserAgentFeatures userAgentFeatures = mock(UserAgentFeatures.class);
            when(userAgentFeatures.browser()).thenReturn(BROWSER);
            when(userAgentFeatures.os()).thenReturn(OS);
            when(userAgentFeatures.deviceType()).thenReturn(DEVICE_TYPE);
            when(analyzer.analyze(USER_AGENT)).thenReturn(userAgentFeatures);
            userAgent = new UserAgentComponentFixture(component, analyzer);

            when(geoIpComponent.isAvailable()).thenReturn(true);
            when(geoIpComponent.source()).thenReturn(RiskSource.GEOIP);
            when(geoIpComponent.getCountryCode(any(InetAddress.class))).thenReturn(COUNTRY);
            when(geoIpComponent.getAsn(any(InetAddress.class))).thenReturn(ASN);

            JpaConnectionProvider jpaConnectionProvider = mock(JpaConnectionProvider.class);
            when(jpaConnectionProvider.getEntityManager()).thenReturn(entityManager);
            when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpaConnectionProvider);

            stubScore(riskEngine, 0.0);
            stubScore(tofuEngine, 0.0);
      }

      @Test
      void warmUpWritesHistoryWithoutScoring() {
            try (var ignored = warmUp()) {
                  assertDoesNotThrow(() -> authenticator().authenticate(context));
            }

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertNotScored();
            assertNoDecision();
            verify(authenticationSession, never()).setUserSessionNote(eq(RbaEventListenerProvider.MODE_NOTE), any());

            ArgumentCaptor<String> value = ArgumentCaptor.forClass(String.class);
            verify(authenticationSession).setUserSessionNote(eq(RbaEventListenerProvider.FEATURES_NOTE),
                        value.capture());
            assertNotNull(value.getValue());
            assertFalse(value.getValue().isBlank());
      }

      @Test
      void lowScoreAllowsAndMarksHistory() {
            scoreMain(0.1);
            run(history(20));

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertMode(TofuMode.OFF);
            assertDecision(RiskDecision.ALLOW);
            assertHistoryMarked();
      }

      @Test
      void scoreJustBelowMfaThresholdAllows() {
            scoreMain(Math.nextDown(MFA));
            run(history(20));
            assertDecision(RiskDecision.ALLOW);
      }

      @Test
      void scoreAtMfaThresholdRequiresMfa() {
            scoreMain(MFA);
            run(history(20));

            assertDecision(RiskDecision.MFA);
            verify(context).success();
            assertHistoryMarked();
      }

      @Test
      void scoreJustBelowRejectThresholdRequiresMfa() {
            scoreMain(Math.nextDown(REJECT));
            run(history(20));
            assertDecision(RiskDecision.MFA);
      }

      @Test
      void scoreAtRejectThresholdRejectsWithoutMarkingHistory() {
            scoreMain(REJECT);
            run(history(20));

            verify(context).failure(AuthenticationFlowError.ACCESS_DENIED);
            verify(context, never()).success();
            assertDecision(RiskDecision.REJECT);
            assertHistoryNotMarked();
            assertMode(TofuMode.OFF);
      }

      @Test
      void maximumScoreRejects() {
            scoreMain(1.0);
            run(history(20));

            verify(context).failure(AuthenticationFlowError.ACCESS_DENIED);
            verify(context, never()).success();
            assertHistoryNotMarked();
      }

      @Test
      void disabledRejectCapsMaximumScoreAtMfa() {
            scoreMain(1.0);
            try (var ignored = statistics(history(20))) {
                  authenticator(TofuMode.OFF, new Thresholds(MFA, REJECT, false), tofuThresholds(), false,
                              extractor(REMOTE_ADDR)).authenticate(context);
            }

            assertDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void engineIllegalStateFailsSemiClosedWithMfa() {
            when(riskEngine.score(any(), any(), any())).thenThrow(new IllegalStateException("inconsistent window"));
            run(history(20));

            assertDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryMarked();
      }

      @Test
      void nanScoreFailsSemiClosedWithMfa() {
            assertSemiClosedMfaFor(Double.NaN);
      }

      @Test
      void scoreAboveOneFailsSemiClosedWithMfa() {
            assertSemiClosedMfaFor(Math.nextUp(1.0));
      }

      @Test
      void negativeScoreFailsSemiClosedWithMfa() {
            assertSemiClosedMfaFor(-Double.MIN_VALUE);
      }

      @Test
      void infiniteScoreFailsSemiClosedWithMfa() {
            assertSemiClosedMfaFor(Double.POSITIVE_INFINITY);
      }

      @Test
      void unexpectedEngineExceptionPropagates() {
            when(riskEngine.score(any(), any(), any())).thenThrow(new NullPointerException("engine bug"));

            try (var ignored = statistics(history(20))) {
                  RbaAuthenticator authenticator = authenticator();
                  NullPointerException e = assertThrows(NullPointerException.class,
                              () -> authenticator.authenticate(context));
                  assertEquals("engine bug", e.getMessage());
            }

            verify(context, never()).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryNotMarked();
            assertNoDecision();
      }

      @Test
      void historyLoadFailurePropagatesWithoutScoring() {
            try (var ignored = mockConstruction(StatRepository.class, (repository, construction) -> {
                  when(repository.window(REALM_ID)).thenReturn(Optional.of(window()));
                  when(repository.loadUserHistory(REALM_ID, USER_ID))
                              .thenThrow(new IllegalStateException("database down"));
            })) {
                  RbaAuthenticator authenticator = authenticator();
                  IllegalStateException e = assertThrows(IllegalStateException.class,
                              () -> authenticator.authenticate(context));
                  assertEquals("database down", e.getMessage());
            }

            assertNotScored();
            verify(context, never()).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void constructsExactlyOneRepositoryWithMaxHistoryRows() {
            UserHistory history = history(20);
            List<List<?>> arguments = new ArrayList<>();
            try (MockedConstruction<StatRepository> construction = mockConstruction(StatRepository.class,
                        (repository, constructionContext) -> {
                              arguments.add(constructionContext.arguments());
                              when(repository.window(REALM_ID)).thenReturn(Optional.of(window()));
                              when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
                        })) {
                  authenticator().authenticate(context);
                  assertEquals(1, construction.constructed().size());
            }

            assertEquals(List.of(List.of(entityManager, MAX_HISTORY_ROWS)), arguments);
      }

      @Test
      void engineReceivesLoadedHistoryAndRealmBoundGlobalStats() {
            UserHistory history = history(20);

            try (MockedConstruction<StatRepository> construction = mockConstruction(StatRepository.class,
                        (repository, constructionContext) -> {
                              when(repository.window(REALM_ID)).thenReturn(Optional.of(window()));
                              when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
                              when(repository.numGlobal(REALM_ID)).thenReturn(42L);
                              when(repository.numUsers(REALM_ID)).thenReturn(7L);
                              when(repository.globalObservations(REALM_ID, FeatureKey.IP_ADDRESS)).thenReturn(40L);
                        })) {
                  authenticator().authenticate(context);

                  ArgumentCaptor<UserHistory> historyCaptor = ArgumentCaptor.forClass(UserHistory.class);
                  ArgumentCaptor<GlobalStats> statsCaptor = ArgumentCaptor.forClass(GlobalStats.class);
                  verify(riskEngine).score(any(LoginContext.class), historyCaptor.capture(), statsCaptor.capture());

                  assertSame(history, historyCaptor.getValue());
                  GlobalStats stats = statsCaptor.getValue();
                  assertInstanceOf(RepositoryGlobalStats.class, stats);
                  assertEquals(42L, stats.numGlobal());
                  assertEquals(7L, stats.numUsers());
                  assertEquals(40L, stats.observations(FeatureKey.IP_ADDRESS));
                  verify(construction.constructed().get(0)).numGlobal(REALM_ID);
            }
      }

      @Test
      void engineReceivesResolvedFeatures() {
            run(history(20));

            FeatureValues values = capturedContext(riskEngine).features();
            assertEquals(REMOTE_ADDR, values.getValue(FeatureKey.IP_ADDRESS));
            assertEquals(COUNTRY, values.getValue(FeatureKey.IP_COUNTRY));
            assertEquals(ASN, values.getValue(FeatureKey.IP_ASN));
            assertEquals(USER_AGENT, values.getValue(FeatureKey.UA_STRING));
            assertEquals(BROWSER, values.getValue(FeatureKey.UA_BROWSER));
            assertEquals(OS, values.getValue(FeatureKey.UA_OS));
            assertEquals(DEVICE_TYPE, values.getValue(FeatureKey.UA_DEVICE_TYPE));
            assertEquals(FeatureValues.UNRESOLVED, values.getValue(FeatureKey.RTT_BUCKET));
      }

      @Test
      void unresolvedIpSkipsGeoIpButStillScores() throws Exception {
            try (var ignored = statistics(history(20))) {
                  authenticator(TofuMode.OFF, mainThresholds(), tofuThresholds(), false,
                              extractor(FeatureValues.UNRESOLVED)).authenticate(context);
            }

            verify(geoIpComponent, never()).getCountryCode(any(InetAddress.class));
            verify(geoIpComponent, never()).getAsn(any(InetAddress.class));
            FeatureValues values = capturedContext(riskEngine).features();
            assertEquals(FeatureValues.UNRESOLVED, values.getValue(FeatureKey.IP_ADDRESS));
            assertEquals(FeatureValues.UNRESOLVED, values.getValue(FeatureKey.IP_COUNTRY));
            assertEquals(FeatureValues.UNRESOLVED, values.getValue(FeatureKey.IP_ASN));
            verify(context).success();
      }

      @Test
      void geoIpLookupExceptionFailsClosed() throws Exception {
            when(geoIpComponent.getAsn(any(InetAddress.class))).thenThrow(new GeoIp2Exception("corrupt database"));
            assertFailsClosed();
      }

      @Test
      void geoIpReadFailureFailsClosed() throws Exception {
            when(geoIpComponent.getCountryCode(any(InetAddress.class))).thenThrow(new IOException("read failed"));
            assertFailsClosed();
      }

      @Test
      void unavailableUserAgentComponentFailsClosed() {
            when(userAgent.component().isAvailable()).thenReturn(false);
            assertFailsClosed();
      }

      @Test
      void unavailableGeoIpComponentFailsClosed() {
            when(geoIpComponent.isAvailable()).thenReturn(false);
            assertFailsClosed();
      }

      @Test
      void userAgentAnalysisFailureFailsClosed() {
            when(userAgent.analyzer().analyze(USER_AGENT)).thenThrow(new IllegalStateException("parser failure"));
            assertFailsClosed();
      }

      @Test
      void enabledRttPassesBucketToEngine() {
            when(rttMeasurementProvider.measure(context)).thenReturn(new RttMeasurement(" 42 ", "25"));
            try (var ignored = statistics(history(20))) {
                  authenticator(TofuMode.OFF, mainThresholds(), tofuThresholds(), true, extractor(REMOTE_ADDR))
                              .authenticate(context);
            }
            assertEquals("25", capturedContext(riskEngine).features().getValue(FeatureKey.RTT_BUCKET));
      }

      @Test
      void enabledRttWithoutMeasurementScoresUnresolvedBucket() {
            when(rttMeasurementProvider.measure(context)).thenReturn(null);
            try (var ignored = statistics(history(20))) {
                  authenticator(TofuMode.OFF, mainThresholds(), tofuThresholds(), true, extractor(REMOTE_ADDR))
                              .authenticate(context);
            }
            assertEquals(FeatureValues.UNRESOLVED,
                        capturedContext(riskEngine).features().getValue(FeatureKey.RTT_BUCKET));
            verify(context).success();
      }

      @Test
      void disabledRttNeverMeasures() {
            run(history(20));
            verify(rttMeasurementProvider, never()).measure(any());
      }

      @Test
      void logOnlyBelowThresholdWritesHistoryWithoutScoring() {
            try (var ignored = statistics(history(5))) {
                  authenticator(TofuMode.LOG_ONLY).authenticate(context);
            }

            assertNotScored();
            assertNoDecision();
            assertMode(TofuMode.LOG_ONLY);
            assertHistoryMarked();
            verify(context).success();
      }

      @Test
      void logOnlyAtThresholdScoresWithMainModel() {
            try (var ignored = statistics(history(TOFU_THRESHOLD))) {
                  authenticator(TofuMode.LOG_ONLY).authenticate(context);
            }

            verify(riskEngine).score(any(), any(), any());
            verify(tofuEngine, never()).score(any(), any(), any());
            assertMode(TofuMode.OFF);
      }

      @Test
      void simpleTofuBelowThresholdScoresWithTofuModelAndThresholds() {
            stubScore(tofuEngine, 1.0);
            try (var ignored = statistics(history(TOFU_THRESHOLD - 1))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            verify(tofuEngine).score(any(), any(), any());
            verify(riskEngine, never()).score(any(), any(), any());
            assertMode(TofuMode.SIMPLE);
            assertDecision(RiskDecision.MFA);
            verify(context).success();
      }

      @Test
      void simpleTofuWithEmptyHistoryScoresWithTofuModel() {
            try (var ignored = statistics(history(0))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }
            verify(tofuEngine).score(any(), any(), any());
            verify(riskEngine, never()).score(any(), any(), any());
      }

      @Test
      void simpleTofuAtThresholdScoresWithMainModelAndThresholds() {
            scoreMain(1.0);
            stubScore(tofuEngine, 0.0);
            try (var ignored = statistics(history(TOFU_THRESHOLD))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            verify(riskEngine).score(any(), any(), any());
            verify(tofuEngine, never()).score(any(), any(), any());
            assertMode(TofuMode.OFF);
            assertDecision(RiskDecision.REJECT);
      }

      @Test
      void tofuWindowCountsLoadedRowsNotTotalLogins() {
            try (var ignored = statistics(history(3, 500))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }
            verify(tofuEngine).score(any(), any(), any());
            assertMode(TofuMode.SIMPLE);
      }

      @Test
      void tofuWindowEndsByLoadedRowsEvenWithSmallTotalLogins() {
            try (var ignored = statistics(history(20, 1))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }
            verify(riskEngine).score(any(), any(), any());
            assertMode(TofuMode.OFF);
      }

      @Test
      void offModeRejectsFirstLoginAtMaximumScore() {
            scoreMain(1.0);
            run(history(0));

            verify(context).failure(AuthenticationFlowError.ACCESS_DENIED);
            assertHistoryNotMarked();
            assertMode(TofuMode.OFF);
      }

      @Test
      void defaultWeightingsScoreWithoutRtt() {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);
            ScoringModel main = new ScoringModel(riskEngine, mainThresholds(), weightings);
            ScoringModel tofu = new ScoringModel(tofuEngine, tofuThresholds(), weightings);
            RbaAuthenticator authenticator = new RbaAuthenticator(extractor(REMOTE_ADDR), userAgent.component(),
                        geoIpComponent, rttMeasurementProvider, false, main,
                        new TofuPolicy(TofuMode.OFF, TOFU_THRESHOLD, tofu), MAX_HISTORY_ROWS);

            try (var ignored = statistics(history(13))) {
                  assertDoesNotThrow(() -> authenticator.authenticate(context));
            }

            verify(riskEngine).score(any(), any(), any());
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void assembleWithoutRttUsesUnresolvedRttValues() {
            LoginContext result = RbaAuthenticator.assemble(REMOTE_ADDR, USER_AGENT, BROWSER, OS, DEVICE_TYPE, COUNTRY,
                        ASN, REALM_ID, USER_ID, Instant.parse("2026-03-01T12:00:00Z"), null);

            assertEquals(FeatureValues.UNRESOLVED, result.features().getValue(FeatureKey.RTT_BUCKET));
            assertEquals(FeatureValues.UNRESOLVED, result.metadata().rttRaw());
            assertEquals(REMOTE_ADDR, result.features().getValue(FeatureKey.IP_ADDRESS));
            assertEquals(USER_AGENT, result.features().getValue(FeatureKey.UA_STRING));
            assertEquals(COUNTRY, result.features().getValue(FeatureKey.IP_COUNTRY));
            assertEquals(ASN, result.features().getValue(FeatureKey.IP_ASN));
            assertEquals(BROWSER, result.features().getValue(FeatureKey.UA_BROWSER));
            assertEquals(OS, result.features().getValue(FeatureKey.UA_OS));
            assertEquals(DEVICE_TYPE, result.features().getValue(FeatureKey.UA_DEVICE_TYPE));
      }

      @Test
      void assembleWithRttStoresRawAndBucket() {
            LoginContext result = RbaAuthenticator.assemble(REMOTE_ADDR, USER_AGENT, BROWSER, OS, DEVICE_TYPE, COUNTRY,
                        ASN, REALM_ID, USER_ID, Instant.parse("2026-03-01T12:00:00Z"),
                        new RttMeasurement(" 42 ", "25"));

            assertEquals("25", result.features().getValue(FeatureKey.RTT_BUCKET));
            assertEquals(" 42 ", result.metadata().rttRaw());
      }

      @Test
      void assembleContainsExpectedFeatures() {
            LoginContext result = RbaAuthenticator.assemble(REMOTE_ADDR, USER_AGENT, BROWSER, OS, DEVICE_TYPE, COUNTRY,
                        ASN, REALM_ID, USER_ID, Instant.parse("2026-03-01T12:00:00Z"), null);

            assertEquals(Set.of(FeatureKey.values()), result.features().values().keySet());
      }

      @Test
      void scoringModelRejectsNullEngine() {
            assertThrows(NullPointerException.class,
                        () -> new ScoringModel(null, mainThresholds(), testWeightings()));
      }

      @Test
      void scoringModelRejectsNullThresholds() {
            assertThrows(NullPointerException.class, () -> new ScoringModel(riskEngine, null, testWeightings()));
      }

      @Test
      void scoringModelRejectsNullWeightings() {
            assertThrows(NullPointerException.class, () -> new ScoringModel(riskEngine, mainThresholds(), null));
      }

      @Test
      void scoringModelExposesConfiguredValues() {
            Thresholds thresholds = mainThresholds();
            FeatureWeightings weightings = testWeightings();
            ScoringModel model = new ScoringModel(riskEngine, thresholds, weightings);

            assertSame(riskEngine, model.engine());
            assertSame(thresholds, model.thresholds());
            assertSame(weightings, model.weightings());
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

      private void assertSemiClosedMfaFor(double value) {
            scoreMain(value);
            run(history(20));

            assertDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryMarked();
      }

      private void assertFailsClosed() {
            try (var ignored = statistics(history(20))) {
                  assertDoesNotThrow(() -> authenticator().authenticate(context));
            }

            verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
            verify(context, never()).success();
            assertNotScored();
            assertNoDecision();
            verify(authenticationSession, never()).setUserSessionNote(any(String.class), any(String.class));
      }

      private void run(UserHistory history) {
            try (var ignored = statistics(history)) {
                  authenticator().authenticate(context);
            }
      }

      private void scoreMain(double value) {
            stubScore(riskEngine, value);
      }

      private void assertDecision(RiskDecision decision) {
            verify(authenticationSession).setAuthNote(RbaAuthenticator.DECISION_NOTE, decision.name());
      }

      private void assertNoDecision() {
            verify(authenticationSession, never()).setAuthNote(eq(RbaAuthenticator.DECISION_NOTE), any());
      }

      private void assertMode(TofuMode mode) {
            verify(authenticationSession).setUserSessionNote(RbaEventListenerProvider.MODE_NOTE, mode.name());
      }

      private void assertHistoryMarked() {
            verify(authenticationSession).setUserSessionNote(eq(RbaEventListenerProvider.FEATURES_NOTE),
                        any(String.class));
      }

      private void assertHistoryNotMarked() {
            verify(authenticationSession, never())
                        .setUserSessionNote(eq(RbaEventListenerProvider.FEATURES_NOTE), any(String.class));
      }

      private void assertNotScored() {
            verify(riskEngine, never()).score(any(), any(), any());
            verify(tofuEngine, never()).score(any(), any(), any());
      }

      private LoginContext capturedContext(RiskEngine engine) {
            ArgumentCaptor<LoginContext> captor = ArgumentCaptor.forClass(LoginContext.class);
            verify(engine).score(captor.capture(), any(), any());
            return captor.getValue();
      }

      private MockedConstruction<StatRepository> statistics(UserHistory history) {
            return mockConstruction(StatRepository.class, (repository, construction) -> {
                  when(repository.window(REALM_ID)).thenReturn(Optional.of(window()));
                  when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
            });
      }

      private MockedConstruction<StatRepository> warmUp() {
            return mockConstruction(StatRepository.class,
                        (repository, construction) -> when(repository.window(REALM_ID)).thenReturn(Optional.empty()));
      }

      private static StatRepository.StatWindow window() {
            return new StatRepository.StatWindow(Instant.EPOCH, Instant.parse("2026-10-01T00:00:00Z"));
      }

      private static UserHistory history(long rows) {
            return history(rows, rows);
      }

      private static UserHistory history(long loadedRows, long totalLogins) {
            UserHistory history = mock(UserHistory.class);
            when(history.loadedRows()).thenReturn(loadedRows);
            when(history.totalLogins()).thenReturn(totalLogins);
            when(history.isTruncated()).thenReturn(false);
            return history;
      }

      private static RiskScore riskScore(double value) {
            RiskScore score = mock(RiskScore.class);
            when(score.value()).thenReturn(value);
            return score;
      }

      private static Thresholds mainThresholds() {
            return new Thresholds(MFA, REJECT, true);
      }

      private static Thresholds tofuThresholds() {
            return new Thresholds(MFA, REJECT, false);
      }

      private RbaAuthenticator authenticator() {
            return authenticator(TofuMode.OFF);
      }

      private RbaAuthenticator authenticator(TofuMode mode) {
            return authenticator(mode, mainThresholds(), tofuThresholds(), false, extractor(REMOTE_ADDR));
      }

      private RbaAuthenticator authenticator(TofuMode mode, Thresholds thresholds, Thresholds tofuThresholds,
                  boolean rttEnabled, RbaFeatureExtractor extractor) {
            ScoringModel main = new ScoringModel(riskEngine, thresholds, testWeightings());
            ScoringModel tofu = new ScoringModel(tofuEngine, tofuThresholds, testWeightings());
            return new RbaAuthenticator(extractor, userAgent.component(), geoIpComponent, rttMeasurementProvider,
                        rttEnabled, main, new TofuPolicy(mode, TOFU_THRESHOLD, tofu), MAX_HISTORY_ROWS);
      }

      private RbaFeatureExtractor extractor(String normalizedIp) {
            RbaFeatureExtractor extractor = mock(RbaFeatureExtractor.class);
            when(extractor.extractUserAgent(session)).thenReturn(USER_AGENT);
            when(extractor.normalizeIpAddress(REMOTE_ADDR)).thenReturn(normalizedIp);
            return extractor;
      }

      private static FeatureWeightings testWeightings() {
            Map<FeatureKey, List<FeatureWeightings.WeightedSubfeature>> weights = new EnumMap<>(FeatureKey.class);
            for (FeatureKey key : FeatureKey.values()) {
                  weights.put(key, List.of(new FeatureWeightings.WeightedSubfeature(key, 1.0)));
            }
            return new FeatureWeightings(weights);
      }

      private static void stubScore(RiskEngine engine, double value) {
            RiskScore score = riskScore(value);
            when(engine.score(any(), any(), any())).thenReturn(score);
      }
}