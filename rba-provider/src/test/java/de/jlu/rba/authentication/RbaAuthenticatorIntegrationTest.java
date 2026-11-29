package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.MockedConstruction;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoip.GeoIpComponent;
import de.jlu.rba.model.decision.RbaOutcome;
import de.jlu.rba.model.decision.RiskDecision;
import de.jlu.rba.model.decision.Thresholds;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.model.engine.ExtendRiskEngine;
import de.jlu.rba.model.engine.FeatureWeightings;
import de.jlu.rba.model.engine.FeatureWeightingsFactory;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.RiskScore;
import de.jlu.rba.model.engine.ScoringModel;
import de.jlu.rba.model.engine.SimpleRiskEngine;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.feature.RttMeasurement;
import de.jlu.rba.model.feature.RttReason;
import de.jlu.rba.model.feature.UserAgentFeatures;
import de.jlu.rba.model.source.RiskSource;
import de.jlu.rba.model.source.ScoringGate;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;
import de.jlu.rba.persistence.RepositoryGlobalStats;
import de.jlu.rba.persistence.StatRepository;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.useragent.UserAgentAnalyzer;
import de.jlu.rba.useragent.UserAgentAnalyzerComponent;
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
      private EventBuilder event;

      private record UserAgentComponentFixture(
                  UserAgentAnalyzerComponent component,
                  UserAgentAnalyzer analyzer) {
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

            event = mock(EventBuilder.class);
            when(event.detail(anyString(), anyString())).thenReturn(event);
            when(context.getEvent()).thenReturn(event);

            when(context.getSession()).thenReturn(session);
            when(context.getRealm()).thenReturn(realm);
            when(context.getUser()).thenReturn(user);
            when(context.getAuthenticationSession()).thenReturn(authenticationSession);
            when(context.getConnection().getRemoteAddr()).thenReturn(REMOTE_ADDR);

            when(realm.getId()).thenReturn(REALM_ID);
            when(realm.getEventsListenersStream())
                        .thenAnswer(invocation -> Stream.of("rba-history-writer"));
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
      void lowScoreAllowsAndMarksHistory() {
            scoreMain(0.1);
            run(history(20));

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertNoTofuMode();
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
            assertNoTofuMode();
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
                  authenticator(
                              TofuMode.LOG_AND_ALLOW,
                              new Thresholds(MFA, REJECT, false),
                              tofuThresholds(),
                              false,
                              extractor(REMOTE_ADDR))
                              .authenticate(context);
            }

            assertDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void engineIllegalStateFailsSemiClosedWithMfa() {
            when(riskEngine.score(any(), any(), any()))
                        .thenThrow(new IllegalStateException("inconsistent window"));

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
            when(riskEngine.score(any(), any(), any()))
                        .thenThrow(new NullPointerException("engine bug"));

            try (var ignored = statistics(history(20))) {
                  RbaAuthenticator authenticator = authenticator();

                  NullPointerException exception = assertThrows(
                              NullPointerException.class,
                              () -> authenticator.authenticate(context));

                  assertEquals("engine bug", exception.getMessage());
            }

            verify(context, never()).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryNotMarked();
            assertNoDecision();
      }

      @Test
      void historyLoadFailurePropagatesWithoutScoring() {
            try (var ignored = mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.loadUserHistory(REALM_ID, USER_ID))
                                          .thenThrow(new IllegalStateException("database down"));
                        })) {

                  RbaAuthenticator authenticator = authenticator();

                  IllegalStateException exception = assertThrows(
                              IllegalStateException.class,
                              () -> authenticator.authenticate(context));

                  assertEquals("database down", exception.getMessage());
            }

            assertNotScored();
            verify(context, never()).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void constructsExactlyOneRepositoryWithMaxHistoryRows() {
            UserHistory history = history(20);
            List<List<?>> arguments = new ArrayList<>();

            try (MockedConstruction<StatRepository> construction = mockConstruction(
                        StatRepository.class,
                        (repository, constructionContext) -> {
                              arguments.add(constructionContext.arguments());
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

            try (MockedConstruction<StatRepository> construction = mockConstruction(
                        StatRepository.class,
                        (repository, constructionContext) -> {
                              when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
                              when(repository.numGlobal(REALM_ID)).thenReturn(42L);
                              when(repository.numUsers(REALM_ID)).thenReturn(7L);
                              when(repository.globalObservations(REALM_ID, FeatureKey.IP_ADDRESS))
                                          .thenReturn(40L);
                        })) {

                  authenticator().authenticate(context);

                  ArgumentCaptor<UserHistory> historyCaptor = ArgumentCaptor.forClass(UserHistory.class);
                  ArgumentCaptor<GlobalStats> statsCaptor = ArgumentCaptor.forClass(GlobalStats.class);

                  verify(riskEngine).score(
                              any(LoginContext.class),
                              historyCaptor.capture(),
                              statsCaptor.capture());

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
                  authenticator(
                              TofuMode.LOG_AND_ALLOW,
                              mainThresholds(),
                              tofuThresholds(),
                              false,
                              extractor(FeatureValues.UNRESOLVED))
                              .authenticate(context);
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
            when(geoIpComponent.getAsn(any(InetAddress.class)))
                        .thenThrow(new GeoIp2Exception("corrupt database"));

            assertFailsClosed();
      }

      @Test
      void geoIpReadFailureFailsClosed() throws Exception {
            when(geoIpComponent.getCountryCode(any(InetAddress.class)))
                        .thenThrow(new IOException("read failed"));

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
            when(userAgent.analyzer().analyze(USER_AGENT))
                        .thenThrow(new IllegalStateException("parser failure"));

            assertFailsClosed();
      }

      @Test
      void enabledRttPassesBucketToEngine() {
            when(rttMeasurementProvider.measure(eq(context), eq(REMOTE_ADDR), any(ScoringGate.class)))
                        .thenReturn(RttMeasurement.measured(42));

            try (var ignored = statistics(history(20))) {
                  authenticator(
                              TofuMode.LOG_AND_ALLOW,
                              mainThresholds(),
                              tofuThresholds(),
                              true,
                              extractor(REMOTE_ADDR))
                              .authenticate(context);
            }

            assertEquals("25", capturedContext(riskEngine)
                        .features()
                        .getValue(FeatureKey.RTT_BUCKET));
      }

      @Test
      void disabledRttNeverMeasures() {
            run(history(20));

            verify(rttMeasurementProvider, never()).measure(any(), any(), any());
      }

      @Test
      void allowTofuWritesHistoryWithoutScoring() {
            try (var ignored = statistics(history(5))) {
                  authenticator(TofuMode.LOG_AND_ALLOW).authenticate(context);
            }

            assertNotScored();
            assertTofuMode(TofuMode.LOG_AND_ALLOW);
            assertOutcome(RbaOutcome.TOFU);
            assertDecision(RiskDecision.ALLOW);
            assertEventDecision(RiskDecision.ALLOW);
            assertHistoryMarked();

            verify(context).success();
      }

      @Test
      void allowTofuAtThresholdScoresWithMainModel() {
            try (var ignored = statistics(history(TOFU_THRESHOLD))) {
                  authenticator(TofuMode.LOG_AND_ALLOW).authenticate(context);
            }

            verify(riskEngine).score(any(), any(), any());
            verify(tofuEngine, never()).score(any(), any(), any());

            assertNoTofuMode();
            assertOutcome(RbaOutcome.SCORED);
      }

      @Test
      void requireMfaTofuDemandsMfaWithoutScoring() {
            try (var ignored = statistics(history(0))) {
                  authenticator(TofuMode.REQUIRE_MFA).authenticate(context);
            }

            assertNotScored();
            assertTofuMode(TofuMode.REQUIRE_MFA);
            assertOutcome(RbaOutcome.TOFU);
            assertDecision(RiskDecision.MFA);
            assertEventDecision(RiskDecision.MFA);
            assertHistoryMarked();

            verify(context).success();
      }

      @Test
      void simpleTofuBelowThresholdScoresWithTofuModelAndThresholds() {
            stubScore(tofuEngine, 1.0);

            try (var ignored = statistics(history(TOFU_THRESHOLD - 1))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            verify(tofuEngine).score(any(), any(), any());
            verify(riskEngine, never()).score(any(), any(), any());

            assertTofuMode(TofuMode.SIMPLE);
            assertOutcome(RbaOutcome.TOFU);
            assertDecision(RiskDecision.MFA);
            assertEventDecision(RiskDecision.MFA);

            verify(context).success();
      }

      @Test
      void simpleTofuWithEmptyHistoryRequiresMfaWithoutScoring() {
            try (var ignored = statistics(history(0))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            assertNotScored();
            assertTofuMode(TofuMode.REQUIRE_MFA);
            assertOutcome(RbaOutcome.TOFU);
            assertDecision(RiskDecision.MFA);

            verify(context).success();
      }

      @Test
      void simpleTofuWithDefaultTofuThresholdsDoesNotRejectNewUser() {
            stubScore(tofuEngine, 1.0);

            try (var ignored = statistics(history(0))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            assertNotScored();
            assertDecision(RiskDecision.MFA);

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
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

            assertNoTofuMode();
            assertDecision(RiskDecision.REJECT);
      }

      @Test
      void tofuWindowCountsLoadedRowsNotTotalLogins() {
            try (var ignored = statistics(history(3, 500))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            verify(tofuEngine).score(any(), any(), any());
            assertTofuMode(TofuMode.SIMPLE);
      }

      @Test
      void tofuWindowEndsByLoadedRowsEvenWithSmallTotalLogins() {
            try (var ignored = statistics(history(20, 1))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            verify(riskEngine).score(any(), any(), any());
            assertNoTofuMode();
      }

      @Test
      void defaultModeRequiresMfaForFirstLogin() {
            run(history(0));

            assertNotScored();
            assertTofuMode(TofuMode.REQUIRE_MFA);
            assertOutcome(RbaOutcome.TOFU);
            assertDecision(RiskDecision.MFA);
            assertEventDecision(RiskDecision.MFA);
            assertHistoryMarked();

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @ParameterizedTest
      @EnumSource(TofuMode.class)
      void newUserNeverReachesAnyEngineInAnyMode(TofuMode mode) {
            RiskEngine main = mock(RiskEngine.class);
            RiskEngine simple = mock(RiskEngine.class);

            ScoringModel mainModel = new ScoringModel(main, mainThresholds());
            ScoringModel tofuModel = new ScoringModel(simple, tofuThresholds());

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        extractor(REMOTE_ADDR),
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        mainModel,
                        new TofuPolicy(mode, TOFU_THRESHOLD, tofuModel),
                        MAX_HISTORY_ROWS);

            try (var ignored = statistics(history(0))) {
                  authenticator.authenticate(context);
            }

            verify(main, never()).score(any(), any(), any());
            verify(simple, never()).score(any(), any(), any());

            verify(event).detail(
                        RbaAuthenticator.TOFU_MODE_DETAIL,
                        TofuMode.REQUIRE_MFA.name());
            verify(event).detail(
                        RbaAuthenticator.OUTCOME_DETAIL,
                        RbaOutcome.TOFU.name());
            verify(event).detail(
                        RbaAuthenticator.DECISION_DETAIL,
                        RiskDecision.MFA.name());

            verify(authenticationSession).setAuthNote(
                        RbaAuthenticator.DECISION_NOTE,
                        RiskDecision.MFA.name());
            verify(authenticationSession).setUserSessionNote(
                        eq(RbaEventListenerProvider.FEATURES_NOTE),
                        any(String.class));

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void defaultWeightingsScoreWithoutRtt() {
            ScoringModel main = new ScoringModel(riskEngine, mainThresholds());
            ScoringModel tofu = new ScoringModel(tofuEngine, tofuThresholds());

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        extractor(REMOTE_ADDR),
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        main,
                        new TofuPolicy(TofuMode.LOG_AND_ALLOW, TOFU_THRESHOLD, tofu),
                        MAX_HISTORY_ROWS);

            try (var ignored = statistics(history(13))) {
                  assertDoesNotThrow(() -> authenticator.authenticate(context));
            }

            verify(riskEngine).score(any(), any(), any());
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void defaultConfigurationWithoutRttAllowsKnownLoginWithRealExtendEngine() {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            assertDefaultConfigurationAllows(
                        new ExtendRiskEngine(weightings),
                        TofuMode.LOG_AND_ALLOW,
                        20,
                        Optional.empty());
      }

      @Test
      void defaultConfigurationWithoutRttAllowsKnownLoginWithRealSimpleEngine() {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            assertDefaultConfigurationAllows(
                        new SimpleRiskEngine(weightings),
                        TofuMode.LOG_AND_ALLOW,
                        20,
                        Optional.empty());
      }

      @Test
      void defaultConfigurationWithoutRttAllowsKnownLoginInSimpleTofuWindow() {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            assertDefaultConfigurationAllows(
                        new ExtendRiskEngine(weightings),
                        TofuMode.SIMPLE,
                        3,
                        Optional.of(TofuMode.SIMPLE));
      }

      @Test
      void regularScoringRecordsScoredOutcome() {
            scoreMain(MFA);
            run(history(20));

            assertOutcome(RbaOutcome.SCORED);
            assertNoTofuMode();
            assertEventDecision(RiskDecision.MFA);
            verify(event).detail(RbaAuthenticator.SCORE_DETAIL, "0.500000");
            verify(event).detail(RbaAuthenticator.USER_ROWS_DETAIL, "20");
      }

      @Test
      void scoringFailureIsDistinguishableFromRiskBasedMfa() {
            when(riskEngine.score(any(), any(), any()))
                        .thenThrow(new IllegalStateException("inconsistent window"));

            run(history(20));

            assertOutcome(RbaOutcome.SCORING_FAILED);
            assertEventDecision(RiskDecision.MFA);
            verify(event, never())
                        .detail(RbaAuthenticator.OUTCOME_DETAIL, RbaOutcome.SCORED.name());
            verify(event).detail(RbaAuthenticator.USER_ROWS_DETAIL, "20");
      }

      @Test
      void scoringFailureInTofuWindowTakesPrecedenceOverTofuOutcome() {
            when(tofuEngine.score(any(), any(), any()))
                        .thenThrow(new IllegalStateException("broken"));

            try (var ignored = statistics(history(3))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            assertOutcome(RbaOutcome.SCORING_FAILED);
            verify(event, never())
                        .detail(RbaAuthenticator.OUTCOME_DETAIL, RbaOutcome.TOFU.name());
      }

      @Test
      void rejectRecordsDetailsBeforeFailure() {
            scoreMain(REJECT);
            run(history(20));

            InOrder order = inOrder(event, context);

            order.verify(event).detail(
                        RbaAuthenticator.OUTCOME_DETAIL,
                        RbaOutcome.SCORED.name());
            order.verify(event).detail(
                        RbaAuthenticator.DECISION_DETAIL,
                        RiskDecision.REJECT.name());
            order.verify(event).detail(RbaAuthenticator.SCORE_DETAIL, "0.900000");
            order.verify(event).detail(RbaAuthenticator.USER_ROWS_DETAIL, "20");
            order.verify(context).failure(AuthenticationFlowError.ACCESS_DENIED);
      }

      @Test
      void outcomeIsRecordedExactlyOncePerLogin() {
            scoreMain(0.1);
            run(history(20));

            verify(event).detail(eq(RbaAuthenticator.OUTCOME_DETAIL), anyString());
      }

      @Test
      void assembleWithoutRttUsesUnresolvedRttValues() {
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

            assertEquals(FeatureValues.UNRESOLVED,
                        result.features().getValue(FeatureKey.RTT_BUCKET));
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

            assertEquals(Set.of(FeatureKey.values()), result.features().values().keySet());
      }

      @Test
      void scoringModelRejectsNullEngine() {
            assertThrows(
                        NullPointerException.class,
                        () -> new ScoringModel(null, mainThresholds()));
      }

      @Test
      void scoringModelRejectsNullThresholds() {
            assertThrows(
                        NullPointerException.class,
                        () -> new ScoringModel(riskEngine, null));
      }

      @Test
      void scoringModelExposesConfiguredValues() {
            Thresholds thresholds = mainThresholds();
            ScoringModel model = new ScoringModel(riskEngine, thresholds);

            assertSame(riskEngine, model.engine());
            assertSame(thresholds, model.thresholds());
      }

      private void assertDefaultConfigurationAllows(
                  RiskEngine mainEngine,
                  TofuMode configuredMode,
                  int rows,
                  Optional<TofuMode> expectedMode) {

            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            ScoringModel main = new ScoringModel(mainEngine, mainThresholds());
            ScoringModel tofu = new ScoringModel(
                        new SimpleRiskEngine(weightings),
                        tofuThresholds());

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        extractor(REMOTE_ADDR),
                        userAgent.component(),
                        geoIpComponent,
                        null,
                        false,
                        main,
                        new TofuPolicy(configuredMode, TOFU_THRESHOLD, tofu),
                        MAX_HISTORY_ROWS);

            UserHistory history = knownHistory(rows);

            try (var ignored = mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
                              when(repository.numGlobal(REALM_ID)).thenReturn(1_000L);
                              when(repository.numUsers(REALM_ID)).thenReturn(100L);
                              when(repository.globalObservations(eq(REALM_ID), any(FeatureKey.class)))
                                          .thenReturn(1_000L);
                              when(repository.count(eq(REALM_ID), any(FeatureKey.class), any(String.class)))
                                          .thenReturn(20L);
                              when(repository.nodeCount(
                                          eq(REALM_ID),
                                          any(StatEdge.class),
                                          any(String.class),
                                          any(String.class)))
                                          .thenReturn(20L);
                              when(repository.conditionalUnseen(
                                          eq(REALM_ID),
                                          any(FeatureKey.class),
                                          any(String.class)))
                                          .thenReturn(1L);
                              when(repository.distinct(eq(REALM_ID), any(FeatureKey.class)))
                                          .thenReturn(1L);
                        })) {

                  assertDoesNotThrow(() -> authenticator.authenticate(context));
            }

            expectedMode.ifPresentOrElse(this::assertTofuMode, this::assertNoTofuMode);

            assertDecision(RiskDecision.ALLOW);
            assertHistoryMarked();

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void firstHistoryRowUsesConfiguredTofuMode() {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            ScoringModel tofuModel = new ScoringModel(
                        new SimpleRiskEngine(weightings),
                        tofuThresholds());

            TofuPolicy policy = new TofuPolicy(
                        TofuMode.LOG_AND_ALLOW,
                        12,
                        tofuModel);

            assertEquals(
                        Optional.of(TofuMode.REQUIRE_MFA),
                        policy.modeFor(history(0, 0)));

            assertEquals(
                        Optional.of(TofuMode.LOG_AND_ALLOW),
                        policy.modeFor(history(1, 1)));
      }

      @Test
      void enabledRttWithSentinelMeasurementScoresUnresolvedBucket() {
            when(rttMeasurementProvider.measure(eq(context), eq(REMOTE_ADDR), any(ScoringGate.class)))
                        .thenReturn(RttMeasurement.sentinel(RttReason.MISSING_FIELD));

            try (var ignored = statistics(history(20))) {
                  authenticator(
                              TofuMode.LOG_AND_ALLOW,
                              mainThresholds(),
                              tofuThresholds(),
                              true,
                              extractor(REMOTE_ADDR))
                              .authenticate(context);
            }

            assertEquals(
                        FeatureValues.UNRESOLVED,
                        capturedContext(riskEngine).features().getValue(FeatureKey.RTT_BUCKET));

            verify(context).success();
      }

      @Test
      void rttStoreFailureFailsClosed() {
            doAnswer(invocation -> {
                  ScoringGate gate = invocation.getArgument(2);
                  gate.record(RiskSource.RTT_STORE, "RTT store remove failed");
                  return RttMeasurement.sentinel(RttReason.STORE_UNAVAILABLE);
            }).when(rttMeasurementProvider).measure(eq(context), eq(REMOTE_ADDR), any(ScoringGate.class));

            authenticator(
                        TofuMode.LOG_AND_ALLOW,
                        mainThresholds(),
                        tofuThresholds(),
                        true,
                        extractor(REMOTE_ADDR))
                        .authenticate(context);

            assertOutcome(RbaOutcome.SOURCE_UNAVAILABLE);
            verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);
            assertNotScored();
      }

      @Test
      void assembleWithRttStoresRawAndBucket() {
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
                        RttMeasurement.measured(42));

            assertEquals("25", result.features().getValue(FeatureKey.RTT_BUCKET));
            assertEquals("42", result.metadata().rttRaw());
      }

      private void assertFailsClosed() {
            try (var ignored = statistics(history(20))) {
                  assertDoesNotThrow(() -> authenticator().authenticate(context));
            }

            InOrder order = inOrder(event, context);

            order.verify(event).detail(
                        RbaAuthenticator.OUTCOME_DETAIL,
                        RbaOutcome.SOURCE_UNAVAILABLE.name());
            order.verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR);

            verify(context, never()).success();

            assertNotScored();
            assertNoDecision();
            assertNoEventDecision();

            verify(authenticationSession, never())
                        .setUserSessionNote(any(String.class), any(String.class));
      }

      private static UserHistory knownHistory(int rows) {
            Map<FeatureKey, String> row = new EnumMap<>(FeatureKey.class);

            row.put(FeatureKey.IP_ADDRESS, REMOTE_ADDR);
            row.put(FeatureKey.IP_ASN, ASN);
            row.put(FeatureKey.IP_COUNTRY, COUNTRY);
            row.put(FeatureKey.UA_STRING, FeatureKey.UA_STRING.toAggregateValue(USER_AGENT));
            row.put(FeatureKey.UA_BROWSER, BROWSER);
            row.put(FeatureKey.UA_OS, OS);
            row.put(FeatureKey.UA_DEVICE_TYPE, DEVICE_TYPE);
            row.put(FeatureKey.RTT_BUCKET, FeatureValues.UNRESOLVED);

            UserHistory.Builder builder = new UserHistory.Builder();

            for (int i = 0; i < rows; i++) {
                  builder.addRow(row);
            }

            return builder.build(rows);
      }

      private void assertSemiClosedMfaFor(double value) {
            scoreMain(value);
            run(history(20));

            assertDecision(RiskDecision.MFA);

            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));

            assertHistoryMarked();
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
            verify(authenticationSession)
                        .setAuthNote(RbaAuthenticator.DECISION_NOTE, decision.name());
      }

      private void assertNoDecision() {
            verify(authenticationSession, never())
                        .setAuthNote(eq(RbaAuthenticator.DECISION_NOTE), any());
      }

      private void assertTofuMode(TofuMode mode) {
            verify(event).detail(RbaAuthenticator.TOFU_MODE_DETAIL, mode.name());
      }

      private void assertNoTofuMode() {
            verify(event, never())
                        .detail(eq(RbaAuthenticator.TOFU_MODE_DETAIL), anyString());
      }

      private void assertOutcome(RbaOutcome outcome) {
            verify(event).detail(RbaAuthenticator.OUTCOME_DETAIL, outcome.name());
      }

      private void assertEventDecision(RiskDecision decision) {
            verify(event).detail(RbaAuthenticator.DECISION_DETAIL, decision.name());
      }

      private void assertNoEventDecision() {
            verify(event, never())
                        .detail(eq(RbaAuthenticator.DECISION_DETAIL), anyString());
      }

      private void assertHistoryMarked() {
            verify(authenticationSession).setUserSessionNote(
                        eq(RbaEventListenerProvider.FEATURES_NOTE),
                        any(String.class));
      }

      private void assertHistoryNotMarked() {
            verify(authenticationSession, never())
                        .setUserSessionNote(
                                    eq(RbaEventListenerProvider.FEATURES_NOTE),
                                    any(String.class));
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
            return mockConstruction(
                        StatRepository.class,
                        (repository, construction) -> {
                              when(repository.loadUserHistory(REALM_ID, USER_ID)).thenReturn(history);
                        });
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

      private static void stubScore(RiskEngine engine, double value) {
            RiskScore score = riskScore(value);
            when(engine.score(any(), any(), any())).thenReturn(score);
      }

      private static Thresholds mainThresholds() {
            return new Thresholds(MFA, REJECT, true);
      }

      private static Thresholds tofuThresholds() {
            return new Thresholds(MFA, REJECT, false);
      }

      private RbaAuthenticator authenticator() {
            return authenticator(TofuMode.REQUIRE_MFA);
      }

      private RbaAuthenticator authenticator(TofuMode mode) {
            return authenticator(
                        mode,
                        mainThresholds(),
                        tofuThresholds(),
                        false,
                        extractor(REMOTE_ADDR));
      }

      private RbaAuthenticator authenticator(
                  TofuMode mode,
                  Thresholds thresholds,
                  Thresholds tofuThresholds,
                  boolean rttEnabled,
                  RbaFeatureExtractor extractor) {

            ScoringModel main = new ScoringModel(riskEngine, thresholds);
            ScoringModel tofu = new ScoringModel(tofuEngine, tofuThresholds);

            return new RbaAuthenticator(
                        extractor,
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        rttEnabled,
                        main,
                        new TofuPolicy(mode, TOFU_THRESHOLD, tofu),
                        MAX_HISTORY_ROWS);
      }

      private RbaFeatureExtractor extractor(String normalizedIp) {
            RbaFeatureExtractor extractor = mock(RbaFeatureExtractor.class);

            when(extractor.extractUserAgent(session)).thenReturn(USER_AGENT);
            when(extractor.normalizeIpAddress(REMOTE_ADDR)).thenReturn(normalizedIp);

            return extractor;
      }
}