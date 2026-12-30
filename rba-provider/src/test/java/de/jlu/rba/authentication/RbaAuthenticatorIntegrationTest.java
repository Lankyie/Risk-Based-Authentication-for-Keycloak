package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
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
import de.jlu.rba.model.stats.GlobalStatsSnapshot;
import de.jlu.rba.model.stats.NodeKey;
import de.jlu.rba.model.stats.ParentKey;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatWindow;
import de.jlu.rba.model.stats.UserHistory;
import de.jlu.rba.persistence.GlobalStatsSnapshotLoader;
import de.jlu.rba.persistence.LoginHistoryReader;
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
      private SubjectCredentialManager credentialManager;
      private UserAgentComponentFixture userAgent;
      private GeoIpComponent geoIpComponent;
      private RttMeasurementProvider rttMeasurementProvider;
      private RiskEngine riskEngine;
      private RiskEngine tofuEngine;
      private EntityManager entityManager;
      private EventBuilder event;

      private static final StatWindow DEFAULT_WINDOW = new StatWindow(
                  Instant.parse("2026-01-01T00:00:00Z"),
                  Instant.parse("2026-01-02T00:00:00Z"));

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
            credentialManager = mock(SubjectCredentialManager.class);
            geoIpComponent = mock(GeoIpComponent.class);
            rttMeasurementProvider = mock(RttMeasurementProvider.class);
            riskEngine = mock(RiskEngine.class);
            tofuEngine = mock(RiskEngine.class);
            entityManager = mock(EntityManager.class);

            event = mock(EventBuilder.class);
            when(event.detail(anyString(), anyString())).thenReturn(event);
            when(context.getEvent()).thenReturn(event);

            when(context.getExecution().getId()).thenReturn("exec-1");
            when(context.getSession()).thenReturn(session);
            when(context.getRealm()).thenReturn(realm);
            when(context.getUser()).thenReturn(user);
            when(context.getAuthenticationSession()).thenReturn(authenticationSession);
            when(context.getConnection().getRemoteAddr()).thenReturn(REMOTE_ADDR);

            when(realm.getId()).thenReturn(REALM_ID);
            when(realm.getEventsListenersStream())
                        .thenAnswer(invocation -> Stream.of("rba-history-writer"));
            when(user.getId()).thenReturn(USER_ID);
            when(user.credentialManager()).thenReturn(credentialManager);
            when(credentialManager.isConfiguredFor(OTPCredentialModel.TYPE)).thenReturn(false);

            UserAgentAnalyzerComponent component = mock(UserAgentAnalyzerComponent.class);
            UserAgentAnalyzer analyzer = mock(UserAgentAnalyzer.class);
            when(component.source()).thenReturn(RiskSource.USER_AGENT_PARSER);
            when(component.getAnalyzer()).thenReturn(analyzer);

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

            assertRejected();
            assertDecision(RiskDecision.REJECT);
            assertHistoryNotMarked();
            assertNoTofuMode();
      }

      @Test
      void maximumScoreRejects() {
            scoreMain(1.0);
            run(history(20));

            assertRejected();
            assertHistoryNotMarked();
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
            assertSemiClosedMfaForInvalidScore(Double.NaN);
      }

      @Test
      void scoreAboveOneFailsSemiClosedWithMfa() {
            assertSemiClosedMfaForInvalidScore(Math.nextUp(1.0));
      }

      @Test
      void negativeScoreFailsSemiClosedWithMfa() {
            assertSemiClosedMfaForInvalidScore(-Double.MIN_VALUE);
      }

      @Test
      void infiniteScoreFailsSemiClosedWithMfa() {
            assertSemiClosedMfaForInvalidScore(Double.POSITIVE_INFINITY);
      }

      @Test
      void historyLoadPersistenceExceptionFailsSourceUnavailableWithoutScoring() {
            try (MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                        LoginHistoryReader.class,
                        (reader, construction) -> when(reader.loadUserHistory(
                                    any(), any(), any(StatWindow.class)))
                                    .thenThrow(new jakarta.persistence.PersistenceException("db down")));
                        MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                                    GlobalStatsSnapshotLoader.class,
                                    (loader, construction) -> when(loader.loadSnapshot(
                                                any(), any(ReadSet.class)))
                                                .thenAnswer(inv -> stubSnapshot(
                                                            inv.getArgument(1, ReadSet.class),
                                                            DEFAULT_WINDOW,
                                                            100L,
                                                            10L,
                                                            1L)))) {

                  assertDoesNotThrow(() -> authenticator().authenticate(context));
            }

            assertNotScored();
            assertFailsClosedWithoutRunning();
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

            StepSettingsResolver resolver = resolver(
                        main,
                        simple,
                        mainThresholds(),
                        mode,
                        tofuThresholds());

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        task -> task.run(session),
                        extractor(REMOTE_ADDR),
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        resolver,
                        MAX_HISTORY_ROWS);

            try (var ignored = statistics(UserHistory.empty())) {
                  authenticator.authenticate(context);
            }

            verify(main, never()).score(any(), any(), any());
            verify(simple, never()).score(any(), any(), any());
            verifyNoInteractions(simple);
            assertTofuMode(TofuMode.REQUIRE_MFA);
            assertOutcome(RbaOutcome.TOFU);
            assertDecision(RiskDecision.MFA);
            assertEventDecision(RiskDecision.MFA);
            assertHistoryMarked();
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void defaultConfigurationWithoutRttAllowsKnownLoginWithRealExtendEngine() throws Exception {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            assertDefaultConfigurationAllows(
                        new ExtendRiskEngine(weightings),
                        TofuMode.LOG_AND_ALLOW,
                        20,
                        Optional.empty());
      }

      @Test
      void defaultConfigurationWithoutRttAllowsKnownLoginWithRealSimpleEngine() throws Exception {
            FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

            assertDefaultConfigurationAllows(
                        new SimpleRiskEngine(weightings),
                        TofuMode.LOG_AND_ALLOW,
                        20,
                        Optional.empty());
      }

      @Test
      void defaultConfigurationWithoutRttAllowsKnownLoginInSimpleTofuWindow() throws Exception {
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
            order.verify(event).error(RbaErrorCodes.RBA_REJECTED);
            order.verify(context).forkWithErrorMessage(argThat(message -> "password".equals(message.getField())
                        && "invalidUserMessage".equals(message.getMessage())));
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            verify(context, never()).success();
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
      void rttStoreFailureFailsClosed() {
            when(rttMeasurementProvider.measure(eq(context), eq(REMOTE_ADDR), any(ScoringGate.class)))
                        .thenAnswer(invocation -> {
                              ScoringGate gate = invocation.getArgument(2);
                              gate.record(RiskSource.RTT_STORE, "RTT store unavailable");
                              return RttMeasurement.sentinel(RttReason.STORE_UNAVAILABLE);
                        });

            try (var ignored = statistics(history(20))) {
                  authenticator(
                              TofuMode.LOG_AND_ALLOW,
                              mainThresholds(),
                              tofuThresholds(),
                              true,
                              extractor(REMOTE_ADDR))
                              .authenticate(context);
            }

            assertFailsClosedWithoutRunning();
      }

      @Test
      void enabledRttWithSentinelMeasurementScoresUnresolvedBucket() {
            when(rttMeasurementProvider.measure(eq(context), eq(REMOTE_ADDR), any(ScoringGate.class)))
                        .thenReturn(RttMeasurement.sentinel(RttReason.STORE_UNAVAILABLE));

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
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            verify(context, never()).failure(any(AuthenticationFlowError.class), any());
      }

      @Test
      void regularScoringRecordsModelDetail() {
            scoreMain(MFA);
            when(riskEngine.modelId()).thenReturn("EXTEND");

            run(history(20));

            assertOutcome(RbaOutcome.SCORED);
            verify(event).detail(RbaAuthenticator.MODEL_DETAIL, "EXTEND");
      }

      @Test
      void simpleTofuRecordsTofuEngineModelIdAsModelDetail() {
            stubScore(tofuEngine, 1.0);
            when(tofuEngine.modelId()).thenReturn("SIMPLE");

            try (var ignored = statistics(history(TOFU_THRESHOLD - 1))) {
                  authenticator(TofuMode.SIMPLE).authenticate(context);
            }

            assertOutcome(RbaOutcome.TOFU);
            verify(event).detail(RbaAuthenticator.MODEL_DETAIL, "SIMPLE");
            verify(riskEngine, never()).score(any(), any(), any());
      }

      @Test
      void constructsExactlyOneReaderWithMaxHistoryRows() {
            UserHistory history = history(20);
            List<List<?>> arguments = new ArrayList<>();

            try (MockedConstruction<LoginHistoryReader> construction = mockConstruction(
                        LoginHistoryReader.class,
                        (reader, constructionContext) -> {
                              arguments.add(constructionContext.arguments());
                              when(reader.loadUserHistory(
                                          eq(REALM_ID), eq(USER_ID), any(StatWindow.class)))
                                          .thenReturn(history);
                        });
                        MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                                    GlobalStatsSnapshotLoader.class,
                                    (loader, constructionContext) -> when(
                                                loader.loadSnapshot(eq(REALM_ID), any(ReadSet.class)))
                                                .thenAnswer(inv -> stubSnapshot(
                                                            inv.getArgument(1, ReadSet.class),
                                                            DEFAULT_WINDOW,
                                                            100L,
                                                            10L,
                                                            1L)))) {

                  authenticator().authenticate(context);
                  assertEquals(1, construction.constructed().size());
            }

            assertEquals(List.of(List.of(entityManager, MAX_HISTORY_ROWS)), arguments);
      }

      @Test
      void engineReceivesLoadedHistoryAndRealmBoundGlobalStats() {
            UserHistory history = history(20);

            try (var ignored = statistics(history, DEFAULT_WINDOW, 42L, 7L, 40L)) {
                  authenticator().authenticate(context);

                  ArgumentCaptor<UserHistory> historyCaptor = ArgumentCaptor.forClass(UserHistory.class);
                  ArgumentCaptor<GlobalStats> statsCaptor = ArgumentCaptor.forClass(GlobalStats.class);

                  verify(riskEngine).score(
                              any(LoginContext.class),
                              historyCaptor.capture(),
                              statsCaptor.capture());

                  assertSame(history, historyCaptor.getValue());

                  GlobalStats stats = statsCaptor.getValue();
                  assertInstanceOf(GlobalStatsSnapshot.class, stats);
                  GlobalStatsSnapshot snapshot = (GlobalStatsSnapshot) stats;
                  assertEquals(Optional.of(DEFAULT_WINDOW), snapshot.window());
                  assertEquals(42L, snapshot.numGlobal());
                  assertEquals(7L, snapshot.numUsers());
                  assertEquals(40L, snapshot.observations(FeatureKey.IP_ADDRESS));
            }
      }

      @Test
      void engineQueryingKeyOutsideReadSetFailsSemiClosedWithMfaAndScoringFailed() {
            doAnswer(invocation -> {
                  GlobalStats stats = invocation.getArgument(2, GlobalStats.class);
                  stats.count(FeatureKey.RTT_BUCKET, "10");
                  return new RiskScore(0.0);
            }).when(riskEngine).score(any(), any(), any());

            try (var ignored = statistics(history(20))) {
                  authenticator().authenticate(context);
            }

            assertOutcome(RbaOutcome.SCORING_FAILED);
            assertDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void missingGlobalRowSkipsHistoryAndEngineAndRequiresMfa() {
            try (MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                        LoginHistoryReader.class,
                        (reader, construction) -> when(reader.loadUserHistory(
                                    eq(REALM_ID), eq(USER_ID), any(StatWindow.class)))
                                    .thenReturn(history(20)));
                        MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                                    GlobalStatsSnapshotLoader.class,
                                    (loader, construction) -> when(
                                                loader.loadSnapshot(eq(REALM_ID), any(ReadSet.class)))
                                                .thenAnswer(inv -> stubSnapshot(
                                                            inv.getArgument(1, ReadSet.class),
                                                            null,
                                                            0L,
                                                            0L,
                                                            0L)))) {

                  authenticator().authenticate(context);

                  verify(readerMock.constructed().get(0), never())
                              .loadUserHistory(any(), any(), any());
            }

            assertNotScored();
            assertTofuMode(TofuMode.REQUIRE_MFA);
            assertDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void loadUserHistoryReceivesSnapshotWindow() {
            StatWindow expectedWindow = new StatWindow(
                        Instant.parse("2026-06-01T00:00:00Z"),
                        Instant.parse("2026-06-02T00:00:00Z"));

            try (MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                        LoginHistoryReader.class,
                        (reader, construction) -> when(reader.loadUserHistory(
                                    eq(REALM_ID), eq(USER_ID), any(StatWindow.class)))
                                    .thenReturn(history(20)));
                        MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                                    GlobalStatsSnapshotLoader.class,
                                    (loader, construction) -> when(
                                                loader.loadSnapshot(eq(REALM_ID), any(ReadSet.class)))
                                                .thenAnswer(inv -> stubSnapshot(
                                                            inv.getArgument(1, ReadSet.class),
                                                            expectedWindow,
                                                            100L,
                                                            10L,
                                                            1L)))) {

                  authenticator().authenticate(context);

                  ArgumentCaptor<StatWindow> windowCaptor = ArgumentCaptor.forClass(StatWindow.class);
                  verify(readerMock.constructed().get(0))
                              .loadUserHistory(eq(REALM_ID), eq(USER_ID), windowCaptor.capture());
                  assertEquals(expectedWindow, windowCaptor.getValue());
            }
      }

      @Test
      void loaderIllegalStateFailsSemiClosedWithMfa() {
            try (MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                        GlobalStatsSnapshotLoader.class,
                        (loader, construction) -> when(loader.loadSnapshot(eq(REALM_ID), any(ReadSet.class)))
                                    .thenThrow(new IllegalStateException(
                                                "Snapshot rows inconsistent while parsing snapshot.",
                                                new IllegalArgumentException("invalid window"))))) {

                  authenticator().authenticate(context);
            }

            assertNotScored();
            assertOutcome(RbaOutcome.SCORING_FAILED);
            assertDecision(RiskDecision.MFA);
            verify(event, never()).detail(eq(RbaAuthenticator.USER_ROWS_DETAIL), anyString());
            verify(event, never()).detail(eq(RbaAuthenticator.MODEL_DETAIL), anyString());
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void loaderPersistenceExceptionFailsSourceUnavailable() {
            try (MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                        GlobalStatsSnapshotLoader.class,
                        (loader, construction) -> when(loader.loadSnapshot(eq(REALM_ID), any(ReadSet.class)))
                                    .thenThrow(new jakarta.persistence.PersistenceException("query failed")))) {

                  assertDoesNotThrow(() -> authenticator().authenticate(context));
            }

            assertNotScored();
            assertFailsClosedWithoutRunning();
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
      void historyLoadIllegalStateFailsSemiClosedWithMfaAndScoringFailed() {
            try (MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                        LoginHistoryReader.class,
                        (reader, construction) -> doThrow(new IllegalStateException("corrupt history row"))
                                    .when(reader)
                                    .loadUserHistory(any(), any(), any()));
                        MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                                    GlobalStatsSnapshotLoader.class,
                                    (loader, construction) -> when(loader.loadSnapshot(
                                                any(), any()))
                                                .thenAnswer(inv -> stubSnapshot(
                                                            inv.getArgument(1, ReadSet.class),
                                                            DEFAULT_WINDOW,
                                                            100L,
                                                            10L,
                                                            1L)))) {

                  authenticator().authenticate(context);

                  verify(readerMock.constructed().get(0))
                              .loadUserHistory(any(), any(), any());
            }

            assertNotScored();
            assertOutcome(RbaOutcome.SCORING_FAILED);
            assertDecision(RiskDecision.MFA);
            verify(event, never()).detail(eq(RbaAuthenticator.USER_ROWS_DETAIL), anyString());
            verify(event, never()).detail(eq(RbaAuthenticator.MODEL_DETAIL), anyString());
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void transactionRunnerFailureFailsSourceUnavailable() {
            RbaAuthenticator failingRunnerAuthenticator = new RbaAuthenticator(
                        new de.jlu.rba.persistence.TransactionRunner() {
                              @Override
                              public void run(KeycloakSessionTask task) {
                                    throw new RuntimeException("tx failed");
                              }

                              @Override
                              public <V> V call(org.keycloak.models.KeycloakSessionTaskWithResult<V> task) {
                                    throw new RuntimeException("commit failed");
                              }
                        },
                        extractor(REMOTE_ADDR),
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        resolver(riskEngine, tofuEngine, mainThresholds(), TofuMode.REQUIRE_MFA, tofuThresholds()),
                        MAX_HISTORY_ROWS);

            assertDoesNotThrow(() -> failingRunnerAuthenticator.authenticate(context));

            assertNotScored();
            assertFailsClosedWithoutRunning();
      }

      @Test
      void loaderPersistenceExceptionWithOtpFallsBackToMfa() {
            when(credentialManager.isConfiguredFor(OTPCredentialModel.TYPE)).thenReturn(true);

            try (MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                        GlobalStatsSnapshotLoader.class,
                        (loader, construction) -> when(loader.loadSnapshot(eq(REALM_ID), any(ReadSet.class)))
                                    .thenThrow(new jakarta.persistence.PersistenceException("query failed")))) {

                  assertDoesNotThrow(() -> authenticator().authenticate(context));
            }

            assertNotScored();
            assertOutcome(RbaOutcome.SOURCE_UNAVAILABLE);
            assertDecision(RiskDecision.MFA);
            assertEventDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void engineIllegalArgumentPropagatesAsProgrammerError() {
            when(riskEngine.score(any(), any(), any()))
                        .thenThrow(new IllegalArgumentException("bad engine contract"));

            try (var ignored = statistics(history(20))) {
                  RbaAuthenticator authenticator = authenticator();

                  IllegalArgumentException ex = assertThrows(
                              IllegalArgumentException.class,
                              () -> authenticator.authenticate(context));

                  assertEquals("bad engine contract", ex.getMessage());
            }

            verify(context, never()).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryNotMarked();
            assertNoDecision();
      }

      @Test
      void stepConfigOverridesMfaThreshold() {
            scoreMain(0.6);

            AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
            configModel.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "0.7"));
            when(context.getAuthenticatorConfig()).thenReturn(configModel);

            run(history(20));

            assertDecision(RiskDecision.ALLOW);
            assertOutcome(RbaOutcome.SCORED);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void invalidStepConfigFailsInvalidConfigWithoutOtp() {
            AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
            configModel.setId("cfg-invalid-no-otp");
            configModel.setAlias("rba-no-otp");
            configModel.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "abc"));
            when(context.getAuthenticatorConfig()).thenReturn(configModel);

            try (MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                        GlobalStatsSnapshotLoader.class);
                        MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                                    LoginHistoryReader.class)) {
                  assertDoesNotThrow(() -> authenticator().authenticate(context));

                  assertTrue(loaderMock.constructed().isEmpty());
                  assertTrue(readerMock.constructed().isEmpty());
            }

            assertNotScored();
            assertOutcome(RbaOutcome.CONFIG_INVALID);
            assertFailsClosedWithoutRunning(RbaErrorCodes.RBA_CONFIG_INVALID);
      }

      @Test
      void invalidStepConfigFallsBackToMfaWithOtp() {
            when(credentialManager.isConfiguredFor(OTPCredentialModel.TYPE)).thenReturn(true);

            AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
            configModel.setId("cfg-invalid-with-otp");
            configModel.setAlias("rba-with-otp");
            configModel.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "abc"));
            when(context.getAuthenticatorConfig()).thenReturn(configModel);

            try (MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                        GlobalStatsSnapshotLoader.class);
                        MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                                    LoginHistoryReader.class)) {
                  assertDoesNotThrow(() -> authenticator().authenticate(context));

                  assertTrue(loaderMock.constructed().isEmpty());
                  assertTrue(readerMock.constructed().isEmpty());
            }

            assertNotScored();
            assertOutcome(RbaOutcome.CONFIG_INVALID);
            assertDecision(RiskDecision.MFA);
            assertEventDecision(RiskDecision.MFA);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
      }

      @Test
      void validStepConfigAfterInvalidConfigWithSameIdScoresNormally() {
            String id = "cfg-recovery-same-id";
            String alias = "rba-recovery";

            AuthenticatorConfigModel invalidConfig = new AuthenticatorConfigModel();
            invalidConfig.setId(id);
            invalidConfig.setAlias(alias);
            invalidConfig.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "abc"));
            when(context.getAuthenticatorConfig()).thenReturn(invalidConfig);

            assertDoesNotThrow(() -> authenticator().authenticate(context));
            assertOutcome(RbaOutcome.CONFIG_INVALID);
            clearInvocations(event, context, authenticationSession);

            AuthenticatorConfigModel validConfig = new AuthenticatorConfigModel();
            validConfig.setId(id);
            validConfig.setAlias(alias);
            validConfig.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "0.7"));
            when(context.getAuthenticatorConfig()).thenReturn(validConfig);

            scoreMain(0.6);
            run(history(20));

            assertOutcome(RbaOutcome.SCORED);
            assertDecision(RiskDecision.ALLOW);
            verify(context).success();
      }

      @Test
      void alternatingInvalidAndValidConfigsInSameRealmDoNotClearEachOtherThrottle() {
            AuthenticatorConfigModel brokenStep = new AuthenticatorConfigModel();
            brokenStep.setId("cfg-broken-flow-alt");
            brokenStep.setAlias("flow-broken");
            brokenStep.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "abc"));

            AuthenticatorConfigModel healthyStep = new AuthenticatorConfigModel();
            healthyStep.setId("cfg-healthy-flow-alt");
            healthyStep.setAlias("flow-healthy");
            healthyStep.setConfig(Map.of(RiskStepSettings.KEY_THRESHOLD_MFA, "0.7"));

            scoreMain(0.6);

            when(context.getAuthenticatorConfig()).thenReturn(brokenStep);
            assertDoesNotThrow(() -> authenticator().authenticate(context));
            assertOutcome(RbaOutcome.CONFIG_INVALID);
            clearInvocations(event, context, authenticationSession);

            when(context.getAuthenticatorConfig()).thenReturn(healthyStep);
            run(history(20));
            assertOutcome(RbaOutcome.SCORED);
            assertDecision(RiskDecision.ALLOW);
            clearInvocations(event, context, authenticationSession);

            when(context.getAuthenticatorConfig()).thenReturn(brokenStep);
            assertDoesNotThrow(() -> authenticator().authenticate(context));
            assertOutcome(RbaOutcome.CONFIG_INVALID);

            ErrorThrottle.Attempt attempt = configThrottle().attempt(
                        brokenStep.getId(),
                        Instant.now().plusSeconds(1));
            assertInstanceOf(ErrorThrottle.Attempt.Suppressed.class, attempt);
      }

      private void run(UserHistory history) {
            try (var ignored = statistics(history)) {
                  authenticator().authenticate(context);
            }
      }

      private RbaAuthenticator authenticator() {
            return authenticator(TofuMode.REQUIRE_MFA);
      }

      private RbaAuthenticator authenticator(TofuMode tofuMode) {
            return authenticator(
                        tofuMode,
                        mainThresholds(),
                        tofuThresholds(),
                        false,
                        extractor(REMOTE_ADDR));
      }

      private RbaFeatureExtractor extractor(String ipAddress) {
            RbaFeatureExtractor extractor = mock(RbaFeatureExtractor.class);
            when(extractor.extractUserAgent(session)).thenReturn(USER_AGENT);
            when(extractor.normalizeIpAddress(anyString())).thenReturn(ipAddress);
            return extractor;
      }

      private static Thresholds mainThresholds() {
            return new Thresholds(MFA, REJECT, true);
      }

      private static Thresholds tofuThresholds() {
            return new Thresholds(MFA, REJECT, false);
      }

      private static void stubScore(RiskEngine engine, double score) {
            when(engine.score(any(), any(), any())).thenReturn(new RiskScore(score));
      }

      private void scoreMain(double score) {
            stubScore(riskEngine, score);
      }

      private static LoginContext capturedContext(RiskEngine engine) {
            ArgumentCaptor<LoginContext> captor = ArgumentCaptor.forClass(LoginContext.class);
            verify(engine).score(captor.capture(), any(), any());
            return captor.getValue();
      }

      private void assertSemiClosedMfaForInvalidScore(double invalidScore) {
            when(riskEngine.score(any(), any(), any())).thenAnswer(invocation -> new RiskScore(invalidScore));
            run(history(20));

            assertDecision(RiskDecision.MFA);
            assertOutcome(RbaOutcome.SCORING_FAILED);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryMarked();
      }

      private void assertRejected() {
            InOrder order = inOrder(event, context);
            order.verify(event).error(RbaErrorCodes.RBA_REJECTED);
            order.verify(context).forkWithErrorMessage(argThat(message -> "password".equals(message.getField())
                        && "invalidUserMessage".equals(message.getMessage())));

            verify(context, never()).failure(any(AuthenticationFlowError.class));
            verify(context, never()).failure(any(AuthenticationFlowError.class), any());
            verify(context, never()).success();
      }

      private void assertFailsClosed() {
            assertDoesNotThrow(() -> run(history(20)));
            assertFailsClosedWithoutRunning();
            assertHistoryNotMarked();
      }

      private void assertFailsClosedWithoutRunning() {
            assertFailsClosedWithoutRunning(RbaErrorCodes.RBA_SOURCE_UNAVAILABLE);
      }

      private void assertFailsClosedWithoutRunning(String expectedErrorCode) {
            InOrder order = inOrder(event, context);
            order.verify(event).error(expectedErrorCode);
            order.verify(context).forkWithErrorMessage(argThat(message -> "password".equals(message.getField())
                        && "invalidUserMessage".equals(message.getMessage())));

            verify(context, never()).failure(any(AuthenticationFlowError.class));
            verify(context, never()).failure(any(AuthenticationFlowError.class), any());
            verify(context, never()).success();
      }

      private void assertNotScored() {
            verify(riskEngine, never()).score(any(), any(), any());
            verify(tofuEngine, never()).score(any(), any(), any());
      }

      private void assertDecision(RiskDecision expected) {
            verify(authenticationSession).setAuthNote(RbaAuthenticator.DECISION_NOTE, expected.name());
      }

      private void assertEventDecision(RiskDecision expected) {
            verify(event).detail(RbaAuthenticator.DECISION_DETAIL, expected.name());
      }

      private void assertOutcome(RbaOutcome expected) {
            verify(event).detail(RbaAuthenticator.OUTCOME_DETAIL, expected.name());
      }

      private void assertTofuMode(TofuMode expected) {
            verify(event).detail(RbaAuthenticator.TOFU_MODE_DETAIL, expected.name());
      }

      private void assertNoTofuMode() {
            verify(event, never()).detail(eq(RbaAuthenticator.TOFU_MODE_DETAIL), anyString());
      }

      private void assertNoDecision() {
            verify(authenticationSession, never()).setAuthNote(eq(RbaAuthenticator.DECISION_NOTE), anyString());
      }

      private void assertHistoryMarked() {
            verify(authenticationSession).setUserSessionNote(
                        eq(RbaEventListenerProvider.FEATURES_NOTE),
                        anyString());
      }

      private void assertHistoryNotMarked() {
            verify(authenticationSession, never()).setUserSessionNote(
                        eq(RbaEventListenerProvider.FEATURES_NOTE),
                        anyString());
      }

      private void assertDefaultConfigurationAllows(
                  RiskEngine engine,
                  TofuMode tofuMode,
                  int rowCount,
                  Optional<TofuMode> expectedTofuMode) throws Exception {
            Instant now = Instant.parse("2026-03-01T12:00:00Z");
            LoginContext baseline = RbaAuthenticator.assemble(
                        REMOTE_ADDR,
                        USER_AGENT,
                        BROWSER,
                        OS,
                        DEVICE_TYPE,
                        COUNTRY,
                        ASN,
                        REALM_ID,
                        USER_ID,
                        now.minusSeconds(3600),
                        null);

            Map<FeatureKey, String> row = new EnumMap<>(FeatureKey.class);
            for (FeatureKey key : FeatureKey.values()) {
                  row.put(key, key.toAggregateValue(baseline.features().getValue(key)));
            }

            UserHistory.Builder builder = new UserHistory.Builder();
            for (int i = 0; i < rowCount; i++) {
                  builder.addRow(row);
            }
            UserHistory populatedHistory = builder.build();

            RiskEngine tofu = tofuMode == TofuMode.SIMPLE
                        ? new SimpleRiskEngine(FeatureWeightingsFactory.defaultWeightings(false))
                        : engine;

            ScoringModel mainModel = new ScoringModel(engine, mainThresholds());
            ScoringModel tofuModel = new ScoringModel(tofu, tofuThresholds());

            RbaAuthenticator authenticator = new RbaAuthenticator(
                        task -> task.run(session),
                        extractor(REMOTE_ADDR),
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        false,
                        resolver(
                                    mainModel.engine(),
                                    tofuModel.engine(),
                                    mainModel.thresholds(),
                                    tofuMode,
                                    tofuModel.thresholds()),
                        MAX_HISTORY_ROWS);

            try (var ignored = statistics(populatedHistory, 1000L, 100L, rowCount)) {
                  authenticator.authenticate(context);
            }

            assertDecision(RiskDecision.ALLOW);
            verify(context).success();
            verify(context, never()).failure(any(AuthenticationFlowError.class));
            assertHistoryMarked();
            expectedTofuMode.ifPresentOrElse(this::assertTofuMode, this::assertNoTofuMode);
      }

      private static UserHistory history(int rows) {
            return history(rows, rows);
      }

      private static UserHistory history(int loadedRows, int totalLogins) {
            if (loadedRows == 0 && totalLogins == 0) {
                  return UserHistory.empty();
            }
            UserHistory.Builder builder = new UserHistory.Builder();
            for (int i = 0; i < loadedRows; i++) {
                  builder.addRow(Map.of());
            }
            return builder.build();
      }

      private QuietCloseable statistics(
                  UserHistory history,
                  long numGlobal,
                  long numUsers,
                  long globalObservations) {
            return statistics(history, DEFAULT_WINDOW, numGlobal, numUsers, globalObservations);
      }

      @FunctionalInterface
      private interface QuietCloseable extends AutoCloseable {
            @Override
            void close();
      }

      private QuietCloseable statistics(UserHistory history) {
            return statistics(history, DEFAULT_WINDOW, 100L, 10L, 0L);
      }

      private QuietCloseable statistics(
                  UserHistory history,
                  StatWindow window,
                  long numGlobal,
                  long numUsers,
                  long globalObservations) {
            MockedConstruction<LoginHistoryReader> readerMock = mockConstruction(
                        LoginHistoryReader.class,
                        (reader, constructionContext) -> {
                              if (window != null) {
                                    when(reader.loadUserHistory(
                                                anyString(), anyString(), any(StatWindow.class)))
                                                .thenReturn(history);
                              }
                        });

            MockedConstruction<GlobalStatsSnapshotLoader> loaderMock = mockConstruction(
                        GlobalStatsSnapshotLoader.class,
                        (loader, constructionContext) -> when(loader.loadSnapshot(
                                    anyString(), any(ReadSet.class)))
                                    .thenAnswer(invocation -> stubSnapshot(
                                                invocation.getArgument(1, ReadSet.class),
                                                window,
                                                numGlobal,
                                                numUsers,
                                                globalObservations)));

            return () -> {
                  loaderMock.close();
                  readerMock.close();
            };
      }

      private static GlobalStatsSnapshot stubSnapshot(
                  ReadSet readSet,
                  StatWindow window,
                  long numGlobal,
                  long numUsers,
                  long globalObservations) {
            GlobalStatsSnapshot.Builder builder = GlobalStatsSnapshot.builder(readSet);
            if (window != null) {
                  Map<FeatureKey, Long> observations = new EnumMap<>(FeatureKey.class);
                  for (FeatureKey key : FeatureKey.values()) {
                        observations.put(key, globalObservations);
                  }
                  builder.globalRow(new GlobalStatsSnapshot.GlobalRow(
                              window,
                              numGlobal,
                              numUsers,
                              observations));
            }
            for (NodeKey nodeKey : readSet.nodeKeys()) {
                  builder.putNodeCount(nodeKey, Math.max(0L, globalObservations));
            }
            for (ParentKey parentKey : readSet.parentKeys()) {
                  builder.putRawConditionalSum(parentKey, 1L);
            }
            for (FeatureKey distinctFeature : readSet.distinctFeatures()) {
                  builder.putDistinct(distinctFeature, 1L);
            }
            return builder.build();
      }

      private static StepSettingsResolver resolver(
                  RiskEngine mainEngine,
                  RiskEngine tofuEngine,
                  Thresholds mainThresholds,
                  TofuMode tofuMode,
                  Thresholds tofuThresholds) {
            RiskStepSettings defaults = new RiskStepSettings(
                        EngineKind.EXTEND,
                        mainThresholds,
                        tofuMode,
                        TOFU_THRESHOLD,
                        tofuThresholds);

            EnumMap<EngineKind, RiskEngine> engines = new EnumMap<>(EngineKind.class);
            engines.put(EngineKind.SIMPLE, tofuEngine);
            engines.put(EngineKind.EXTEND, mainEngine);
            engines.put(EngineKind.FNN, mainEngine);

            return new StepSettingsResolver(defaults, engines);
      }

      private RbaAuthenticator authenticator(
                  TofuMode tofuMode,
                  Thresholds mainThresholds,
                  Thresholds tofuThresholds,
                  boolean rttEnabled,
                  RbaFeatureExtractor featureExtractor) {
            return new RbaAuthenticator(
                        task -> task.run(session),
                        featureExtractor,
                        userAgent.component(),
                        geoIpComponent,
                        rttMeasurementProvider,
                        rttEnabled,
                        resolver(riskEngine, tofuEngine, mainThresholds, tofuMode, tofuThresholds),
                        MAX_HISTORY_ROWS);
      }

      private static ErrorThrottle configThrottle() {
            try {
                  Field field = RbaAuthenticator.class.getDeclaredField("CONFIG_THROTTLE");
                  field.setAccessible(true);
                  return (ErrorThrottle) field.get(null);
            } catch (ReflectiveOperationException e) {
                  throw new AssertionError(e);
            }
      }
}