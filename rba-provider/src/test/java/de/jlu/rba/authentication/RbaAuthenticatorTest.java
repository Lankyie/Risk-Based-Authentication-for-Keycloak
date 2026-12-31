package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.common.ClientConnection;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.InOrder;

import com.maxmind.geoip2.exception.GeoIp2Exception;

import de.jlu.rba.authentication.StepSettingsResolver.ResolvedStep;
import de.jlu.rba.events.RbaEventListenerProvider;
import de.jlu.rba.geoip.GeoIpComponent;
import de.jlu.rba.model.decision.RbaOutcome;
import de.jlu.rba.model.decision.RiskDecision;
import de.jlu.rba.model.decision.Thresholds;
import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.RiskScore;
import de.jlu.rba.model.engine.ScoringModel;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.UserAgentFeatures;
import de.jlu.rba.persistence.TransactionRunner;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.useragent.UserAgentAnalyzer;
import de.jlu.rba.useragent.UserAgentAnalyzerComponent;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;

class RbaAuthenticatorTest {

        @AfterEach
        void clearWarnedRealms() {
                warnedRealms().clear();
        }

        @Test
        void rejectsNullResolver() {
                assertThrows(NullPointerException.class,
                                () -> new RbaAuthenticator(null, null, null, null, null, false, null, 10_000));
        }

        @Test
        void rejectsNonPositiveMaxHistoryRows() {
                StepSettingsResolver resolver = resolver(mock(RiskEngine.class), RiskStepSettings.BUILT_IN_DEFAULTS);
                TransactionRunner runner = task -> {
                };
                for (int rows : new int[] { 0, -1, Integer.MIN_VALUE }) {
                        assertThrows(IllegalArgumentException.class,
                                        () -> new RbaAuthenticator(runner, null, null, null, null, false, resolver,
                                                        rows),
                                        "maxHistoryRows " + rows);
                }
        }

        @Test
        void warnsWhenRealmHasNotBeenCheckedBefore() {
                RealmModel realm = mock(RealmModel.class);
                when(realm.getId()).thenReturn("realm-1");
                RbaAuthenticator authenticator = authenticator();
                assertDoesNotThrow(() -> invokeListenerCheck(authenticator, realm));
                assertTrue(warnedRealms().contains("realm-1"));
                verify(realm).getId();
        }

        @Test
        void warnsOnlyOncePerRealm() {
                RealmModel realm = mock(RealmModel.class);
                when(realm.getId()).thenReturn("realm-1");
                RbaAuthenticator authenticator = authenticator();
                invokeListenerCheck(authenticator, realm);
                invokeListenerCheck(authenticator, realm);
                assertTrue(warnedRealms().contains("realm-1"));
                verify(realm, times(2)).getId();
        }

        @Test
        void tracksDifferentRealmsIndependently() {
                RealmModel firstRealm = mock(RealmModel.class);
                RealmModel secondRealm = mock(RealmModel.class);
                when(firstRealm.getId()).thenReturn("realm-1");
                when(secondRealm.getId()).thenReturn("realm-2");
                RbaAuthenticator authenticator = authenticator();
                invokeListenerCheck(authenticator, firstRealm);
                invokeListenerCheck(authenticator, secondRealm);
                assertEquals(Set.of("realm-1", "realm-2"), Set.copyOf(warnedRealms()));
                verify(firstRealm).getId();
                verify(secondRealm).getId();
        }

        @Test
        void doesNotAddRealmMoreThanOnce() {
                RealmModel realm = mock(RealmModel.class);
                when(realm.getId()).thenReturn("realm-1");
                RbaAuthenticator authenticator = authenticator();
                invokeListenerCheck(authenticator, realm);
                invokeListenerCheck(authenticator, realm);
                invokeListenerCheck(authenticator, realm);
                assertEquals(1, warnedRealms().stream().filter("realm-1"::equals).count());
                verify(realm, times(3)).getId();
        }

        @Test
        void doesNotWarnAgainAfterRealmWasAlreadyRecorded() {
                warnedRealms().add("realm-1");
                RealmModel realm = mock(RealmModel.class);
                when(realm.getId()).thenReturn("realm-1");
                RbaAuthenticator authenticator = authenticator();
                assertDoesNotThrow(() -> invokeListenerCheck(authenticator, realm));
                assertTrue(warnedRealms().contains("realm-1"));
                verify(realm).getId();
        }

        @Test
        void concurrentChecksRecordRealmExactlyOnce() throws Exception {
                RealmModel realm = mock(RealmModel.class);
                when(realm.getId()).thenReturn("realm-1");
                RbaAuthenticator authenticator = authenticator();
                ExecutorService pool = Executors.newFixedThreadPool(16);
                CountDownLatch start = new CountDownLatch(1);
                List<Future<Object>> futures = new ArrayList<>();
                try {
                        for (int i = 0; i < 200; i++) {
                                futures.add(pool.submit(() -> {
                                        start.await();
                                        invokeListenerCheck(authenticator, realm);
                                        return null;
                                }));
                        }
                        start.countDown();
                        for (Future<Object> future : futures) {
                                future.get(10, TimeUnit.SECONDS);
                        }
                } finally {
                        pool.shutdownNow();
                }
                assertEquals(Set.of("realm-1"), Set.copyOf(warnedRealms()));
                verify(realm, times(200)).getId();
        }

        @Test
        void rejectForksWithPasswordFieldAndInvalidUserMessage() throws IOException, GeoIp2Exception {
                TestFixture fixture = new TestFixture(false);
                ScoringModel scoringModel = new ScoringModel(fixture.engine, new Thresholds(0.5, 0.9, true));
                ScoringModel tofuModel = new ScoringModel(fixture.engine, new Thresholds(0.5, 0.9, false));
                TofuPolicy tofuPolicy = mock(TofuPolicy.class);
                when(tofuPolicy.modeFor(any())).thenReturn(Optional.empty());
                when(tofuPolicy.scoringModel()).thenReturn(tofuModel);
                when(fixture.resolver.resolve(any())).thenReturn(new ResolvedStep(scoringModel, tofuPolicy));
                when(fixture.engine.score(any(), any(), any())).thenReturn(new RiskScore(0.99));

                fixture.authenticator.authenticate(fixture.context);

                assertFailsClosed(fixture.context, fixture.eventBuilder, RbaErrorCodes.RBA_REJECTED);
        }

        @Test
        void sourceUnavailableWithoutOtpForksWithUnavailableErrorCode() throws IOException, GeoIp2Exception {
                TestFixture fixture = new TestFixture(false);
                when(fixture.geoIpComponent.isAvailable()).thenReturn(false);

                fixture.authenticator.authenticate(fixture.context);

                assertFailsClosed(fixture.context, fixture.eventBuilder, RbaErrorCodes.RBA_SOURCE_UNAVAILABLE);
        }

        @Test
        void sourceUnavailableWithConfiguredOtpFallsBackToMfaWithoutRecordingFeatures()
                        throws IOException, GeoIp2Exception {
                TestFixture fixture = new TestFixture(true);
                when(fixture.geoIpComponent.isAvailable()).thenReturn(false);

                fixture.authenticator.authenticate(fixture.context);

                verify(fixture.eventBuilder).detail(
                                RbaAuthenticator.OUTCOME_DETAIL,
                                RbaOutcome.SOURCE_UNAVAILABLE.name());
                verify(fixture.eventBuilder).detail(
                                RbaAuthenticator.DECISION_DETAIL,
                                RiskDecision.MFA.name());
                verify(fixture.authSession).setAuthNote(
                                RbaAuthenticator.DECISION_NOTE,
                                RiskDecision.MFA.name());
                verify(fixture.context).success();

                verify(fixture.authSession, never())
                                .setUserSessionNote(eq(RbaEventListenerProvider.FEATURES_NOTE), any());
                verify(fixture.context, never()).forkWithErrorMessage(any());
                verify(fixture.context, never()).failure(any(AuthenticationFlowError.class));
                verify(fixture.context, never()).failure(any(AuthenticationFlowError.class), any());
        }

        @Test
        void getRequirementChoicesReturnsIndependentCopy() {
                RbaAuthenticatorFactory rbaFactory = new RbaAuthenticatorFactory();
                Requirement[] first = rbaFactory.getRequirementChoices();
                Requirement original = first[0];
                Requirement replacement = original == Requirement.REQUIRED
                                ? Requirement.ALTERNATIVE
                                : Requirement.REQUIRED;

                first[0] = replacement;

                Requirement[] second = rbaFactory.getRequirementChoices();
                assertEquals(original, second[0]);
        }

        private static void assertFailsClosed(
                        AuthenticationFlowContext context,
                        EventBuilder eventBuilder,
                        String expectedErrorCode) {
                InOrder inOrder = inOrder(eventBuilder, context);
                inOrder.verify(eventBuilder).error(expectedErrorCode);
                inOrder.verify(context).forkWithErrorMessage(argThat(message -> "password".equals(message.getField())
                                && "invalidUserMessage".equals(message.getMessage())));

                verify(context, never()).failure(any(AuthenticationFlowError.class));
                verify(context, never()).failure(any(AuthenticationFlowError.class), any());
                verify(context, never()).success();
        }

        private static void invokeListenerCheck(RbaAuthenticator authenticator, RealmModel realm) {
                try {
                        var method = RbaAuthenticator.class.getDeclaredMethod("warnIfHistoryWriterMissing",
                                        RealmModel.class);
                        method.setAccessible(true);
                        method.invoke(authenticator, realm);
                } catch (ReflectiveOperationException e) {
                        throw new AssertionError(e);
                }
        }

        @SuppressWarnings("unchecked")
        private static Set<String> warnedRealms() {
                try {
                        Field field = RbaAuthenticator.class.getDeclaredField("WARNED_REALMS");
                        field.setAccessible(true);
                        return (Set<String>) field.get(null);
                } catch (ReflectiveOperationException e) {
                        throw new AssertionError(e);
                }
        }

        private static StepSettingsResolver resolver(RiskEngine engine, RiskStepSettings defaults) {
                EnumMap<EngineKind, RiskEngine> engines = new EnumMap<>(EngineKind.class);
                for (EngineKind kind : EngineKind.values()) {
                        engines.put(kind, engine);
                }
                return new StepSettingsResolver(defaults, engines);
        }

        private static RbaAuthenticator authenticator() {
                RiskEngine engine = mock(RiskEngine.class);
                when(engine.modelId()).thenReturn("test-model");
                return new RbaAuthenticator(
                                task -> {
                                },
                                null,
                                null,
                                null,
                                null,
                                false,
                                resolver(engine, RiskStepSettings.BUILT_IN_DEFAULTS),
                                10_000);
        }

        private static final class TestFixture {
                final KeycloakSession session = mock(KeycloakSession.class);
                final RealmModel realm = mock(RealmModel.class);
                final UserModel user = mock(UserModel.class);
                final SubjectCredentialManager credentialManager = mock(SubjectCredentialManager.class);
                final AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
                final AuthenticationExecutionModel execution = mock(AuthenticationExecutionModel.class);
                final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
                final ClientConnection connection = mock(ClientConnection.class);
                final EventBuilder eventBuilder = mock(EventBuilder.class);
                final RbaFeatureExtractor featureExtractor = mock(RbaFeatureExtractor.class);
                final UserAgentAnalyzerComponent userAgentComponent = mock(UserAgentAnalyzerComponent.class);
                final UserAgentAnalyzer userAgentAnalyzer = mock(UserAgentAnalyzer.class);
                final GeoIpComponent geoIpComponent = mock(GeoIpComponent.class);
                final RttMeasurementProvider rttMeasurementProvider = mock(RttMeasurementProvider.class);
                final RiskEngine engine = mock(RiskEngine.class);
                final StepSettingsResolver resolver = mock(StepSettingsResolver.class);
                final RbaAuthenticator authenticator;
                final JpaConnectionProvider jpaConnectionProvider = mock(JpaConnectionProvider.class);
                final EntityManager entityManager = mock(EntityManager.class);
                @SuppressWarnings("unchecked")
                final TypedQuery<Object> typedQuery = mock(TypedQuery.class);
                final jakarta.persistence.Query nativeQuery = mock(jakarta.persistence.Query.class);

                TestFixture(boolean otpConfigured) throws IOException, GeoIp2Exception {
                        when(execution.getId()).thenReturn("exec-1");
                        when(context.getExecution()).thenReturn(execution);
                        when(context.getSession()).thenReturn(session);
                        when(context.getRealm()).thenReturn(realm);
                        when(context.getUser()).thenReturn(user);
                        when(context.getAuthenticationSession()).thenReturn(authSession);
                        when(context.getConnection()).thenReturn(connection);
                        when(context.getEvent()).thenReturn(eventBuilder);
                        when(context.getAuthenticatorConfig()).thenReturn(null);

                        when(realm.getId()).thenReturn("realm-1");
                        when(realm.getName()).thenReturn("realm-1");
                        when(realm.isEventsEnabled()).thenReturn(true);
                        when(realm.getEventsListenersStream()).thenAnswer(inv -> Stream.of("rba-history-writer"));

                        when(user.getId()).thenReturn("user-1");
                        when(user.credentialManager()).thenReturn(credentialManager);
                        when(credentialManager.isConfiguredFor(OTPCredentialModel.TYPE)).thenReturn(otpConfigured);

                        when(connection.getRemoteAddr()).thenReturn("198.51.100.10");
                        when(featureExtractor.extractUserAgent(session)).thenReturn("Mozilla/5.0");
                        when(featureExtractor.normalizeIpAddress("198.51.100.10")).thenReturn("198.51.100.10");

                        when(userAgentComponent.getAnalyzer()).thenReturn(userAgentAnalyzer);
                        when(userAgentAnalyzer.analyze("Mozilla/5.0")).thenReturn(UserAgentFeatures.unresolved());

                        when(geoIpComponent.isAvailable()).thenReturn(true);
                        when(geoIpComponent.getCountryCode(any())).thenReturn(FeatureValues.UNRESOLVED);
                        when(geoIpComponent.getAsn(any())).thenReturn(FeatureValues.UNRESOLVED);

                        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpaConnectionProvider);
                        when(jpaConnectionProvider.getEntityManager()).thenReturn(entityManager);
                        when(entityManager.createQuery(anyString(), any())).thenReturn((TypedQuery) typedQuery);
                        when(typedQuery.setParameter(anyString(), any())).thenReturn(typedQuery);
                        when(typedQuery.setMaxResults(anyInt())).thenReturn(typedQuery);
                        when(typedQuery.getResultList()).thenReturn(Collections.emptyList());

                        when(engine.modelId()).thenReturn("test-model");
                        ScoringModel defaultModel = new ScoringModel(engine, new Thresholds(0.5, 0.8, false));
                        TofuPolicy defaultTofu = new TofuPolicy(TofuMode.REQUIRE_MFA, 12, defaultModel);
                        when(resolver.resolve(any())).thenReturn(new ResolvedStep(defaultModel, defaultTofu));

                        when(entityManager.createNativeQuery(anyString())).thenReturn(nativeQuery);
                        when(nativeQuery.setParameter(anyString(), any())).thenReturn(nativeQuery);
                        when(nativeQuery.setParameter(anyInt(), any())).thenReturn(nativeQuery);
                        when(nativeQuery.setMaxResults(anyInt())).thenReturn(nativeQuery);
                        when(nativeQuery.getResultList()).thenReturn(Collections.emptyList());

                        this.authenticator = new RbaAuthenticator(
                                        task -> task.run(session),
                                        featureExtractor,
                                        userAgentComponent,
                                        geoIpComponent,
                                        rttMeasurementProvider,
                                        false,
                                        this.resolver,
                                        10_000);
                }
        }
}