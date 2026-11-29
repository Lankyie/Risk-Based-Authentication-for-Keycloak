package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;

import de.jlu.rba.model.decision.TofuMode;
import de.jlu.rba.model.decision.TofuPolicy;
import de.jlu.rba.model.engine.RiskEngine;
import de.jlu.rba.model.engine.ScoringModel;

class RbaAuthenticatorTest {

        @AfterEach
        void clearWarnedRealms() {
                warnedRealms().clear();
        }

        @Test
        void rejectsNullScoringModel() {
                TofuPolicy policy = new TofuPolicy(TofuMode.LOG_AND_ALLOW, 12, mock(ScoringModel.class));
                assertThrows(NullPointerException.class,
                                () -> new RbaAuthenticator(null, null, null, null, false, null, policy, 10_000));
        }

        @Test
        void rejectsNullTofuPolicy() {
                assertThrows(NullPointerException.class, () -> new RbaAuthenticator(null, null, null, null, false,
                                mock(ScoringModel.class), null, 10_000));
        }

        @Test
        void rejectsNonPositiveMaxHistoryRows() {
                ScoringModel model = mock(ScoringModel.class);
                TofuPolicy policy = new TofuPolicy(TofuMode.LOG_AND_ALLOW, 12, model);
                for (int rows : new int[] { 0, -1, Integer.MIN_VALUE }) {
                        assertThrows(IllegalArgumentException.class,
                                        () -> new RbaAuthenticator(null, null, null, null, false, model, policy, rows),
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

        private static RbaAuthenticator authenticator() {
                ScoringModel scoringModel = mock(ScoringModel.class);
                when(scoringModel.engine()).thenReturn(mock(RiskEngine.class));
                return new RbaAuthenticator(null, null, null, null, false, scoringModel,
                                new TofuPolicy(TofuMode.LOG_AND_ALLOW, 12, scoringModel), 10_000);
        }
}