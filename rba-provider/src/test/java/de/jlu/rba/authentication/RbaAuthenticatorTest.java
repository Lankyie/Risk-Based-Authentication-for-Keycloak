package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;

import de.jlu.rba.model.RiskEngine;
import de.jlu.rba.model.ScoringModel;
import de.jlu.rba.model.TofuMode;

class RbaAuthenticatorTest {

        @AfterEach
        void clearWarnedRealms() {
                warnedRealms().clear();
        }

        @Test
        void warnsWhenRealmHasNotBeenCheckedBefore() {
                RealmModel realm = mock(RealmModel.class);

                when(realm.getId())
                                .thenReturn("realm-1");

                RbaAuthenticator authenticator = authenticator();

                assertDoesNotThrow(
                                () -> invokeListenerCheck(
                                                authenticator,
                                                realm));

                assertTrue(
                                warnedRealms().contains("realm-1"));

                verify(realm).getId();
        }

        @Test
        void warnsOnlyOncePerRealm() {
                RealmModel realm = mock(RealmModel.class);

                when(realm.getId())
                                .thenReturn("realm-1");

                RbaAuthenticator authenticator = authenticator();

                invokeListenerCheck(
                                authenticator,
                                realm);

                invokeListenerCheck(
                                authenticator,
                                realm);

                assertTrue(
                                warnedRealms().contains("realm-1"));

                verify(realm, times(2))
                                .getId();
        }

        @Test
        void tracksDifferentRealmsIndependently() {
                RealmModel firstRealm = mock(RealmModel.class);

                RealmModel secondRealm = mock(RealmModel.class);

                when(firstRealm.getId())
                                .thenReturn("realm-1");

                when(secondRealm.getId())
                                .thenReturn("realm-2");

                RbaAuthenticator authenticator = authenticator();

                invokeListenerCheck(
                                authenticator,
                                firstRealm);

                invokeListenerCheck(
                                authenticator,
                                secondRealm);

                assertTrue(
                                warnedRealms().contains("realm-1"));

                assertTrue(
                                warnedRealms().contains("realm-2"));

                verify(firstRealm).getId();
                verify(secondRealm).getId();
        }

        @Test
        void doesNotAddRealmMoreThanOnce() {
                RealmModel realm = mock(RealmModel.class);

                when(realm.getId())
                                .thenReturn("realm-1");

                RbaAuthenticator authenticator = authenticator();

                invokeListenerCheck(
                                authenticator,
                                realm);

                invokeListenerCheck(
                                authenticator,
                                realm);

                invokeListenerCheck(
                                authenticator,
                                realm);

                assertTrue(
                                warnedRealms().contains("realm-1"));

                assertTrue(
                                warnedRealms().stream()
                                                .filter("realm-1"::equals)
                                                .count() == 1);

                verify(realm, times(3))
                                .getId();
        }

        @Test
        void doesNotWarnAgainAfterRealmWasAlreadyRecorded() {
                warnedRealms().add("realm-1");

                RealmModel realm = mock(RealmModel.class);

                when(realm.getId())
                                .thenReturn("realm-1");

                RbaAuthenticator authenticator = authenticator();

                assertDoesNotThrow(
                                () -> invokeListenerCheck(
                                                authenticator,
                                                realm));

                assertTrue(
                                warnedRealms().contains("realm-1"));

                verify(realm).getId();
        }

        private static void invokeListenerCheck(
                        RbaAuthenticator authenticator,
                        RealmModel realm) {

                try {
                        var method = RbaAuthenticator.class.getDeclaredMethod(
                                        "warnIfHistoryWriterMissing",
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
                        Field field = RbaAuthenticator.class.getDeclaredField(
                                        "WARNED_REALMS");

                        field.setAccessible(true);

                        return (Set<String>) field.get(null);
                } catch (ReflectiveOperationException e) {
                        throw new AssertionError(e);
                }
        }

        private static RbaAuthenticator authenticator() {
                ScoringModel scoringModel = mock(ScoringModel.class);

                when(scoringModel.engine())
                                .thenReturn(mock(RiskEngine.class));

                return new RbaAuthenticator(
                                null,
                                null,
                                null,
                                null,
                                false,
                                scoringModel,
                                10_000,
                                TofuMode.OFF,
                                12);
        }
}