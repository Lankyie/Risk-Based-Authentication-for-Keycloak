package de.jlu.rba.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;

import de.jlu.rba.geoIp.GeoIpComponent;
import de.jlu.rba.model.TofuMode;
import de.jlu.rba.rtt.RttMeasurementProvider;
import de.jlu.rba.userAgent.UserAgentAnalyzerComponent;

class RbaAuthenticatorTest {

    @AfterEach
    void clearWarnedRealms() throws Exception {
        var field = RbaAuthenticator.class
                .getDeclaredField("WARNED_REALMS");
        field.setAccessible(true);

        @SuppressWarnings("unchecked")
        var warnedRealms = (java.util.Set<String>) field.get(null);

        warnedRealms.clear();
    }

    @Test
    void doesNotWarnWhenHistoryWriterListenerIsConfigured() {
        RealmModel realm = mock(RealmModel.class);

        when(realm.getId()).thenReturn("realm-1");
        when(realm.getEventsListenersStream())
                .thenReturn(Stream.of(
                        "rba-history-writer",
                        "jboss-logging"));

        RbaAuthenticator authenticator = authenticator();

        assertDoesNotThrow(
                () -> invokeListenerCheck(authenticator, realm));
    }

    @Test
    void warnsWhenHistoryWriterListenerIsMissing() {
        RealmModel realm = mock(RealmModel.class);

        when(realm.getId()).thenReturn("realm-1");
        when(realm.getEventsListenersStream())
                .thenReturn(Stream.of("jboss-logging"));

        RbaAuthenticator authenticator = authenticator();

        assertDoesNotThrow(
                () -> invokeListenerCheck(authenticator, realm));
    }

    @Test
    void warnsOnlyOncePerRealm() {
        RealmModel realm = mock(RealmModel.class);

        when(realm.getId()).thenReturn("realm-1");
        when(realm.getEventsListenersStream())
                .thenReturn(Stream.of("jboss-logging"));

        RbaAuthenticator authenticator = authenticator();

        invokeListenerCheck(authenticator, realm);
        invokeListenerCheck(authenticator, realm);

        verify(realm, org.mockito.Mockito.times(1))
                .getEventsListenersStream();
    }

    private static void invokeListenerCheck(
            RbaAuthenticator authenticator,
            RealmModel realm) {

        try {
            var method = RbaAuthenticator.class
                    .getDeclaredMethod(
                            "warnIfHistoryWriterMissing",
                            RealmModel.class);

            method.setAccessible(true);
            method.invoke(authenticator, realm);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static RbaAuthenticator authenticator() {
        return new RbaAuthenticator(
                mock(RbaFeatureExtractor.class),
                mock(UserAgentAnalyzerComponent.class),
                mock(GeoIpComponent.class),
                mock(RttMeasurementProvider.class),
                100,
                TofuMode.LOG_ONLY,
                10);
    }
}