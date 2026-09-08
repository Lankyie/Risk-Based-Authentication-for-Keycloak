package de.jlu.rba.events;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.mockito.ArgumentCaptor;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.LoginContextFixtures;
import de.jlu.rba.persistence.LoginContextCodec;
import de.jlu.rba.persistence.RbaLoginHistoryEntity;
import jakarta.persistence.EntityManager;

class RbaEventListenerProviderTest {

    private static final String REALM_ID = "realm-a";
    private static final String USER_ID = "user-1";
    private static final String SESSION_ID = "session-1";
    private static final Instant TS = Instant.ofEpochMilli(1_700_000_000_000L);

    private KeycloakSession session;
    private EntityManager em;
    private UserSessionModel userSession;
    private RbaEventListenerProvider listener;

    @BeforeEach
    void setUp() {
        session = mock(KeycloakSession.class);
        em = mock(EntityManager.class);
        userSession = mock(UserSessionModel.class);

        JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);
        when(jpa.getEntityManager()).thenReturn(em);
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);

        RealmModel realm = mock(RealmModel.class);
        RealmProvider realms = mock(RealmProvider.class);
        when(realms.getRealm(REALM_ID)).thenReturn(realm);
        when(session.realms()).thenReturn(realms);

        UserSessionProvider sessions = mock(UserSessionProvider.class);
        when(sessions.getUserSession(realm, SESSION_ID)).thenReturn(userSession);
        when(session.sessions()).thenReturn(sessions);

        listener = new RbaEventListenerProvider(session);
    }

    @Test
    void writesHistoryRowFromNote() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersisted();
        assertEquals(REALM_ID, entity.getRealmId());
        assertEquals(USER_ID, entity.getUserId());
        assertEquals("ip-1", entity.getIpAddress());
        assertEquals("DE", entity.getIpCountry());
        assertEquals("asn-1", entity.getIpAsn());
        assertEquals("ua-1", entity.getUaString());
        assertEquals(TS.toEpochMilli(), entity.getTimestamp());
    }

    @Test
    void setsUserAgentSurrogateOnTheWrittenRow() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        assertEquals(FeatureKey.UA_STRING.toAggregateValue("ua-1"),
                capturePersisted().getUaStringSurrogate());
    }

    @Test
    void ignoresNonLoginEvents() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        for (EventType type : new EventType[] {
                EventType.LOGIN_ERROR, EventType.LOGOUT, EventType.REGISTER,
                EventType.REFRESH_TOKEN, EventType.CODE_TO_TOKEN }) {
            listener.onEvent(event(type, SESSION_ID, REALM_ID, USER_ID));
        }

        verify(em, never()).persist(any());
    }

    @Test
    void ignoresLoginWithoutSessionId() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(event(EventType.LOGIN, null, REALM_ID, USER_ID));

        verify(em, never()).persist(any());
    }

    @Test
    void ignoresLoginWhenUserSessionIsGone() {
        when(session.sessions().getUserSession(any(), anyString())).thenReturn(null);

        listener.onEvent(loginEvent());

        verify(em, never()).persist(any());
    }

    @Test
    void ignoresLoginWithoutNote() {
        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE)).thenReturn(null);

        listener.onEvent(loginEvent());

        verify(em, never()).persist(any());
    }

    @Test
    void ignoresLoginWithEmptyNote() {
        withNote("");

        listener.onEvent(loginEvent());

        verify(em, never()).persist(any());
    }

    @Test
    void identityComesFromEventNotFromNote() {
        String foreignNote = LoginContextCodec.encode(LoginContextFixtures
                .builder("attacker-realm", "attacker-user").ip("ip-evil").timestamp(TS).build());
        withNote(foreignNote);

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersisted();
        assertEquals(REALM_ID, entity.getRealmId());
        assertEquals(USER_ID, entity.getUserId());
    }

    @Test
    void survivesUserAgentContainingSeparators() {
        String nasty = "Mozilla/5.0 | injected | " + "\u0000\n\"'\\";
        withNote(LoginContextCodec.encode(LoginContextFixtures
                .builder(REALM_ID, USER_ID).userAgent(nasty).browser("Firefox").timestamp(TS).build()));

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersisted();
        assertEquals(nasty, entity.getUaString());
        assertEquals("Firefox", entity.getUaBrowser());
    }

    @Test
    void doesNotWriteOnMalformedNote() {
        withNote("garbage|not|a|valid|note");

        listener.onEvent(loginEvent());

        verify(em, never()).persist(any());
    }

    @Test
    void doesNotThrowOnMalformedNote() {
        withNote("garbage");

        assertDoesNotThrow(() -> listener.onEvent(loginEvent()));
    }

    @Test
    void doesNotThrowWhenPersistFails() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));
        doThrow(new IllegalStateException("db down")).when(em).persist(any());

        assertDoesNotThrow(() -> listener.onEvent(loginEvent()));
    }

    @Test
    void doesNotThrowWhenEntityManagerIsUnavailable() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));
        when(session.getProvider(JpaConnectionProvider.class))
                .thenThrow(new IllegalStateException("no jpa provider"));

        assertDoesNotThrow(() -> listener.onEvent(loginEvent()));
    }

    @Test
    void writesExactlyOneRowPerLoginEvent() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        verify(em).persist(any());
    }

    @Test
    void removesNoteAfterWriting() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));
        listener.onEvent(loginEvent());
        verify(userSession).removeNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    @Test
    void writesOnlyOnceForRepeatedLoginEventsOnTheSameSession() {
        String encoded = note("ip-1", "DE", "asn-1", "ua-1");
        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE))
                .thenReturn(encoded, (String) null);

        listener.onEvent(loginEvent());
        listener.onEvent(loginEvent());
        listener.onEvent(loginEvent());

        verify(em, times(1)).persist(any());
    }

    @Test
    void keepsNoteWhenPersistFails() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));
        doThrow(new IllegalStateException("db down")).when(em).persist(any());

        listener.onEvent(loginEvent());

        verify(userSession, never()).removeNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    private void withNote(String encoded) {
        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE)).thenReturn(encoded);
    }

    private String note(String ip, String country, String asn, String userAgent) {
        return LoginContextCodec.encode(LoginContextFixtures.builder(REALM_ID, USER_ID)
                .ip(ip).country(country).asn(asn).userAgent(userAgent).timestamp(TS).build());
    }

    private Event loginEvent() {
        return event(EventType.LOGIN, SESSION_ID, REALM_ID, USER_ID);
    }

    private Event event(EventType type, String sessionId, String realmId, String userId) {
        Event event = mock(Event.class);
        when(event.getType()).thenReturn(type);
        when(event.getSessionId()).thenReturn(sessionId);
        when(event.getRealmId()).thenReturn(realmId);
        when(event.getUserId()).thenReturn(userId);
        return event;
    }

    private RbaLoginHistoryEntity capturePersisted() {
        ArgumentCaptor<Object> captor = ArgumentCaptor.forClass(Object.class);
        verify(em).persist(captor.capture());
        return (RbaLoginHistoryEntity) captor.getValue();
    }
}