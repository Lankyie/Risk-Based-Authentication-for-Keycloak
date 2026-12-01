package de.jlu.rba.events;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.common.ClientConnection;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.events.Event;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.tracing.NoopTracingProvider;
import org.keycloak.tracing.TracingProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;

import de.jlu.rba.authentication.RbaErrorCodes;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.persistence.LoginContextCodec;
import de.jlu.rba.persistence.LoginContextFixtures;
import de.jlu.rba.persistence.LoginFailureWriter;
import de.jlu.rba.persistence.RbaLoginFailureEntity;
import de.jlu.rba.persistence.RbaLoginHistoryEntity;
import jakarta.persistence.EntityManager;

class RbaEventListenerProviderTest {

    private static final String REALM_ID = "realm-a";
    private static final String USER_ID = "user-1";
    private static final String SESSION_ID = "session-1";
    private static final String IP_ADDRESS = "192.0.2.10";
    private static final Instant TS = Instant.ofEpochMilli(1_700_000_000_000L);
    private static final String UNRESOLVED = "__unresolved__";
    private static final String HISTORY_WRITER_ID = "rba-history-writer";

    private KeycloakSession session;
    private EntityManager em;
    private UserSessionModel userSession;
    private KeycloakContext context;
    private ClientConnection connection;
    private RbaEventListenerProvider listener;
    private RealmModel realm;

    @BeforeEach
    void setUp() {
        session = mock(KeycloakSession.class);
        em = mock(EntityManager.class);
        userSession = mock(UserSessionModel.class);
        context = mock(KeycloakContext.class);
        connection = mock(ClientConnection.class);
        realm = mock(RealmModel.class);

        JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);
        when(jpa.getEntityManager()).thenReturn(em);
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);

        RealmProvider realms = mock(RealmProvider.class);
        when(realms.getRealm(REALM_ID)).thenReturn(realm);
        when(session.realms()).thenReturn(realms);

        UserSessionProvider sessions = mock(UserSessionProvider.class);
        when(sessions.getUserSession(realm, SESSION_ID)).thenReturn(userSession);
        when(session.sessions()).thenReturn(sessions);

        when(session.getContext()).thenReturn(context);
        when(context.getConnection()).thenReturn(connection);

        listener = new RbaEventListenerProvider(session, task -> task.run(session));
    }

    @Test
    void writesHistoryRowFromNote() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersistedHistory();

        assertEquals(REALM_ID, entity.getRealmId());
        assertEquals(USER_ID, entity.getUserId());
        assertEquals("ip-1", entity.getIpAddress());
        assertEquals("DE", entity.getIpCountry());
        assertEquals("asn-1", entity.getIpAsn());
        assertEquals("ua-1", entity.getUaString());
        assertEquals(TS.toEpochMilli(), entity.getTimestamp());
        assertEquals("42", entity.getRttRaw());
        assertEquals("25", entity.getRttBucket());
    }

    @Test
    void setsUserAgentSurrogateOnWrittenHistoryRow() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersistedHistory();

        assertEquals(
                FeatureKey.UA_STRING.toAggregateValue("ua-1"),
                entity.getUaStringSurrogate());
    }

    @Test
    void ignoresNonLoginEvents() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        for (EventType type : new EventType[] {
                EventType.LOGOUT,
                EventType.REGISTER,
                EventType.REFRESH_TOKEN,
                EventType.CODE_TO_TOKEN }) {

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
        when(session.sessions().getUserSession(realm, SESSION_ID))
                .thenReturn(null);

        listener.onEvent(loginEvent());

        verify(em, never()).persist(any());
    }

    @Test
    void ignoresLoginWithoutNote() {
        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE))
                .thenReturn(null);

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
        String foreignNote = LoginContextCodec.encode(
                LoginContextFixtures
                        .builder("attacker-realm", "attacker-user")
                        .ip("ip-evil")
                        .rtt("42", "25")
                        .timestamp(TS)
                        .build());

        withNote(foreignNote);

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersistedHistory();

        assertEquals(REALM_ID, entity.getRealmId());
        assertEquals(USER_ID, entity.getUserId());
    }

    @Test
    void survivesUserAgentContainingSeparators() {
        String nasty = "Mozilla/5.0 | injected | \u0000\n\"'\\";
        withNote(LoginContextCodec.encode(
                LoginContextFixtures
                        .builder(REALM_ID, USER_ID)
                        .userAgent(nasty)
                        .browser("Firefox")
                        .timestamp(TS)
                        .build()));

        listener.onEvent(loginEvent());

        RbaLoginHistoryEntity entity = capturePersistedHistory();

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

        doThrow(new IllegalStateException("db down"))
                .when(em)
                .persist(any(RbaLoginHistoryEntity.class));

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
    void writesExactlyOneHistoryRowPerLoginEvent() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        verify(em).persist(any(RbaLoginHistoryEntity.class));
    }

    @Test
    void removesNoteAfterWriting() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        listener.onEvent(loginEvent());

        verify(userSession)
                .removeNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    @Test
    void writesOnlyOnceForRepeatedLoginEventsOnSameSession() {
        String encoded = note("ip-1", "DE", "asn-1", "ua-1");

        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE))
                .thenReturn(encoded, (String) null);

        listener.onEvent(loginEvent());
        listener.onEvent(loginEvent());
        listener.onEvent(loginEvent());

        verify(em, times(1)).persist(any(RbaLoginHistoryEntity.class));
    }

    @Test
    void keepsNoteWhenHistoryPersistFails() {
        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        doThrow(new IllegalStateException("db down"))
                .when(em)
                .persist(any(RbaLoginHistoryEntity.class));

        listener.onEvent(loginEvent());

        verify(userSession, never())
                .removeNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    @Test
    void writesLoginFailureToSeparateFailureTable() {
        withRemoteIp(IP_ADDRESS);

        listener.onEvent(loginErrorEvent());

        RbaLoginFailureEntity entity = capturePersistedFailure();

        assertEquals(REALM_ID, entity.getRealmId());
        assertEquals(USER_ID, entity.getUserId());
        assertEquals(IP_ADDRESS, entity.getIpAddress());
        assertEquals(TS.toEpochMilli(), entity.getTimestamp());
    }

    @Test
    void loginFailureDoesNotWriteLoginHistory() {
        withRemoteIp(IP_ADDRESS);

        listener.onEvent(loginErrorEvent());

        verify(em, never()).persist(any(RbaLoginHistoryEntity.class));
        verify(em).persist(any(RbaLoginFailureEntity.class));
    }

    @Test
    void loginFailureDoesNotRequireSessionId() {
        withRemoteIp(IP_ADDRESS);

        listener.onEvent(
                event(EventType.LOGIN_ERROR, null, REALM_ID, USER_ID));

        verify(em).persist(any(RbaLoginFailureEntity.class));
    }

    @Test
    void loginFailureDoesNotRequireUserSession() {
        withRemoteIp(IP_ADDRESS);

        when(session.sessions().getUserSession(realm, SESSION_ID))
                .thenReturn(null);

        listener.onEvent(loginErrorEvent());

        verify(em).persist(any(RbaLoginFailureEntity.class));
    }

    @Test
    void loginFailureUsesRemoteAddressFromSessionContext() {
        withRemoteIp(IP_ADDRESS);

        listener.onEvent(loginErrorEvent());

        RbaLoginFailureEntity entity = capturePersistedFailure();

        assertEquals(IP_ADDRESS, entity.getIpAddress());
    }

    @Test
    void loginFailureWithUnknownUserIsIgnored() {
        listener.onEvent(
                event(EventType.LOGIN_ERROR, null, REALM_ID, null));

        verify(em, never()).persist(any());
    }

    @Test
    void loginFailureDoesNotUseHistoryFeatures() {
        withNote(note("trusted-ip", "DE", "asn-1", "trusted-ua"));
        withRemoteIp(IP_ADDRESS);

        listener.onEvent(loginErrorEvent());

        RbaLoginFailureEntity entity = capturePersistedFailure();

        assertEquals(IP_ADDRESS, entity.getIpAddress());
        verify(userSession, never())
                .getNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    @Test
    void loginFailureSurvivesMissingContext() {
        when(session.getContext()).thenReturn(null);

        assertDoesNotThrow(() -> listener.onEvent(loginErrorEvent()));

        RbaLoginFailureEntity entity = capturePersistedFailure();

        assertEquals(UNRESOLVED, entity.getIpAddress());
    }

    @Test
    void loginFailureSurvivesMissingConnection() {
        when(context.getConnection()).thenReturn(null);

        assertDoesNotThrow(() -> listener.onEvent(loginErrorEvent()));

        RbaLoginFailureEntity entity = capturePersistedFailure();

        assertEquals(UNRESOLVED, entity.getIpAddress());
    }

    @Test
    void loginFailureSurvivesMissingRemoteAddress() {
        when(connection.getRemoteAddr()).thenReturn(null);

        assertDoesNotThrow(() -> listener.onEvent(loginErrorEvent()));

        RbaLoginFailureEntity entity = capturePersistedFailure();

        assertEquals(UNRESOLVED, entity.getIpAddress());
    }

    @Test
    void doesNotThrowWhenFailurePersistFails() {
        withRemoteIp(IP_ADDRESS);

        doThrow(new IllegalStateException("db down"))
                .when(em)
                .persist(any(RbaLoginFailureEntity.class));

        assertDoesNotThrow(() -> listener.onEvent(loginErrorEvent()));
    }

    @Test
    void loginFailureDoesNotRequireSessionNote() {
        withRemoteIp(IP_ADDRESS);
        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE))
                .thenReturn(null);

        listener.onEvent(loginErrorEvent());

        verify(em).persist(any(RbaLoginFailureEntity.class));
    }

    @Test
    void listenerFiresWhenSaveEventsIsDisabled() {
        KeycloakSessionFactory sessionFactory = mock(KeycloakSessionFactory.class);
        EventListenerProviderFactory listenerFactory = mock(EventListenerProviderFactory.class);

        when(realm.isEventsEnabled()).thenReturn(false);
        when(realm.getEventsListenersStream())
                .thenReturn(Stream.of(HISTORY_WRITER_ID));
        when(realm.getEnabledEventTypesStream())
                .thenReturn(Stream.empty());
        when(realm.getId()).thenReturn(REALM_ID);

        when(listenerFactory.getId())
                .thenReturn(HISTORY_WRITER_ID);
        when(listenerFactory.isGlobal())
                .thenReturn(false);

        when(session.getKeycloakSessionFactory())
                .thenReturn(sessionFactory);
        when(session.getProvider(TracingProvider.class))
                .thenReturn(new NoopTracingProvider());
        when(session.getProvider(
                EventListenerProvider.class,
                HISTORY_WRITER_ID))
                .thenReturn(listener);

        when(sessionFactory.getProviderFactoriesStream(
                EventListenerProvider.class))
                .thenReturn(Stream.of(listenerFactory));

        withNote(note("ip-1", "DE", "asn-1", "ua-1"));

        new EventBuilder(realm, session)
                .event(EventType.LOGIN)
                .user(USER_ID)
                .session(SESSION_ID)
                .success();

        verify(em).persist(any(RbaLoginHistoryEntity.class));
    }

    @Test
    void transactionFailureKeepsFeaturesNote() {
        TransactionRunner failingRunner = task -> {
            throw new RuntimeException("db down");
        };

        RbaEventListenerProvider listener = new RbaEventListenerProvider(session, failingRunner);

        withNote(note(
                "81.2.69.160",
                "DE",
                "AS12345",
                "Mozilla/5.0"));

        assertDoesNotThrow(() -> listener.onEvent(loginEvent()));

        verify(userSession, never())
                .removeNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    @Test
    void historyUsesRunnerSessionEntityManager() {
        KeycloakSession innerSession = mock(KeycloakSession.class);
        EntityManager innerEm = mock(EntityManager.class);
        JpaConnectionProvider innerJpa = mock(JpaConnectionProvider.class);

        when(innerSession.getProvider(JpaConnectionProvider.class))
                .thenReturn(innerJpa);
        when(innerJpa.getEntityManager()).thenReturn(innerEm);

        TransactionRunner runner = task -> task.run(innerSession);

        RbaEventListenerProvider listener = new RbaEventListenerProvider(session, runner);

        withNote(note(
                "81.2.69.160",
                "DE",
                "AS12345",
                "Mozilla/5.0"));

        assertDoesNotThrow(() -> listener.onEvent(loginEvent()));

        verify(innerEm).persist(any(RbaLoginHistoryEntity.class));
        verify(em, never()).persist(any(RbaLoginHistoryEntity.class));

        verify(userSession)
                .removeNote(RbaEventListenerProvider.FEATURES_NOTE);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            RbaErrorCodes.RBA_REJECTED,
            RbaErrorCodes.RBA_SOURCE_UNAVAILABLE
    })
    void recordLoginFailureSkipsRbaErrors(String errorCode) {
        Event event = new Event();
        event.setType(EventType.LOGIN_ERROR);
        event.setRealmId(REALM_ID);
        event.setUserId(USER_ID);
        event.setError(errorCode);
        event.setTime(1_700_000_000_000L);

        try (MockedConstruction<LoginFailureWriter> writerConstruction = mockConstruction(LoginFailureWriter.class)) {
            listener.onEvent(event);

            assertEquals(0, writerConstruction.constructed().size());
        }

        verify(session, never()).getProvider(JpaConnectionProvider.class);
    }

    private void withNote(String encoded) {
        when(userSession.getNote(RbaEventListenerProvider.FEATURES_NOTE))
                .thenReturn(encoded);
    }

    private void withRemoteIp(String ipAddress) {
        when(connection.getRemoteAddr()).thenReturn(ipAddress);
    }

    private String note(
            String ip,
            String country,
            String asn,
            String userAgent) {

        return LoginContextCodec.encode(
                LoginContextFixtures
                        .builder(REALM_ID, USER_ID)
                        .ip(ip)
                        .country(country)
                        .asn(asn)
                        .userAgent(userAgent)
                        .rtt("42", "25")
                        .timestamp(TS)
                        .build());
    }

    private Event loginEvent() {
        return event(
                EventType.LOGIN,
                SESSION_ID,
                REALM_ID,
                USER_ID);
    }

    private Event loginErrorEvent() {
        return event(
                EventType.LOGIN_ERROR,
                null,
                REALM_ID,
                USER_ID);
    }

    private Event event(
            EventType type,
            String sessionId,
            String realmId,
            String userId) {

        Event event = mock(Event.class);

        when(event.getType()).thenReturn(type);
        when(event.getSessionId()).thenReturn(sessionId);
        when(event.getRealmId()).thenReturn(realmId);
        when(event.getUserId()).thenReturn(userId);
        when(event.getTime()).thenReturn(TS.toEpochMilli());

        return event;
    }

    private RbaLoginHistoryEntity capturePersistedHistory() {
        ArgumentCaptor<RbaLoginHistoryEntity> captor = ArgumentCaptor.forClass(RbaLoginHistoryEntity.class);

        verify(em).persist(captor.capture());

        return captor.getValue();
    }

    private RbaLoginFailureEntity capturePersistedFailure() {
        ArgumentCaptor<RbaLoginFailureEntity> captor = ArgumentCaptor.forClass(RbaLoginFailureEntity.class);

        verify(em).persist(captor.capture());

        return captor.getValue();
    }
}