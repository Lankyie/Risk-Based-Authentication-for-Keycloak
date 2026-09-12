package de.jlu.rba.events;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.mockito.ArgumentCaptor;

import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;

class RbaModelEventListenerTest {

        private KeycloakSession session;
        private EntityManager entityManager;
        private JpaConnectionProvider jpaConnectionProvider;
        private RealmModel realm;
        private UserModel user;
        private RbaModelEventListener listener;

        @BeforeEach
        void setUp() {
                session = mock(KeycloakSession.class);
                entityManager = mock(EntityManager.class);
                jpaConnectionProvider = mock(JpaConnectionProvider.class);
                realm = mock(RealmModel.class);
                user = mock(UserModel.class);

                Query query = mock(Query.class);

                when(session.getProvider(JpaConnectionProvider.class))
                                .thenReturn(jpaConnectionProvider);

                when(jpaConnectionProvider.getEntityManager())
                                .thenReturn(entityManager);

                when(entityManager.createNativeQuery(any(String.class)))
                                .thenReturn(query);

                when(query.setParameter("realmId", "realm-1"))
                                .thenReturn(query);

                when(query.setParameter("userId", "user-1"))
                                .thenReturn(query);

                listener = new RbaModelEventListener();
        }

        @Test
        void onEvent_RealmRemoved_TriggersFullCleanup() {
                String realmId = "realm-1";

                when(realm.getId()).thenReturn(realmId);

                RealmModel.RealmRemovedEvent event = mock(RealmModel.RealmRemovedEvent.class);

                when(event.getKeycloakSession()).thenReturn(session);
                when(event.getRealm()).thenReturn(realm);

                listener.onEvent(event);

                ArgumentCaptor<String> queryCaptor = ArgumentCaptor.forClass(String.class);

                verify(entityManager, times(5))
                                .createNativeQuery(queryCaptor.capture());

                List<String> queries = queryCaptor.getAllValues();

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_STAT_NODE")));

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_STAT_PARENT")));

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_STAT_GLOBAL")));

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_LOGIN_HISTORY")));

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_LOGIN_FAILURE")));
        }

        @Test
        void onEvent_UserRemoved_TriggersUserHistoryCleanup() {
                String realmId = "realm-1";
                String userId = "user-1";

                when(realm.getId()).thenReturn(realmId);
                when(user.getId()).thenReturn(userId);

                UserModel.UserRemovedEvent event = mock(UserModel.UserRemovedEvent.class);

                when(event.getKeycloakSession()).thenReturn(session);
                when(event.getRealm()).thenReturn(realm);
                when(event.getUser()).thenReturn(user);

                listener.onEvent(event);

                ArgumentCaptor<String> queryCaptor = ArgumentCaptor.forClass(String.class);

                verify(entityManager, times(2))
                                .createNativeQuery(queryCaptor.capture());

                List<String> queries = queryCaptor.getAllValues();

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_LOGIN_HISTORY")));

                assertTrue(queries.stream()
                                .anyMatch(query -> query.contains("RBA_LOGIN_FAILURE")));
        }

        @Test
        void onEvent_UserRemoved_WithNullRealm_DoesNothing() {
                UserModel.UserRemovedEvent event = mock(UserModel.UserRemovedEvent.class);

                when(event.getKeycloakSession()).thenReturn(session);
                when(event.getRealm()).thenReturn(null);
                when(event.getUser()).thenReturn(user);

                assertDoesNotThrow(() -> listener.onEvent(event));

                verify(entityManager, never())
                                .createNativeQuery(any(String.class));
        }
}