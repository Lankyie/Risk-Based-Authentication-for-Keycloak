package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import de.jlu.rba.events.RbaModelEventListener;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import jakarta.persistence.TypedQuery;

@ExtendWith(MockitoExtension.class)
class RbaDataCleanerTest {

        @Mock
        private EntityManager entityManager;

        @Mock
        private Query query;

        private RbaDataCleaner cleaner;

        @BeforeEach
        void setUp() {
                cleaner = new RbaDataCleaner(entityManager);
        }

        @Test
        @DisplayName("deleteRealmData MUST execute delete queries for ALL five tables explicitly")
        void deleteRealmData_DeletesAllTables() {
                String targetRealm = "target-realm-123";

                when(entityManager.createNativeQuery(anyString())).thenReturn(query);
                when(query.setParameter(anyString(), any())).thenReturn(query);
                when(query.executeUpdate()).thenReturn(5);

                cleaner.deleteRealmData(targetRealm);

                ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);

                verify(entityManager, times(5))
                                .createNativeQuery(sqlCaptor.capture());

                verify(query, times(5))
                                .setParameter("realmId", targetRealm);

                verify(query, times(5))
                                .executeUpdate();

                List<String> executedQueries = sqlCaptor.getAllValues();

                List<String> expectedTables = List.of(
                                "RBA_STAT_NODE",
                                "RBA_STAT_PARENT",
                                "RBA_STAT_GLOBAL",
                                "RBA_LOGIN_HISTORY",
                                "RBA_LOGIN_FAILURE");

                for (String table : expectedTables) {
                        boolean tableFound = executedQueries.stream()
                                        .anyMatch(q -> q.contains(table));

                        assertTrue(
                                        tableFound,
                                        "CRITICAL DATA RETENTION VIOLATION: Cleanup missed required table ["
                                                        + table + "]");
                }
        }

        @Test
        @DisplayName("deleteUserHistory MUST target only the specific user and realm")
        void deleteUserHistory_StrictScopeCheck() {
                String realmId = "realm-abc";
                String userId = "user-789";

                when(entityManager.createNativeQuery(anyString()))
                                .thenReturn(query);

                when(query.setParameter(anyString(), any()))
                                .thenReturn(query);

                when(query.executeUpdate())
                                .thenReturn(1);

                cleaner.deleteUserHistory(realmId, userId);

                ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);

                verify(entityManager, times(2))
                                .createNativeQuery(sqlCaptor.capture());

                verify(query, times(2))
                                .setParameter("realmId", realmId);

                verify(query, times(2))
                                .setParameter("userId", userId);

                verify(query, times(2))
                                .executeUpdate();

                List<String> executedSql = sqlCaptor.getAllValues();

                assertEquals(2, executedSql.size());

                assertTrue(
                                executedSql.stream().anyMatch(sql -> sql.contains("RBA_LOGIN_HISTORY")),
                                "EXECUTION ERROR: User cleanup must delete login history!");

                assertTrue(
                                executedSql.stream().anyMatch(sql -> sql.contains("RBA_LOGIN_FAILURE")),
                                "EXECUTION ERROR: User cleanup must delete login failures!");

                for (String sql : executedSql) {
                        assertTrue(
                                        sql.contains("REALM_ID = :realmId"),
                                        "CRITICAL SCOPE LEAK: Query missing REALM_ID boundary!");

                        assertTrue(
                                        sql.contains("USER_ID = :userId"),
                                        "CRITICAL SCOPE LEAK: Query missing USER_ID boundary!");
                }
        }

        @Test
        @DisplayName("deleteExpiredHistory MUST construct JPQL batching with select and delete queries")
        @SuppressWarnings("unchecked")
        void deleteExpiredHistory_ConstructsCorrectBatchQuery() {
                String realmId = "realm-xyz";
                long cutoffTs = 1600000000000L;
                int batchSize = 500;

                TypedQuery<String> selectQuery = mock(TypedQuery.class);
                Query deleteQuery = mock(Query.class);

                List<String> ids = List.of("id-1", "id-2");

                when(entityManager.createQuery(anyString(), eq(String.class)))
                                .thenReturn(selectQuery);

                when(selectQuery.setParameter(anyString(), any()))
                                .thenReturn(selectQuery);

                when(selectQuery.setMaxResults(anyInt()))
                                .thenReturn(selectQuery);

                when(selectQuery.getResultList())
                                .thenReturn(ids);

                when(entityManager.createQuery(anyString()))
                                .thenReturn(deleteQuery);

                when(deleteQuery.setParameter(anyString(), any()))
                                .thenReturn(deleteQuery);

                when(deleteQuery.executeUpdate())
                                .thenReturn(ids.size());

                int result = cleaner.deleteExpiredHistory(
                                realmId,
                                cutoffTs,
                                batchSize);

                assertEquals(
                                ids.size(),
                                result,
                                "METRIC MISMATCH: Reported deleted rows count does not match query result!");

                ArgumentCaptor<String> selectCaptor = ArgumentCaptor.forClass(String.class);

                verify(entityManager)
                                .createQuery(
                                                selectCaptor.capture(),
                                                eq(String.class));

                verify(selectQuery)
                                .setParameter("realmId", realmId);

                verify(selectQuery)
                                .setParameter("cutoffTs", cutoffTs);

                verify(selectQuery)
                                .setMaxResults(batchSize);

                String selectSql = selectCaptor.getValue();

                assertTrue(
                                selectSql.contains("RbaLoginHistoryEntity"),
                                "QUERY ERROR: Incorrect target entity!");

                assertTrue(
                                selectSql.contains("h.timestamp < :cutoffTs"),
                                "RETENTION ERROR: Time bound operator must be strictly less than (<)!");

                ArgumentCaptor<String> deleteCaptor = ArgumentCaptor.forClass(String.class);

                verify(entityManager)
                                .createQuery(deleteCaptor.capture());

                verify(deleteQuery)
                                .setParameter("ids", ids);

                verify(deleteQuery)
                                .executeUpdate();

                String deleteSql = deleteCaptor.getValue();

                assertTrue(
                                deleteSql.contains("delete from RbaLoginHistoryEntity"),
                                "QUERY ERROR: Incorrect delete entity!");

                assertTrue(
                                deleteSql.contains("h.id in :ids"),
                                "QUERY ERROR: Incorrect IN clause!");
        }

        @Test
        @DisplayName("deleteExpiredHistory MUST return 0 when no expired records found")
        @SuppressWarnings("unchecked")
        void deleteExpiredHistory_ReturnsZeroWhenNoRecords() {
                String realmId = "realm-xyz";
                long cutoffTs = 1600000000000L;
                int batchSize = 500;

                TypedQuery<String> selectQuery = mock(TypedQuery.class);

                when(entityManager.createQuery(anyString(), eq(String.class)))
                                .thenReturn(selectQuery);

                when(selectQuery.setParameter(anyString(), any()))
                                .thenReturn(selectQuery);

                when(selectQuery.setMaxResults(anyInt()))
                                .thenReturn(selectQuery);

                when(selectQuery.getResultList())
                                .thenReturn(Collections.emptyList());

                int result = cleaner.deleteExpiredHistory(
                                realmId,
                                cutoffTs,
                                batchSize);

                assertEquals(0, result);

                verify(entityManager, times(0))
                                .createQuery(anyString());
        }

        @Test
        @DisplayName("UserRemovedEvent MUST delete the user's history")
        void userRemovedEvent_DeletesUserHistory() {
                KeycloakSession session = mock(KeycloakSession.class);
                RealmModel realm = mock(RealmModel.class);
                UserModel user = mock(UserModel.class);
                UserModel.UserRemovedEvent event = mock(UserModel.UserRemovedEvent.class);
                JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);
                EntityManager em = mock(EntityManager.class);
                Query deleteQuery = mock(Query.class);

                when(event.getKeycloakSession()).thenReturn(session);
                when(event.getRealm()).thenReturn(realm);
                when(event.getUser()).thenReturn(user);

                when(realm.getId()).thenReturn("realm-a");
                when(user.getId()).thenReturn("user-1");

                when(session.getProvider(JpaConnectionProvider.class))
                                .thenReturn(jpa);

                when(jpa.getEntityManager())
                                .thenReturn(em);

                when(em.createNativeQuery(anyString()))
                                .thenReturn(deleteQuery);

                when(deleteQuery.setParameter(anyString(), any()))
                                .thenReturn(deleteQuery);

                when(deleteQuery.executeUpdate())
                                .thenReturn(1);

                RbaModelEventListener listener = new RbaModelEventListener(1780, 86_400_000L, 1780, 43_200_000L);

                listener.onEvent(event);

                ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);

                verify(em, times(2))
                                .createNativeQuery(sqlCaptor.capture());

                verify(deleteQuery, times(2))
                                .setParameter("realmId", "realm-a");

                verify(deleteQuery, times(2))
                                .setParameter("userId", "user-1");

                verify(deleteQuery, times(2))
                                .executeUpdate();

                List<String> executedSql = sqlCaptor.getAllValues();

                assertEquals(2, executedSql.size());

                assertTrue(
                                executedSql.stream().anyMatch(sql -> sql.contains("RBA_LOGIN_HISTORY")),
                                "GDPR ERROR: UserRemovedEvent must delete login history!");

                assertTrue(
                                executedSql.stream().anyMatch(sql -> sql.contains("RBA_LOGIN_FAILURE")),
                                "GDPR ERROR: UserRemovedEvent must delete login failures!");

                for (String sql : executedSql) {
                        assertTrue(
                                        sql.contains("REALM_ID = :realmId"),
                                        "CRITICAL SCOPE LEAK: Missing realm restriction!");

                        assertTrue(
                                        sql.contains("USER_ID = :userId"),
                                        "CRITICAL SCOPE LEAK: Missing user restriction!");
                }
        }
}