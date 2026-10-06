package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.SQLException;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.common.util.Time;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.connections.jpa.JpaConnectionProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;

class StatRebuildTaskTest extends PersistenceTestBase {

        private static final int LOOKBACK_DAYS = 30;
        private static final long REBUILD_INTERVAL_MS = 2 * 60 * 60 * 1000L;
        private static final long FRESHNESS_THRESHOLD_MS = REBUILD_INTERVAL_MS / 2;
        private static final long BELOW_THRESHOLD_MARGIN_MS = 60 * 1000L;

        private StatRebuildTask task;

        @BeforeEach
        void setUp() {
                task = new StatRebuildTask(LOOKBACK_DAYS, REBUILD_INTERVAL_MS);
                Time.setOffset(0);
        }

        @AfterEach
        void tearDown() {
                Time.setOffset(0);
                em.clear();
        }

        @Test
        void shouldSkipFreshRealm() throws SQLException {
                String realmId = "realm-fresh";
                long freshTime = Time.currentTimeMillis() - (FRESHNESS_THRESHOLD_MS / 2);

                insertGlobalStat(realmId, freshTime);

                KeycloakSession session = createMockSession(realmId);

                task.run(session);

                assertEquals(
                                freshTime,
                                getWindowEnd(realmId),
                                "WINDOW_END darf sich bei frischem Realm nicht verändern.");
        }

        @Test
        void shouldSkipRealmJustBelowFreshnessThreshold() throws SQLException {
                String realmId = "realm-below-threshold";
                long windowEnd = Time.currentTimeMillis() - FRESHNESS_THRESHOLD_MS + BELOW_THRESHOLD_MARGIN_MS;

                insertHistory(realmId, "user-1");
                insertGlobalStat(realmId, windowEnd);

                KeycloakSession session = createMockSession(realmId);

                task.run(session);

                assertEquals(
                                windowEnd,
                                getWindowEnd(realmId),
                                "Realm knapp unter der Freshness-Schwelle muss übersprungen werden.");
        }

        @Test
        void shouldRebuildRealmAtFreshnessThreshold() throws SQLException {
                String realmId = "realm-at-threshold";
                long windowEnd = Time.currentTimeMillis() - FRESHNESS_THRESHOLD_MS;

                insertHistory(realmId, "user-1");
                insertGlobalStat(realmId, windowEnd);

                KeycloakSession session = createMockSession(realmId);

                task.run(session);

                Long newWindowEnd = getWindowEnd(realmId);

                assertNotNull(newWindowEnd);
                assertTrue(
                                newWindowEnd > windowEnd,
                                "Realm an der Freshness-Schwelle muss neu gerechnet werden.");
        }

        @Test
        void shouldRebuildStaleRealm() throws SQLException {
                String realmId = "realm-stale";
                long staleTime = Time.currentTimeMillis() - (15 * 3600 * 1000L);

                insertHistory(realmId, "user-1");
                insertGlobalStat(realmId, staleTime);

                KeycloakSession session = createMockSession(realmId);

                task.run(session);

                Long newWindowEnd = getWindowEnd(realmId);

                assertNotNull(newWindowEnd);
                assertTrue(
                                newWindowEnd > staleTime,
                                "WINDOW_END muss nach Rebuild eines veralteten Realms aktualisiert sein.");
        }

        @Test
        void shouldRebuildRealmWithoutGlobalRow() throws SQLException {
                String realmId = "realm-empty";

                insertHistory(realmId, "user-1");

                KeycloakSession session = createMockSession(realmId);

                task.run(session);

                assertNotNull(
                                getWindowEnd(realmId),
                                "Ein fehlender Eintrag muss einen Rebuild erzwingen und die Zeile anlegen.");
        }

        @Test
        void shouldRebuildOnlyStaleRealmWhenMultipleRealmsInSameRun() throws SQLException {
                String freshRealm = "realm-fresh";
                String staleRealm = "realm-stale";

                long now = Time.currentTimeMillis();
                long freshTime = now - (FRESHNESS_THRESHOLD_MS / 2);
                long staleTime = now - (20 * 3600 * 1000L);

                insertHistory(freshRealm, "user-fresh");
                insertHistory(staleRealm, "user-stale");

                insertGlobalStat(freshRealm, freshTime);
                insertGlobalStat(staleRealm, staleTime);

                KeycloakSession session = createMockSession(freshRealm, staleRealm);

                task.run(session);

                assertEquals(
                                freshTime,
                                getWindowEnd(freshRealm),
                                "Frischer Realm muss übersprungen werden.");

                assertTrue(
                                getWindowEnd(staleRealm) > staleTime,
                                "Veralteter Realm muss gerechnet werden.");
        }

        @Test
        void shouldNotModifyWindowEndOnConsecutiveRuns() throws SQLException {
                String realmId = "realm-double-run";
                long staleTime = Time.currentTimeMillis() - (20 * 3600 * 1000L);

                insertHistory(realmId, "user-1");
                insertGlobalStat(realmId, staleTime);

                KeycloakSession session1 = createMockSession(realmId);

                task.run(session1);

                Long firstRunWindowEnd = getWindowEnd(realmId);

                assertNotNull(firstRunWindowEnd);

                KeycloakSession session2 = createMockSession(realmId);

                task.run(session2);

                Long secondRunWindowEnd = getWindowEnd(realmId);

                assertEquals(
                                firstRunWindowEnd,
                                secondRunWindowEnd,
                                "Zweiter direkt folgender Lauf darf WINDOW_END nicht verändern.");
        }

        private KeycloakSession createMockSession(String... realmIds) throws SQLException {
                KeycloakSessionFactory factory = mock(KeycloakSessionFactory.class);
                KeycloakSession session = mock(KeycloakSession.class);
                KeycloakSession jobSession = mock(KeycloakSession.class);

                JpaConnectionProvider jpaProvider = mock(JpaConnectionProvider.class);
                JpaConnectionProvider jobJpaProvider = mock(JpaConnectionProvider.class);
                JpaConnectionProviderFactory jpaFactory = mock(JpaConnectionProviderFactory.class);

                Connection vacuumConnection = mock(Connection.class);
                DatabaseMetaData metadata = mock(DatabaseMetaData.class);

                RealmProvider realmProvider = mock(RealmProvider.class);
                RealmProvider jobRealmProvider = mock(RealmProvider.class);

                KeycloakTransactionManager tx = mock(KeycloakTransactionManager.class);
                KeycloakTransactionManager jobTx = mock(KeycloakTransactionManager.class);

                when(session.getKeycloakSessionFactory()).thenReturn(factory);
                when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpaProvider);
                when(session.getTransactionManager()).thenReturn(tx);
                when(session.realms()).thenReturn(realmProvider);

                when(jobSession.getKeycloakSessionFactory()).thenReturn(factory);
                when(jobSession.getProvider(JpaConnectionProvider.class)).thenReturn(jobJpaProvider);
                when(jobSession.getTransactionManager()).thenReturn(jobTx);
                when(jobSession.realms()).thenReturn(jobRealmProvider);

                when(factory.create()).thenReturn(jobSession);
                when(factory.getProviderFactory(JpaConnectionProvider.class)).thenReturn(jpaFactory);

                when(jpaProvider.getEntityManager()).thenReturn(em);
                when(jobJpaProvider.getEntityManager()).thenReturn(em);

                when(jpaFactory.getConnection()).thenReturn(vacuumConnection);
                when(vacuumConnection.getMetaData()).thenReturn(metadata);
                when(metadata.getDatabaseProductName()).thenReturn("H2");

                List<RealmModel> realmModels = Stream.of(realmIds)
                                .map(id -> {
                                        RealmModel realm = mock(RealmModel.class);
                                        when(realm.getId()).thenReturn(id);
                                        return realm;
                                })
                                .toList();

                when(realmProvider.getRealmsStream()).thenAnswer(inv -> realmModels.stream());
                when(jobRealmProvider.getRealmsStream()).thenAnswer(inv -> realmModels.stream());

                doAnswer(inv -> {
                        if (!em.getTransaction().isActive()) {
                                em.getTransaction().begin();
                        }
                        return null;
                }).when(tx).begin();

                doAnswer(inv -> {
                        if (em.getTransaction().isActive()) {
                                em.getTransaction().commit();
                        }
                        return null;
                }).when(tx).commit();

                doAnswer(inv -> {
                        if (em.getTransaction().isActive()) {
                                em.getTransaction().rollback();
                        }
                        return null;
                }).when(tx).rollback();

                doAnswer(inv -> {
                        if (!em.getTransaction().isActive()) {
                                em.getTransaction().begin();
                        }
                        return null;
                }).when(jobTx).begin();

                doAnswer(inv -> {
                        if (em.getTransaction().isActive()) {
                                em.getTransaction().commit();
                        }
                        return null;
                }).when(jobTx).commit();

                doAnswer(inv -> {
                        if (em.getTransaction().isActive()) {
                                em.getTransaction().rollback();
                        }
                        return null;
                }).when(jobTx).rollback();

                return session;
        }

        private void insertHistory(String realmId, String userId) {
                LoginHistoryWriter writer = new LoginHistoryWriter(em);
                writer.append(LoginContextFixtures.login(realmId, userId));
        }

        private void insertGlobalStat(String realmId, long windowEnd) {
                if (!em.getTransaction().isActive()) {
                        em.getTransaction().begin();
                }

                em.createNativeQuery(
                                "MERGE INTO RBA_STAT_GLOBAL "
                                                + "(REALM_ID, NUM_GLOBAL, NUM_USERS, WINDOW_START, WINDOW_END) "
                                                + "KEY(REALM_ID) "
                                                + "VALUES (:realmId, 0, 0, 0, :windowEnd)")
                                .setParameter("realmId", realmId)
                                .setParameter("windowEnd", windowEnd)
                                .executeUpdate();

                em.getTransaction().commit();
        }

        private Long getWindowEnd(String realmId) {
                List<?> results = em.createNativeQuery(
                                "SELECT WINDOW_END "
                                                + "FROM RBA_STAT_GLOBAL "
                                                + "WHERE REALM_ID = :realmId")
                                .setParameter("realmId", realmId)
                                .getResultList();

                if (results.isEmpty() || results.get(0) == null) {
                        return null;
                }

                return ((Number) results.get(0)).longValue();
        }
}