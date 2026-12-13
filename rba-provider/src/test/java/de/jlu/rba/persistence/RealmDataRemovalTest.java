package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.ReadSet;

class RealmDataRemovalTest extends PersistenceTestBase {

    private static final Instant WIDE_START = Instant.parse("2000-01-01T00:00:00Z");

    private static final Instant WIDE_END = Instant.parse("2099-01-01T00:00:00Z");

        @BeforeEach
        void seedAndRebuild() {
                LoginHistoryMapper mapper = new LoginHistoryMapper();

                for (LoginContext context : LoginContextFixtures.statFixtures()) {

                        em.persist(mapper.toEntity(context));
                }

                RbaLoginFailureEntity failureA = failure("realm-a", "user-1", 1_700_000_000_000L, "192.0.2.1");

                RbaLoginFailureEntity failureB = failure("realm-b", "user-2", 1_700_000_000_001L, "192.0.2.2");

                em.persist(failureA);
                em.persist(failureB);

                em.flush();

                for (String realmId : List.of("realm-a", "realm-b")) {

                        new StatRebuilder(
                                        em,
                                        WIDE_START,
                                        WIDE_END)
                                        .rebuild(realmId);
                }

                em.clear();
        }

        @Test
        void shouldRemoveOnlyTheGivenRealm() {
                new RbaDataCleaner(em)
                                .deleteRealmData("realm-a");

                em.clear();

                assertEquals(
                                0L,
                                countRows("RBA_LOGIN_HISTORY", "realm-a"));

                assertEquals(
                                0L,
                                countRows("RBA_LOGIN_FAILURE", "realm-a"));

                assertEquals(
                                0L,
                                countRows("RBA_STAT_NODE", "realm-a"));

                assertEquals(
                                0L,
                                countRows("RBA_STAT_PARENT", "realm-a"));

                assertEquals(
                                0L,
                                countRows("RBA_STAT_GLOBAL", "realm-a"));

                assertEquals(
                                1L,
                                countRows("RBA_LOGIN_HISTORY", "realm-b"));

                assertEquals(
                                1L,
                                countRows("RBA_LOGIN_FAILURE", "realm-b"));

                assertTrue(
                                countRows("RBA_STAT_NODE", "realm-b") > 0);

                assertTrue(
                                countRows("RBA_STAT_PARENT", "realm-b") > 0);

                assertEquals(
                                1L,
                                countRows("RBA_STAT_GLOBAL", "realm-b"));
        }

        @Test
        void shouldLeaveNoWindowBehindForTheRemovedRealm() {
                new RbaDataCleaner(em)
                                .deleteRealmData("realm-a");

                em.clear();

                ReadSet readSet = ReadSet.forLogin(
                                LoginContextFixtures.allUnresolved("realm-a", "user-1").features());
                GlobalStatsSnapshotLoader loader = new GlobalStatsSnapshotLoader(em);

                assertTrue(
                                loader.loadSnapshot("realm-a", readSet)
                                                .window()
                                                .isEmpty());

                assertTrue(
                                loader.loadSnapshot("realm-b", readSet)
                                                .window()
                                                .isPresent());
        }

        @Test
        void shouldRemoveFailuresWhenUserIsRemoved() {
                new RbaDataCleaner(em)
                                .deleteUserHistory("realm-a", "user-1");

                em.clear();

                assertEquals(
                                0L,
                                countRowsForUser(
                                                "RBA_LOGIN_HISTORY",
                                                "realm-a",
                                                "user-1"));

                assertEquals(
                                0L,
                                countRowsForUser(
                                                "RBA_LOGIN_FAILURE",
                                                "realm-a",
                                                "user-1"));

                assertEquals(
                                1L,
                                countRowsForUser(
                                                "RBA_LOGIN_FAILURE",
                                                "realm-b",
                                                "user-2"));
        }

        private RbaLoginFailureEntity failure(
                        String realmId,
                        String userId,
                        long timestamp,
                        String ipAddress) {

                RbaLoginFailureEntity entity = new RbaLoginFailureEntity();

                entity.setId(java.util.UUID.randomUUID().toString());
                entity.setRealmId(realmId);
                entity.setUserId(userId);
                entity.setTimestamp(timestamp);
                entity.setIpAddress(ipAddress);

                return entity;
        }

        private long countRows(
                        String table,
                        String realmId) {

                Object result = em.createNativeQuery(
                                "SELECT COUNT(*) FROM " + table
                                                + " WHERE REALM_ID = :realmId")
                                .setParameter("realmId", realmId)
                                .getSingleResult();

                return ((Number) result).longValue();
        }

        private long countRowsForUser(
                        String table,
                        String realmId,
                        String userId) {

                Object result = em.createNativeQuery(
                                "SELECT COUNT(*) FROM " + table
                                                + " WHERE REALM_ID = :realmId"
                                                + " AND USER_ID = :userId")
                                .setParameter("realmId", realmId)
                                .setParameter("userId", userId)
                                .getSingleResult();

                return ((Number) result).longValue();
        }

}