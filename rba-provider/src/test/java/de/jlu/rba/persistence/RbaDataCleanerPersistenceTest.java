package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.UUID;

import org.junit.jupiter.api.Test;

class RbaDataCleanerPersistenceTest extends PersistenceTestBase {

    @Test
    void deleteExpiredHistoryDeletesOnlyEntriesBeforeCutoff() {
        String realmId = "realm-test";
        long cutoffTs = 1_000L;

        persistHistory(realmId, "user-1", 999L);
        persistHistory(realmId, "user-2", 1_000L);
        persistHistory(realmId, "user-3", 1_001L);

        em.flush();
        em.clear();

        RbaDataCleaner cleaner = new RbaDataCleaner(em);

        int deleted = cleaner.deleteExpiredHistory(
                realmId,
                cutoffTs,
                100);

        em.flush();

        assertEquals(1, deleted);

        assertEquals(
                2,
                countHistoryEntries(realmId));
    }

    @Test
    void deleteExpiredHistoryDoesNotDeleteEntriesFromOtherRealms() {
        String realmId = "realm-test";
        String otherRealmId = "other-realm";
        long cutoffTs = 1_000L;

        persistHistory(realmId, "user-1", 999L);
        persistHistory(otherRealmId, "user-2", 998L);

        em.flush();
        em.clear();

        RbaDataCleaner cleaner = new RbaDataCleaner(em);

        int deleted = cleaner.deleteExpiredHistory(
                realmId,
                cutoffTs,
                100);

        em.flush();

        assertEquals(1, deleted);

        assertEquals(0, countHistoryEntries(realmId));
        assertEquals(1, countHistoryEntries(otherRealmId));
    }

    @Test
    void shouldDeleteExpiredFailuresByCutoffAndRealm() {
        long cutoffTs = 1_000L;

        persistFailure("realm-a", "user-1", 999L);
        persistFailure("realm-a", "user-2", 1_000L);
        persistFailure("realm-a", "user-3", 1_001L);
        persistFailure("realm-b", "user-4", 500L);

        em.flush();
        em.clear();

        RbaDataCleaner cleaner = new RbaDataCleaner(em);

        int deleted = cleaner.deleteExpiredFailures("realm-a", cutoffTs, 100);

        assertEquals(1, deleted);

        em.flush();
        em.clear();

        assertEquals(0, countFailures("realm-a", 999L));
        assertEquals(1, countFailures("realm-a", 1_000L));
        assertEquals(1, countFailures("realm-a", 1_001L));
        assertEquals(1, countFailures("realm-b", 500L));
    }

    private void persistFailure(String realmId, String userId, long timestamp) {
        RbaLoginFailureEntity failure = new RbaLoginFailureEntity();
        failure.setId(UUID.randomUUID().toString());
        failure.setRealmId(realmId);
        failure.setUserId(userId);
        failure.setTimestamp(timestamp);
        failure.setIpAddress("192.0.2.1");
        em.persist(failure);
    }

    private long countFailures(String realmId, long timestamp) {
        return em.createQuery("""
                select count(f)
                from RbaLoginFailureEntity f
                where f.realmId = :realmId
                  and f.timestamp = :timestamp
                """, Long.class)
                .setParameter("realmId", realmId)
                .setParameter("timestamp", timestamp)
                .getSingleResult();
    }

    private void persistHistory(String realmId, String userId, long timestamp) {
        RbaLoginHistoryEntity entity = new RbaLoginHistoryEntity();

        entity.setId(UUID.randomUUID().toString());
        entity.setRealmId(realmId);
        entity.setUserId(userId);
        entity.setTimestamp(timestamp);
        entity.setIpAddress("127.0.0.1");
        entity.setIpCountry("__unresolved__");
        entity.setIpAsn("__unresolved__");
        entity.setUaString("__unresolved__");
        entity.setUaBrowser("__unresolved__");
        entity.setUaOs("__unresolved__");
        entity.setUaDeviceType("__unresolved__");
        entity.setUaStringSurrogate("__unresolved__");

        em.persist(entity);
    }

    private long countHistoryEntries(String realmId) {
        return em.createQuery("""
                select count(h)
                from RbaLoginHistoryEntity h
                where h.realmId = :realmId
                """, Long.class)
                .setParameter("realmId", realmId)
                .getSingleResult();
    }
}