package de.jlu.rba.persistence;

import java.util.List;

import org.jboss.logging.Logger;

import jakarta.persistence.EntityManager;

public class RbaDataCleaner {

    private static final Logger logger = Logger.getLogger(RbaDataCleaner.class);
    private static final List<String> TABLES = List.of("RBA_STAT_NODE", "RBA_STAT_PARENT", "RBA_STAT_GLOBAL",
            "RBA_LOGIN_HISTORY", "RBA_LOGIN_FAILURE");

    private final EntityManager em;

    public RbaDataCleaner(EntityManager em) {
        this.em = em;
    }

    public void deleteRealmData(String realmId) {
        for (String table : TABLES) {
            int deleted = em.createNativeQuery("DELETE FROM " + table + " WHERE REALM_ID = :realmId")
                    .setParameter("realmId", realmId)
                    .executeUpdate();
            logger.debugf("RBA History removed %d rows from %s for realm %s", deleted, table, realmId);
        }
    }

    public void deleteUserHistory(String realmId, String userId) {
        int deleted = em
                .createNativeQuery("DELETE FROM RBA_LOGIN_HISTORY WHERE REALM_ID = :realmId AND USER_ID = :userId")
                .setParameter("realmId", realmId)
                .setParameter("userId", userId)
                .executeUpdate();

        int deletedFailures = em.createNativeQuery("DELETE FROM RBA_LOGIN_FAILURE"
                + " WHERE REALM_ID = :realmId AND USER_ID = :userId")
                .setParameter("realmId", realmId)
                .setParameter("userId", userId)
                .executeUpdate();

        logger.debugf("RBA History removed %d history entries and %d login failures for user %s in realm %s", deleted,
                deletedFailures, userId, realmId);

    }

    public int deleteExpiredHistory(String realmId, long cutoffTs, int batchSize) {
        if (batchSize <= 0) {
            throw new IllegalArgumentException("Batch size must be positive, got " + batchSize);
        }

        List<String> historyIds = em.createQuery("""
                select h.id
                from RbaLoginHistoryEntity h
                where h.realmId = :realmId
                 and h.timestamp < :cutoffTs
                """, String.class)
                .setParameter("realmId", realmId)
                .setParameter("cutoffTs", cutoffTs)
                .setMaxResults(batchSize)
                .getResultList();

        int deletedHistory = 0;

        if (!historyIds.isEmpty()) {
            deletedHistory = em.createQuery("""
                        delete from RbaLoginHistoryEntity h
                        where h.id in :ids
                    """)
                    .setParameter("ids", historyIds)
                    .executeUpdate();
        }

        logger.debugf("RBA History batch deleted expired entries from realm %s (history=%d, cutoff=%d)",
                realmId, deletedHistory, cutoffTs);
        return deletedHistory;
    }

    public int deleteExpiredFailures(String realmId, long cutoffTs, int batchSize) {
        List<String> failureIds = em.createQuery("""
                select f.id
                from RbaLoginFailureEntity f
                where f.realmId = :realmId
                 and f.timestamp < :cutoffTs
                """, String.class)
                .setParameter("realmId", realmId)
                .setParameter("cutoffTs", cutoffTs)
                .setMaxResults(batchSize)
                .getResultList();

        int deletedFailures = 0;

        if (!failureIds.isEmpty()) {
            deletedFailures = em.createQuery("""
                        delete from RbaLoginFailureEntity f
                        where f.id in :ids
                    """)
                    .setParameter("ids", failureIds)
                    .executeUpdate();
        }

        logger.debugf(
                "RBA History batch deleted expired (failed login) entries from realm %s (failure history=%d, cutoff=%d)",
                realmId, deletedFailures, cutoffTs);
        return deletedFailures;
    }
}
