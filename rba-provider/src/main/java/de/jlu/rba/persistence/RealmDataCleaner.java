package de.jlu.rba.persistence;

import java.util.List;

import org.jboss.logging.Logger;

import jakarta.persistence.EntityManager;

public class RealmDataCleaner {
    private static final Logger logger = Logger.getLogger(RealmDataCleaner.class);
    private static final List<String> TABLES = List.of("RBA_STAT_NODE", "RBA_STAT_PARENT", "RBA_STAT_GLOBAL", "RBA_LOGIN_HISTORY");

    private final EntityManager em;

    public RealmDataCleaner(EntityManager em) {
        this.em = em;
    }

    public void deleteRealmData(String realmId) {
        for (String table : TABLES) {
            int deleted = em.createNativeQuery("DELETE FROM " + table + " WHERE REALM_ID = :realmId")
                    .setParameter("realmId", realmId)
                    .executeUpdate();
            logger.debugf("Removed %d rows from %s for realm %s", deleted, table, realmId);
        }
    }
}
