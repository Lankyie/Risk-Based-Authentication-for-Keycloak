package de.jlu.rba.persistence;

import java.time.Instant;
import java.util.Set;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.StatEdge;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;

public class StatRebuilder {

    private static final String WINDOW_PREDICATE = " AND h.TS >= :windowStart AND h.TS < :windowEnd";

    private final EntityManager em;
    private final Instant windowStart;
    private final Instant windowEnd;

    public StatRebuilder(EntityManager em, Instant windowStart, Instant windowEnd) {
        if (!(windowStart.isBefore(windowEnd))) {
            throw new IllegalArgumentException("WindowStart must not be after windowEnd.");
        }
        this.em = em;
        this.windowStart = windowStart;
        this.windowEnd = windowEnd;
    }

    public void rebuild(String realmId) {
        clear(realmId);
        for (StatEdge edge : StatEdge.values()) {
            rebuildNodes(realmId, edge);
        }
        rebuildParents(realmId);
        rebuildGlobal(realmId);
    }

    private void clear(String realmId) {
        for (String table : new String[] { "RBA_STAT_NODE", "RBA_STAT_PARENT", "RBA_STAT_GLOBAL" }) {
            em.createNativeQuery("DELETE FROM " + table + " WHERE REALM_ID = :realmId")
                    .setParameter("realmId", realmId)
                    .executeUpdate();
        }
    }

    private int rebuildNodes(String realmId, StatEdge edge) {
        String childColumn = edge.child().getAggregateColumn();

        if (edge.isMarginal()) {
            String sql = "INSERT INTO RBA_STAT_NODE"
                    + " (REALM_ID, PARENT_FEATURE, PARENT_VALUE, CHILD_FEATURE, CHILD_VALUE, CNT)"
                    + " SELECT h.REALM_ID, :root, :root, :childFeature, h." + childColumn + ", COUNT(*)"
                    + " FROM RBA_LOGIN_HISTORY h"
                    + " WHERE h.REALM_ID = :realmId AND h." + childColumn + " <> :unresolved"
                    + WINDOW_PREDICATE
                    + " GROUP BY h.REALM_ID, h." + childColumn;

            Query query = em.createNativeQuery(sql);
            query.setParameter("root", StatEdge.ROOT);
            query.setParameter("childFeature", edge.child().getKey());
            query.setParameter("realmId", realmId);
            query.setParameter("unresolved", FeatureValues.UNRESOLVED);
            return bindWindow(query).executeUpdate();
        }

        String parentColumn = edge.parent().getAggregateColumn();
        String sql = "INSERT INTO RBA_STAT_NODE"
                + " (REALM_ID, PARENT_FEATURE, PARENT_VALUE, CHILD_FEATURE, CHILD_VALUE, CNT)"
                + " SELECT h.REALM_ID, :parentFeature, h." + parentColumn
                + ", :childFeature, h." + childColumn + ", COUNT(*)"
                + " FROM RBA_LOGIN_HISTORY h"
                + " WHERE h.REALM_ID = :realmId"
                + " AND h." + parentColumn + " <> :unresolved"
                + " AND h." + childColumn + " <> :unresolved"
                + WINDOW_PREDICATE
                + " GROUP BY h.REALM_ID, h." + parentColumn + ", h." + childColumn;

        Query query = em.createNativeQuery(sql);
        query.setParameter("parentFeature", edge.parent().getKey());
        query.setParameter("childFeature", edge.child().getKey());
        query.setParameter("realmId", realmId);
        query.setParameter("unresolved", FeatureValues.UNRESOLVED);
        return bindWindow(query).executeUpdate();
    }

    private int rebuildParents(String realmId) {
        String sql = "INSERT INTO RBA_STAT_PARENT"
                + " (REALM_ID, PARENT_FEATURE, PARENT_VALUE, CHILD_FEATURE,"
                + "  TOTAL_CNT, DISTINCT_CHILD_CNT)"
                + " SELECT n.REALM_ID, n.PARENT_FEATURE, n.PARENT_VALUE, n.CHILD_FEATURE,"
                + "     SUM(n.CNT), COUNT(*)"
                + " FROM RBA_STAT_NODE n"
                + " WHERE n.REALM_ID = :realmId"
                + " GROUP BY n.REALM_ID, n.PARENT_FEATURE, n.PARENT_VALUE, n.CHILD_FEATURE";

        return em.createNativeQuery(sql).setParameter("realmId", realmId).executeUpdate();
    }

    private int rebuildGlobal(String realmId) {

        StringBuilder insertColumns = new StringBuilder();
        StringBuilder selectColumns = new StringBuilder();

        for (FeatureKey key : FeatureKey.values()) {
            insertColumns.append(", ").append(key.getGlobalObservationCountColumn());
            selectColumns.append(", COALESCE(SUM(CASE WHEN h.").append(key.getAggregateColumn())
                    .append(" <> :unresolved THEN 1 ELSE 0 END), 0)");
        }

        String sql = "INSERT INTO RBA_STAT_GLOBAL (REALM_ID, NUM_GLOBAL, NUM_USERS, WINDOW_START, WINDOW_END"
                + insertColumns + ")"
                + " SELECT :realmId,"
                + " COUNT(*),"
                + "COUNT(DISTINCT h.USER_ID),"
                + "  :windowStart, :windowEnd"
                + selectColumns
                + " FROM RBA_LOGIN_HISTORY h"
                + " WHERE h.REALM_ID = :realmId"
                + WINDOW_PREDICATE;

        Query query = em.createNativeQuery(sql)
                .setParameter("realmId", realmId)
                .setParameter("unresolved", FeatureValues.UNRESOLVED);
        return bindWindow(query).executeUpdate();
    }

    private Query bindWindow(Query query) {
        query.setParameter("windowStart", windowStart.toEpochMilli());
        query.setParameter("windowEnd", windowEnd.toEpochMilli());
        return query;
    }
}
