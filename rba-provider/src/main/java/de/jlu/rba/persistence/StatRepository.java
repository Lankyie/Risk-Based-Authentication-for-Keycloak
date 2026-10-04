package de.jlu.rba.persistence;

import java.time.Instant;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.StatEdge;
import de.jlu.rba.model.UserHistory;
import jakarta.persistence.EntityManager;

public class StatRepository {

        public record StatWindow(Instant start, Instant end) {
        }

        private final EntityManager em;

        private static final List<FeatureKey> KEYS = List.of(FeatureKey.values());
        private final int maxHistoryRows;

        // This instance saves the state for exactly one realm. Do not iterate over
        // realms or separate in loops.
        private Optional<StatWindow> window;

        private static final int FETCH_SIZE = 1_000;

        public StatRepository(EntityManager em, int maxHistoryRows) {
                this.em = em;
                this.maxHistoryRows = maxHistoryRows;
        }

        public long conditionalUnseen(String realmId, FeatureKey parent, String parentAggregateValue) {
                Object result = em.createNativeQuery(
                                "SELECT COALESCE(SUM(DISTINCT_CHILD_CNT), 0) + 1"
                                                + " FROM RBA_STAT_PARENT"
                                                + " WHERE REALM_ID = :realmId AND PARENT_FEATURE = :parentFeature"
                                                + " AND PARENT_VALUE = :parentValue")
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", parent.getKey())
                                .setParameter("parentValue", parentAggregateValue)
                                .getSingleResult();
                return toLong(result);
        }

        public long nodeCount(String realmId, StatEdge edge, String parentAggregateValue, String childAggregateValue) {
                String parentValue = edge.isMarginal() ? StatEdge.ROOT : parentAggregateValue;

                Object result = em.createNativeQuery(
                                "SELECT COALESCE(MAX(CNT), 0) FROM RBA_STAT_NODE"
                                                + " WHERE REALM_ID = :realmId AND PARENT_FEATURE = :parentFeature"
                                                + " AND PARENT_VALUE = :parentValue AND CHILD_FEATURE = :childFeature"
                                                + " AND CHILD_VALUE = :childValue")
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", edge.parentDiscriminator())
                                .setParameter("parentValue", parentValue)
                                .setParameter("childFeature", edge.child().getKey())
                                .setParameter("childValue", childAggregateValue)
                                .getSingleResult();
                return toLong(result);
        }

        public long parentTotal(String realmId, StatEdge edge, String parentAggregateValue) {
                String parentValue = edge.isMarginal() ? StatEdge.ROOT : parentAggregateValue;

                Object result = em.createNativeQuery(
                                "SELECT COALESCE(MAX(TOTAL_CNT), 0) FROM RBA_STAT_PARENT"
                                                + " WHERE REALM_ID = :realmId AND PARENT_FEATURE = :parentFeature"
                                                + " AND PARENT_VALUE = :parentValue AND CHILD_FEATURE = :childFeature ")
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", edge.parentDiscriminator())
                                .setParameter("parentValue", parentValue)
                                .setParameter("childFeature", edge.child().getKey())
                                .getSingleResult();
                return toLong(result);
        }

        public long numGlobal(String realmId) {
                return globalValue(realmId, "NUM_GLOBAL");
        }

        public long globalObservations(String realmId, FeatureKey feature) {
                return globalValue(realmId, feature.getGlobalObservationCountColumn());
        }

        public long count(String realmId, FeatureKey key, String aggregateValue) {
                return nodeCount(realmId, marginalEdge(key), StatEdge.ROOT, aggregateValue);
        }

        public long numUsers(String realmId) {
                return globalValue(realmId, "NUM_USERS");
        }

        private long globalValue(String realmId, String column) {
                Object result = em.createNativeQuery(
                                "SELECT COALESCE(MAX(" + column + "), 0) FROM RBA_STAT_GLOBAL"
                                                + " WHERE REALM_ID = :realmId")
                                .setParameter("realmId", realmId)
                                .getSingleResult();

                return toLong(result);
        }

        public long globalUnseen(String realmId, FeatureKey topFeature) {
                String placeholders = Arrays.stream(StatEdge.values()).filter(e -> topFeature.equals(e.parent()))
                                .map(e -> "'" + e.child().getKey() + "'").collect(Collectors.joining(", "));
                if (placeholders.isEmpty()) {
                        return 1L;
                }

                Object result = em.createNativeQuery(
                                "SELECT COALESCE(SUM(DISTINCT_CHILD_CNT), 0) + 1"
                                                + " FROM RBA_STAT_PARENT"
                                                + " WHERE REALM_ID = :realmId AND PARENT_FEATURE = :root"
                                                + " AND CHILD_FEATURE IN (" + placeholders + ")")
                                .setParameter("realmId", realmId)
                                .setParameter("root", StatEdge.ROOT)
                                .getSingleResult();
                return toLong(result);
        }

        public Optional<StatWindow> window(String realmId) {
                if (window == null) {
                        @SuppressWarnings("unchecked")
                        List<Object[]> rows = em.createNativeQuery(
                                        "SELECT WINDOW_START, WINDOW_END FROM RBA_STAT_GLOBAL"
                                                        + " WHERE REALM_ID = :realmId")
                                        .setParameter("realmId", realmId)
                                        .getResultList();

                        window = rows.isEmpty() ? Optional.empty()
                                        : Optional.of(new StatWindow(Instant.ofEpochMilli(toLong(rows.get(0)[0])),
                                                        Instant.ofEpochMilli(toLong(rows.get(0)[1]))));
                }
                return window;
        }

        public UserHistory loadUserHistory(String realmId, String userId) {
                Optional<StatWindow> statWindow = window(realmId);
                if (statWindow.isEmpty()) {
                        return new UserHistory.Builder().build(0L);
                }

                StringBuilder columns = new StringBuilder();
                for (FeatureKey key : KEYS) {
                        columns.append("h.").append(key.getAggregateColumn()).append(", ");
                }

                String sql = "SELECT " + columns.substring(0, columns.length() - 2)
                                + " FROM RBA_LOGIN_HISTORY h"
                                + " WHERE h.REALM_ID = :realmId AND h.USER_ID = :userId AND h.TS >= :windowStart AND h.TS < :windowEnd"
                                + " ORDER BY h.TS DESC";

                UserHistory.Builder builder = new UserHistory.Builder();
                AtomicLong rowCount = new AtomicLong(0);

                try (Stream<?> stream = em.createNativeQuery(sql)
                                .setParameter("realmId", realmId)
                                .setParameter("userId", userId)
                                .setParameter("windowStart", statWindow.get().start().toEpochMilli())
                                .setParameter("windowEnd", statWindow.get().end().toEpochMilli())
                                .setMaxResults(maxHistoryRows + 1)
                                .setHint("org.hibernate.fetchSize", FETCH_SIZE)
                                .getResultStream()) {
                        stream.forEach(obj -> {
                                long currentCount = rowCount.incrementAndGet();

                                if (currentCount > maxHistoryRows) {
                                        builder.setTruncated(true);
                                        return;
                                }

                                Object[] row = (Object[]) obj;
                                if (row.length != KEYS.size()) {
                                        throw new IllegalStateException("RBA: RBA_LOGIN_HISTORY projection entails "
                                                        + row.length + " columns, expected " + KEYS.size());
                                }

                                Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
                                for (int i = 0; i < KEYS.size(); i++) {
                                        values.put(KEYS.get(i), (String) row[i]);
                                }
                                builder.addRow(values);
                        });
                }

                long totalLogins = Math.min(rowCount.get(), maxHistoryRows);
                return builder.build(totalLogins);
        }

        private static long toLong(Object value) {
                return value == null ? 0L : ((Number) value).longValue();
        }

        private static StatEdge marginalEdge (FeatureKey key) {
                for (StatEdge edge : StatEdge.values()) {
                        if (edge.isMarginal() && edge.child() == key) {
                                return edge;
                        }
                }
                throw new IllegalArgumentException("No marginal StatEdge for feature ");
        }
}
