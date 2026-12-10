package de.jlu.rba.persistence;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.StatWindow;
import de.jlu.rba.model.stats.UserHistory;
import jakarta.persistence.EntityManager;

public class StatRepository {

        private final EntityManager em;

        private static final List<FeatureKey> KEYS = List.of(FeatureKey.values());
        private final int maxHistoryRows;

        private static final int FETCH_SIZE = 1_000;

        public StatRepository(EntityManager em, int maxHistoryRows) {
                this.em = em;
                this.maxHistoryRows = maxHistoryRows;
        }

        public long conditionalUnseen(String realmId, FeatureKey parent, String parentAggregateValue) {
                return em.createQuery(
                                "SELECT COALESCE(SUM(p.distinctChildCnt), 0L)"
                                                + " FROM RbaStatParentEntity p"
                                                + " WHERE p.id.realmId = :realmId"
                                                + " AND p.id.parentFeature = :parentFeature"
                                                + " AND p.id.parentValue = :parentValue",
                                Long.class)
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", parent.getKey())
                                .setParameter("parentValue", parentAggregateValue)
                                .getSingleResult() + 1;
        }

        public long nodeCount(String realmId, StatEdge edge, String parentAggregateValue, String childAggregateValue) {
                String parentValue = edge.isMarginal() ? StatEdge.ROOT : parentAggregateValue;

                return em.createQuery(
                                "SELECT COALESCE(MAX(n.cnt), 0L)"
                                                + " FROM RbaStatNodeEntity n"
                                                + " WHERE n.id.realmId = :realmId"
                                                + " AND n.id.parentFeature = :parentFeature"
                                                + " AND n.id.parentValue = :parentValue"
                                                + " AND n.id.childFeature = :childFeature"
                                                + " AND n.id.childValue = :childValue",
                                Long.class)
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", edge.parentDiscriminator())
                                .setParameter("parentValue", parentValue)
                                .setParameter("childFeature", edge.child().getKey())
                                .setParameter("childValue", childAggregateValue)
                                .getSingleResult();
        }

        public long numGlobal(String realmId) {
                RbaStatGlobalEntity row = findGlobal(realmId);
                return row == null ? 0L : row.getNumGlobal();
        }

        public long globalObservations(String realmId, FeatureKey feature) {
                RbaStatGlobalEntity row = findGlobal(realmId);
                if (row == null) {
                        return 0L;
                }
                return switch (feature) {
                        case IP_ADDRESS -> row.getNumGlobalIpAddress();
                        case IP_ASN -> row.getNumGlobalIpAsn();
                        case IP_COUNTRY -> row.getNumGlobalIpCountry();
                        case UA_STRING -> row.getNumGlobalUaString();
                        case UA_BROWSER -> row.getNumGlobalUaBrowser();
                        case UA_OS -> row.getNumGlobalUaOs();
                        case UA_DEVICE_TYPE -> row.getNumGlobalUaDeviceType();
                        case RTT_BUCKET -> row.getNumGlobalRttBucket();
                };
        }

        public long count(String realmId, FeatureKey key, String aggregateValue) {
                StatEdge edge = StatEdge.marginalEdge(key).orElseThrow(
                                () -> new IllegalArgumentException("No marginal StatEdge for feature " + key));
                return nodeCount(realmId, edge, StatEdge.ROOT, aggregateValue);
        }

        public long numUsers(String realmId) {
                RbaStatGlobalEntity row = findGlobal(realmId);
                return row == null ? 0L : row.getNumUsers();
        }

        public long distinct(String realmId, FeatureKey feature) {
                return em.createQuery("SELECT COALESCE(MAX(p.distinctChildCnt), 0L)"
                                + " FROM RbaStatParentEntity p"
                                + " WHERE p.id.realmId = :realmId"
                                + " AND p.id.parentFeature = :root"
                                + " AND p.id.parentValue = :rootValue"
                                + " AND p.id.childFeature = :childFeature",
                                Long.class)
                                .setParameter("realmId", realmId)
                                .setParameter("root", StatEdge.ROOT)
                                .setParameter("rootValue", StatEdge.ROOT)
                                .setParameter("childFeature", feature.getKey())
                                .getSingleResult();
        }

        public Optional<StatWindow> window(String realmId) {
                RbaStatGlobalEntity row = findGlobal(realmId);
                return row == null ? Optional.empty()
                                : Optional.of(new StatWindow(Instant.ofEpochMilli(row.getWindowStart()),
                                                Instant.ofEpochMilli(row.getWindowEnd())));
        }

        public UserHistory loadUserHistory(String realmId, String userId) {
                Objects.requireNonNull(realmId, "realmId must not be null.");
                Objects.requireNonNull(userId, "userId must not be null");

                Optional<StatWindow> statWindow = window(realmId);

                if (statWindow.isEmpty()) {
                        return new UserHistory.Builder().build();
                }
                return loadUserHistory(realmId, userId, statWindow.orElseThrow());
        }

        public UserHistory loadUserHistory(String realmId, String userId, StatWindow window) {
                Objects.requireNonNull(realmId, "realmId must not be null.");
                Objects.requireNonNull(userId, "userId must not be null.");
                Objects.requireNonNull(window, "Statistics window timeframe must not be null.");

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
                                .setParameter("windowStart", window.start().toEpochMilli())
                                .setParameter("windowEnd", window.end().toEpochMilli())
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
                return builder.build();
        }

        private RbaStatGlobalEntity findGlobal(String realmId) {
                return em.find(RbaStatGlobalEntity.class, realmId);
        }
}
