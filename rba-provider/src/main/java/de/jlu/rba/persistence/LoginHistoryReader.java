package de.jlu.rba.persistence;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.stats.StatWindow;
import de.jlu.rba.model.stats.UserHistory;
import jakarta.persistence.EntityManager;

public class LoginHistoryReader {

        private final EntityManager em;

        private static final List<FeatureKey> KEYS = List.of(FeatureKey.values());
        private final int maxHistoryRows;

        private static final int FETCH_SIZE = 1_000;

        public LoginHistoryReader(EntityManager em, int maxHistoryRows) {
                this.em = em;
                this.maxHistoryRows = maxHistoryRows;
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
}
