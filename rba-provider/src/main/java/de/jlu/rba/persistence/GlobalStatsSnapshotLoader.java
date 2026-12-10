package de.jlu.rba.persistence;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.stats.GlobalStatsSnapshot;
import de.jlu.rba.model.stats.NodeKey;
import de.jlu.rba.model.stats.ParentKey;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.StatWindow;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;

public final class GlobalStatsSnapshotLoader {

    private static final String METRIC_WINDOW_START = "WINDOW_START";
    private static final String METRIC_WINDOW_END = "WINDOW_END";
    private static final String METRIC_NUM_GLOBAL = "NUM_GLOBAL";
    private static final String METRIC_NUM_USERS = "NUM_USERS";

    private static final String HQL_QUERY = buildHqlQuery();

    private final EntityManager em;

    public GlobalStatsSnapshotLoader(EntityManager em) {
        this.em = Objects.requireNonNull(em, "EntityManager must not be null.");
    }

    public GlobalStatsSnapshot loadSnapshot(String realmId, ReadSet readSet) {
        Objects.requireNonNull(realmId, "realmId must not be null.");
        Objects.requireNonNull(readSet, "readSet must not be null.");

        Map<StatEdge, NodeKey> edgeNodes = indexNodeKeysByEdge(readSet);

        TypedQuery<Object[]> query = em.createQuery(HQL_QUERY, Object[].class).setParameter("realmId", realmId);
        for (StatEdge edge : StatEdge.values()) {
            String slot = slotPrefix(edge);
            NodeKey nodeKey = edgeNodes.get(edge);
            String childValue = nodeKey != null ? nodeKey.childAggregateValue() : FeatureValues.UNRESOLVED;
            query.setParameter(slot + "_cv", childValue);
            if (!edge.isMarginal()) {
                String parentValue = nodeKey != null ? nodeKey.parentValue() : FeatureValues.UNRESOLVED;
                query.setParameter(slot + "_pv", parentValue);
            }
        }

        // Slots for ip_address and ua_string stay unused in ReadSet. ASN and browser
        // are never the parent of an edge so no stat_parent rows exist (any new parent
        // edge gets a slot via conditionalParentFeatures()).
        Map<FeatureKey, ParentKey> parentSlotKeys = indexParentKeysByFeature(readSet);
        for (FeatureKey parentFeature : conditionalParentFeatures()) {
            ParentKey pk = parentSlotKeys.get(parentFeature);
            String pv = pk != null ? pk.parentAggregateValue() : FeatureValues.UNRESOLVED;
            query.setParameter("parent_" + parentFeature.name() + "_pv", pv);
        }

        // Pass UNRESOLVED when distinctFeatures is empty to avoid an empty IN clause in
        // SQL/JPA.
        Set<String> distinctFeatureKeys = new LinkedHashSet<>();
        for (FeatureKey df : readSet.distinctFeatures()) {
            distinctFeatureKeys.add(df.getKey());
        }
        if (distinctFeatureKeys.isEmpty()) {
            distinctFeatureKeys.add(FeatureValues.UNRESOLVED);
        }
        query.setParameter("distinctFeatures", distinctFeatureKeys);

        List<Object[]> rows = query.getResultList();

        try {
            GlobalStatsSnapshot.Builder builder = GlobalStatsSnapshot.builder(readSet);
            Map<String, Long> globalMetrics = new LinkedHashMap<>();

            for (Object[] row : rows) {
                String kind = (String) row[0];
                String parentFeature = (String) row[1];
                String parentValue = (String) row[2];
                String childFeature = (String) row[3];
                String childValue = (String) row[4];
                long value = ((Number) row[5]).longValue();

                switch (kind) {
                    case "G", "O" -> {
                        if (globalMetrics.containsKey(childFeature)) {
                            throw new IllegalStateException("Duplicate global metric in snapshot " + childFeature);
                        }
                        globalMetrics.put(childFeature, value);
                    }
                    case "N" -> {
                        NodeKey key = new NodeKey(parentFeature, parentValue, FeatureKey.fromKey(childFeature),
                                childValue);
                        builder.putNodeCount(key, value);
                    }
                    case "P" ->
                        builder.putRawConditionalSum(new ParentKey(FeatureKey.fromKey(parentFeature), parentValue),
                                value);
                    case "D" -> builder.putDistinct(FeatureKey.fromKey(childFeature), value);
                    default -> throw new IllegalStateException("Unexpected snapshot row kind: " + kind);
                }
            }

            if (!globalMetrics.isEmpty()) {
                builder.globalRow(toGlobalRow(globalMetrics));
            }
            return builder.build();

        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Snapshot rows inconsistent while parsing snapshot.", e);
        }
    }

    private static Map<StatEdge, NodeKey> indexNodeKeysByEdge(ReadSet readSet) {
        Map<StatEdge, NodeKey> map = new EnumMap<>(StatEdge.class);
        for (NodeKey nodeKey : readSet.nodeKeys()) {
            StatEdge edge = nodeKey.edge();
            NodeKey previous = map.put(edge, nodeKey);
            if (previous != null) {
                throw new IllegalStateException("Multiple NodeKeys for edge " + edge);
            }
        }
        return map;
    }

    private static GlobalStatsSnapshot.GlobalRow toGlobalRow(Map<String, Long> metrics) {
        long windowStartMillis = requireMetric(metrics, METRIC_WINDOW_START);
        long windowEndMillis = requireMetric(metrics, METRIC_WINDOW_END);
        long numGlobal = requireMetric(metrics, METRIC_NUM_GLOBAL);
        long numUsers = requireMetric(metrics, METRIC_NUM_USERS);

        Map<FeatureKey, Long> observations = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            observations.put(key, requireMetric(metrics, key.getKey()));
        }

        return new GlobalStatsSnapshot.GlobalRow(toStatWindow(windowStartMillis, windowEndMillis), numGlobal, numUsers,
                observations);
    }

    private static StatWindow toStatWindow(long startMillis, long endMillis) {
        return new StatWindow(Instant.ofEpochMilli(startMillis), Instant.ofEpochMilli(endMillis));
    }

    private static long requireMetric(Map<String, Long> metrics, String key) {
        Long val = metrics.get(key);
        if (val == null) {
            throw new IllegalStateException("Incomplete global metrics in snapshot. Missing: " + key);
        }
        return val;
    }

    private static String slotPrefix(StatEdge edge) {
        return edge.name();
    }

    private static String observationProperty(FeatureKey key) {
        return switch (key) {
            case IP_ADDRESS -> "g.numGlobalIpAddress";
            case IP_ASN -> "g.numGlobalIpAsn";
            case IP_COUNTRY -> "g.numGlobalIpCountry";
            case UA_STRING -> "g.numGlobalUaString";
            case UA_BROWSER -> "g.numGlobalUaBrowser";
            case UA_OS -> "g.numGlobalUaOs";
            case UA_DEVICE_TYPE -> "g.numGlobalUaDeviceType";
            case RTT_BUCKET -> "g.numGlobalRttBucket";
        };
    }

    private static String buildHqlQuery() {
        List<String> branches = new ArrayList<>();

        branches.add(globalMetricsBranch("G", METRIC_WINDOW_START, "g.windowStart"));
        branches.add(globalMetricsBranch("G", METRIC_WINDOW_END, "g.windowEnd"));
        branches.add(globalMetricsBranch("G", METRIC_NUM_GLOBAL, "g.numGlobal"));
        branches.add(globalMetricsBranch("G", METRIC_NUM_USERS, "g.numUsers"));

        for (FeatureKey key : FeatureKey.values()) {
            branches.add(globalMetricsBranch("O", key.getKey(), observationProperty(key)));
        }

        for (StatEdge edge : StatEdge.values()) {
            String slot = slotPrefix(edge);
            String parentFeatureLiteral = literal(edge.parentDiscriminator());
            String childFeatureLiteral = literal(edge.child().getKey());
            String parentPredicate = edge.isMarginal() ? "n.id.parentValue = " + literal(StatEdge.ROOT)
                    : "n.id.parentValue = :" + slot + "_pv";

            branches.add("SELECT 'N', n.id.parentFeature, n.id.parentValue, n.id.childFeature, n.id.childValue, n.cnt"
                    + " FROM RbaStatNodeEntity n"
                    + " WHERE n.id.realmId = :realmId"
                    + " AND n.id.parentFeature = " + parentFeatureLiteral
                    + " AND " + parentPredicate + " AND n.id.childFeature = "
                    + childFeatureLiteral + " AND n.id.childValue = :" + slot + "_cv");
        }

        // Slots for ip_address and ua_string stay unused in ReadSet. ASN and browser
        // have no parent edges so no stat_parent rows exist (any new parent edge gets a
        // slot via conditionalParentFeatures()).
        for (FeatureKey parentFeature : conditionalParentFeatures()) {
            String paramName = "parent_" + parentFeature.name() + "_pv";
            branches.add("SELECT 'P', p.id.parentFeature, p.id.parentValue,"
                    + " cast(null as String), cast(null as String), SUM(p.distinctChildCnt)"
                    + " FROM RbaStatParentEntity p"
                    + " WHERE p.id.realmId = :realmId"
                    + " AND p.id.parentFeature = " + literal(parentFeature.getKey())
                    + " AND p.id.parentValue = :" + paramName
                    + " GROUP BY p.id.parentFeature, p.id.parentValue");
        }

        branches.add("SELECT 'D', " + literal(StatEdge.ROOT) + ", " + literal(StatEdge.ROOT) + ","
                + " p.id.childFeature, cast(null as String), SUM(p.distinctChildCnt)"
                + " FROM RbaStatParentEntity p"
                + " WHERE p.id.realmId = :realmId"
                + " AND p.id.parentFeature = " + literal(StatEdge.ROOT)
                + " AND p.id.parentValue = " + literal(StatEdge.ROOT)
                + " AND p.id.childFeature IN :distinctFeatures"
                + " GROUP BY p.id.childFeature");

        return String.join(" UNION ALL ", branches);
    }

    private static String globalMetricsBranch(String kindCode, String metricCode,
            String selectExpression) {
        return "SELECT " + literal(kindCode)
                + ", cast(null as String), cast(null as String), "
                + literal(metricCode) + ", cast(null as String), "
                + selectExpression + " FROM RbaStatGlobalEntity g WHERE g.realmId = :realmId";
    }

    private static String literal(String value) {
        return "'" + value.replace("'", "''") + "'";
    }

    private static List<FeatureKey> conditionalParentFeatures() {
        List<FeatureKey> parents = new ArrayList<>();
        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()) {
                FeatureKey parent = FeatureKey.fromKey(edge.parentDiscriminator());
                if (!parents.contains(parent)) {
                    parents.add(parent);
                }
            }
        }
        return parents;
    }

    private static Map<FeatureKey, ParentKey> indexParentKeysByFeature(ReadSet readSet) {
        Map<FeatureKey, ParentKey> map = new EnumMap<>(FeatureKey.class);
        for (ParentKey parentKey : readSet.parentKeys()) {
            ParentKey previous = map.put(parentKey.parent(), parentKey);
            if (previous != null) {
                throw new IllegalStateException("Multiple ParentKeys for parent feature " + parentKey.parent());
            }
        }
        return map;
    }
}
