package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.ValueSurrogate;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.NodeKey;
import de.jlu.rba.model.stats.ParentKey;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;
import jakarta.persistence.EntityManager;

final class DifferentialTestFixture {

    private static final List<FeatureKey> REQUIRED_MULTI_BRANCH_PARENTS = List.of(
            FeatureKey.IP_COUNTRY,
            FeatureKey.UA_OS,
            FeatureKey.UA_DEVICE_TYPE);

    private final Map<StatEdge, Long> hitsByEdge = new EnumMap<>(StatEdge.class);
    private final Map<FeatureKey, Long> conditionalUnseenGtOneHits = new EnumMap<>(FeatureKey.class);

    DifferentialTestFixture() {
        for (StatEdge edge : StatEdge.values()) {
            hitsByEdge.put(edge, 0L);
        }
        for (FeatureKey parent : REQUIRED_MULTI_BRANCH_PARENTS) {
            conditionalUnseenGtOneHits.put(parent, 0L);
        }
    }

    static List<FeatureValues> seedSingleUserLogins(
            EntityManager em,
            String realmId,
            String userId,
            Instant windowStart,
            long seed,
            int count) {
        Random rng = new Random(seed);
        List<String> ips = List.of("203.0.113.10", "198.51.100.24", FeatureValues.UNRESOLVED);
        List<String> asns = List.of("64512", "64513", FeatureValues.UNRESOLVED);
        List<String> countries = List.of("DE", "EE", "NL", FeatureValues.UNRESOLVED);
        List<String> uas = List.of(
                "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/605.1.15",
                FeatureValues.UNRESOLVED);
        List<String> browsers = List.of("Firefox", "Safari", FeatureValues.UNRESOLVED);
        List<String> osList = List.of("Linux", "macOS", FeatureValues.UNRESOLVED);
        List<String> devices = List.of("desktop", "mobile", FeatureValues.UNRESOLVED);
        List<String> rtts = List.of("fast", "medium", "slow", FeatureValues.UNRESOLVED);

        List<FeatureValues> seededProbes = new ArrayList<>(count);

        for (int i = 0; i < count; i++) {
            String ip = pick(rng, ips);
            String asn = pick(rng, asns);
            String country = pick(rng, countries);
            String ua = pick(rng, uas);
            String uaSurrogate = FeatureValues.UNRESOLVED.equals(ua)
                    ? FeatureValues.UNRESOLVED
                    : ValueSurrogate.of(ua);
            String browser = pick(rng, browsers);
            String os = pick(rng, osList);
            String device = pick(rng, devices);
            String rtt = pick(rng, rtts);
            long tsMillis = windowStart.plusSeconds(i * 60L).toEpochMilli();

            persistLoginRow(
                    em,
                    realmId + "-" + i,
                    realmId,
                    userId,
                    tsMillis,
                    ip,
                    asn,
                    country,
                    ua,
                    uaSurrogate,
                    browser,
                    os,
                    device,
                    rtt);

            Map<FeatureKey, String> probeMap = new EnumMap<>(FeatureKey.class);
            probeMap.put(FeatureKey.IP_ADDRESS, ip);
            probeMap.put(FeatureKey.IP_ASN, asn);
            probeMap.put(FeatureKey.IP_COUNTRY, country);
            probeMap.put(FeatureKey.UA_STRING, ua);
            probeMap.put(FeatureKey.UA_BROWSER, browser);
            probeMap.put(FeatureKey.UA_OS, os);
            probeMap.put(FeatureKey.UA_DEVICE_TYPE, device);
            probeMap.put(FeatureKey.RTT_BUCKET, rtt);
            seededProbes.add(new FeatureValues(probeMap));
        }

        return seededProbes;
    }

    static void seedExplicitUnresolvedRows(
            EntityManager em,
            String realmId,
            String userId,
            Instant windowStart,
            int count) {
        for (int i = 0; i < count; i++) {
            long tsMillis = windowStart.plusSeconds(i * 10L).toEpochMilli();
            persistLoginRow(
                    em,
                    realmId + "-unres-" + i,
                    realmId,
                    userId,
                    tsMillis,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED,
                    FeatureValues.UNRESOLVED);
        }
    }

    private static void persistLoginRow(
            EntityManager em,
            String id,
            String realmId,
            String userId,
            long tsMillis,
            String ip,
            String asn,
            String country,
            String ua,
            String uaSurrogate,
            String browser,
            String os,
            String device,
            String rtt) {
        RbaLoginHistoryEntity login = new RbaLoginHistoryEntity();
        login.setId(id);
        login.setRealmId(realmId);
        login.setUserId(userId);
        login.setTimestamp(tsMillis);
        login.setIpAddress(ip);
        login.setIpAsn(asn);
        login.setIpCountry(country);
        login.setUaString(ua);
        login.setUaStringSurrogate(uaSurrogate);
        login.setUaBrowser(browser);
        login.setUaOs(os);
        login.setUaDeviceType(device);
        login.setRttRaw(FeatureValues.UNRESOLVED);
        login.setRttBucket(rtt);
        em.persist(login);
    }

    static FeatureValues unseenProbeValues() {
        Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
        map.put(FeatureKey.IP_ADDRESS, "192.0.2.250");
        map.put(FeatureKey.IP_ASN, "65535");
        map.put(FeatureKey.IP_COUNTRY, "JP");
        map.put(FeatureKey.UA_STRING, "UnseenAgent/99.0 (UnseenOS; UnseenBrowser)");
        map.put(FeatureKey.UA_BROWSER, "UnseenBrowser");
        map.put(FeatureKey.UA_OS, "UnseenOS");
        map.put(FeatureKey.UA_DEVICE_TYPE, "console");
        map.put(FeatureKey.RTT_BUCKET, "ultra-slow");
        return new FeatureValues(map);
    }

    static FeatureValues allUnresolvedProbeValues() {
        Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            map.put(key, FeatureValues.UNRESOLVED);
        }
        return new FeatureValues(map);
    }

    void assertMatchesOracle(
            UserHistory history,
            GlobalStats candidate,
            String candidateLabel,
            ReadSet readSet,
            boolean recordEdgeHits) {
        assertEquals(history.loadedRows(), candidate.numGlobal(), candidateLabel + ": numGlobal");
        assertEquals(1L, candidate.numUsers(), candidateLabel + ": numUsers");

        for (FeatureKey key : FeatureKey.values()) {
            assertEquals(
                    history.observations(key),
                    candidate.observations(key),
                    candidateLabel + ": observations(" + key + ")");
        }

        for (NodeKey nodeKey : readSet.nodeKeys()) {
            StatEdge edge = nodeKey.edge();
            if (edge.isMarginal()) {
                long expected = history.countValueFrequencyInUserHistory(
                        nodeKey.childFeature(),
                        nodeKey.childAggregateValue());
                long actual = candidate.count(nodeKey.childFeature(), nodeKey.childAggregateValue());
                if (recordEdgeHits && expected > 0L) {
                    hitsByEdge.merge(edge, 1L, Long::sum);
                }
                assertEquals(expected, actual, candidateLabel + ": marginal count " + nodeKey);
            } else {
                long expected = history.countEdgeCountPerParentValue(
                        edge,
                        nodeKey.parentValue(),
                        nodeKey.childAggregateValue());
                long actual = candidate.nodeCount(edge, nodeKey.parentValue(), nodeKey.childAggregateValue());
                if (recordEdgeHits && expected > 0L) {
                    hitsByEdge.merge(edge, 1L, Long::sum);
                }
                assertEquals(expected, actual, candidateLabel + ": nodeCount " + nodeKey);
            }
        }

        for (ParentKey parentKey : readSet.parentKeys()) {
            long expected = history.conditionalUnseen(
                    parentKey.parent(),
                    parentKey.parentAggregateValue());
            long actual = candidate.conditionalUnseen(
                    parentKey.parent(),
                    parentKey.parentAggregateValue());
            if (recordEdgeHits && expected > 1L && conditionalUnseenGtOneHits.containsKey(parentKey.parent())) {
                conditionalUnseenGtOneHits.merge(parentKey.parent(), 1L, Long::sum);
            }
            assertEquals(expected, actual, candidateLabel + ": conditionalUnseen " + parentKey);
        }

        for (FeatureKey distinctFeature : readSet.distinctFeatures()) {
            long expected = history.distinct(distinctFeature);
            long actual = candidate.distinct(distinctFeature);
            assertEquals(expected, actual, candidateLabel + ": distinct(" + distinctFeature + ")");
        }
    }

    void assertProbesWereNonTrivial() {
        for (StatEdge edge : StatEdge.values()) {
            long hits = hitsByEdge.get(edge);
            assertTrue(hits > 0L, "Expected at least one positive node hit for edge " + edge + ", got 0");
        }
        for (FeatureKey parent : REQUIRED_MULTI_BRANCH_PARENTS) {
            long hits = conditionalUnseenGtOneHits.get(parent);
            assertTrue(
                    hits > 0L,
                    "Expected at least one conditionalUnseen > 1 for parent " + parent + ", got 0");
        }
    }

    private static <T> T pick(Random rng, List<T> values) {
        return values.get(rng.nextInt(values.size()));
    }
}