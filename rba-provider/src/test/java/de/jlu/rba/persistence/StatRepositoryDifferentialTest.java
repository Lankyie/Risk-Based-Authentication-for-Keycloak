package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.ValueSurrogate;
import de.jlu.rba.model.stats.NodeKey;
import de.jlu.rba.model.stats.ParentKey;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;

class StatRepositoryDifferentialTest extends PersistenceTestBase {

    @Test
    void globalStatsMatchSingleUserHistoryAfterRebuild() {
        String realmId = "realm-diff-single-user";
        String userId = "user-1";

        Instant windowStart = Instant.parse("2026-01-01T00:00:00Z");
        Instant windowEnd = Instant.parse("2026-01-02T00:00:00Z");

        List<FeatureValues> probes = seedSingleUserLogins(realmId, userId, windowStart, 42L, 30);
        probes.add(unseenProbeValues());
        em.flush();

        StatRebuilder rebuilder = new StatRebuilder(em, windowStart, windowEnd);
        rebuilder.rebuild(realmId);

        StatRepository repository = new StatRepository(em, 100);
        UserHistory history = repository.loadUserHistory(realmId, userId);

        assertEquals(history.loadedRows(), repository.numGlobal(realmId));
        assertEquals(1L, repository.numUsers(realmId));

        Map<StatEdge, Long> hitsByEdge = new EnumMap<>(StatEdge.class);
        for (StatEdge edge : StatEdge.values()) {
            hitsByEdge.put(edge, 0L);
        }

        for (FeatureKey key : FeatureKey.values()) {
            assertEquals(
                    history.observations(key),
                    repository.globalObservations(realmId, key),
                    "Mismatch for globalObservations(" + key + ")");
        }

        for (FeatureValues probeValues : probes) {
            ReadSet readSet = ReadSet.forLogin(probeValues);

            for (NodeKey nodeKey : readSet.nodeKeys()) {
                StatEdge edge = edgeFor(nodeKey);
                if (edge.isMarginal()) {
                    long expected = history.countValueFrequencyInUserHistory(
                            nodeKey.childFeature(),
                            nodeKey.childAggregateValue());
                    long actual = repository.count(
                            realmId,
                            nodeKey.childFeature(),
                            nodeKey.childAggregateValue());
                    if (expected > 0L) {
                        hitsByEdge.merge(edge, 1L, Long::sum);
                    }
                    assertEquals(expected, actual, "Mismatch for marginal count: " + nodeKey);
                } else {
                    long expected = history.countEdgeCountPerParentValue(
                            edge,
                            nodeKey.parentValue(),
                            nodeKey.childAggregateValue());
                    long actual = repository.nodeCount(
                            realmId,
                            edge,
                            nodeKey.parentValue(),
                            nodeKey.childAggregateValue());
                    if (expected > 0L) {
                        hitsByEdge.merge(edge, 1L, Long::sum);
                    }
                    assertEquals(expected, actual, "Mismatch for nodeCount: " + nodeKey);
                }
            }

            for (ParentKey parentKey : readSet.parentKeys()) {
                long expected = history.conditionalUnseen(
                        parentKey.parent(),
                        parentKey.parentAggregateValue());
                long actual = repository.conditionalUnseen(
                        realmId,
                        parentKey.parent(),
                        parentKey.parentAggregateValue());
                assertEquals(expected, actual, "Mismatch for conditionalUnseen: " + parentKey);
            }

            for (FeatureKey distinctFeature : readSet.distinctFeatures()) {
                long expected = history.distinct(distinctFeature);
                long actual = repository.distinct(realmId, distinctFeature);
                assertEquals(expected, actual, "Mismatch for distinct(" + distinctFeature + ")");
            }
        }

        for (StatEdge edge : StatEdge.values()) {
            long edgeHits = hitsByEdge.get(edge);
            assertTrue(
                    edgeHits > 0L,
                    "Expected at least one positive node hit for edge " + edge + ", got 0");
        }
    }

    private List<FeatureValues> seedSingleUserLogins(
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

            RbaLoginHistoryEntity login = new RbaLoginHistoryEntity();
            login.setId(realmId + "-" + i);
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

    private static FeatureValues unseenProbeValues() {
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

    private static StatEdge edgeFor(NodeKey key) {
        if (StatEdge.ROOT.equals(key.parentDiscriminator())) {
            return StatEdge.marginalEdge(key.childFeature()).orElseThrow();
        }
        FeatureKey parent = FeatureKey.fromKey(key.parentDiscriminator());
        return StatEdge.conditionalEdge(parent, key.childFeature()).orElseThrow();
    }

    private static <T> T pick(Random rng, List<T> values) {
        return values.get(rng.nextInt(values.size()));
    }
}