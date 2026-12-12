package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.engine.ExtendRiskEngine;
import de.jlu.rba.model.engine.FeatureWeightings;
import de.jlu.rba.model.engine.FeatureWeightingsFactory;
import de.jlu.rba.model.engine.FnnModelLoader;
import de.jlu.rba.model.engine.FnnRiskEngine;
import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.feature.ValueSurrogate;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.GlobalStatsSnapshot;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatWindow;
import de.jlu.rba.model.stats.UserHistory;

class ScoreParityPersistenceTest extends PersistenceTestBase {

    private static final String REALM_ID = "realm-parity";
    private static final String PRIMARY_USER_ID = "user-primary";
    private static final List<String> BACKGROUND_USER_IDS = List.of("user-bg-1", "user-bg-2", "user-bg-3");

    @FunctionalInterface
    private interface ScoreFunction {
        double score(LoginContext context, UserHistory history, GlobalStats stats);
    }

    private record NamedEngine(String label, ScoreFunction scorer) {
    }

    @Test
    void scoresAreBitIdenticalAcrossRepositoryStatsAndSnapshotForNonTrivialMultiUserRealm() {
        Instant baseTime = Instant.parse("2026-06-01T10:00:00Z");

        List<LoginContext> primaryUserContexts = seedUserContexts(
                PRIMARY_USER_ID, baseTime, 101L, 12);

        int bgIndex = 0;
        for (String bgUser : BACKGROUND_USER_IDS) {
            seedUserContexts(bgUser, baseTime.plusSeconds(30L * ++bgIndex), 200L + bgIndex, 10);
        }

        StatWindow rebuildWindow = new StatWindow(baseTime, baseTime.plusSeconds(3_600L));

        em.flush();
        em.clear();

        StatRebuilder rebuilder = new StatRebuilder(em, rebuildWindow.start(), rebuildWindow.end());
        rebuilder.rebuild(REALM_ID);
        em.flush();
        em.clear();

        StatRepository repository = new StatRepository(em, 100);
        GlobalStatsSnapshotLoader snapshotLoader = new GlobalStatsSnapshotLoader(em);
        List<LoginContext> probes = buildProbes(primaryUserContexts, baseTime);

        FeatureWeightings defaultFalse = FeatureWeightingsFactory.defaultWeightings(false);
        FeatureWeightings defaultTrue = FeatureWeightingsFactory.defaultWeightings(true);
        ExtendRiskEngine extendFalseEngine = new ExtendRiskEngine(defaultFalse);
        ExtendRiskEngine extendTrueEngine = new ExtendRiskEngine(defaultTrue);
        FnnRiskEngine fnnEngine = new FnnRiskEngine(FnnModelLoader.loadDefault());

        Map<LoginContext, GlobalStatsSnapshot> snapshotsByProbe = new LinkedHashMap<>();
        for (LoginContext probe : probes) {
            ReadSet readSet = ReadSet.forLogin(probe.features());
            snapshotsByProbe.put(probe, snapshotLoader.loadSnapshot(REALM_ID, readSet));
        }

        StatWindow snapshotWindow = snapshotsByProbe.get(probes.get(0)).window().orElseThrow();
        assertEquals(rebuildWindow, snapshotWindow);

        UserHistory history = repository.loadUserHistory(REALM_ID, PRIMARY_USER_ID, snapshotWindow);
        GlobalStats repoGlobalStats = new RepositoryGlobalStats(repository, REALM_ID);

        List<NamedEngine> engines = List.of(
                new NamedEngine(
                        "EXTEND(defaultWeightings=false)",
                        (ctx, hist, stats) -> extendFalseEngine.score(ctx, hist, stats).value()),
                new NamedEngine(
                        "EXTEND(defaultWeightings=true)",
                        (ctx, hist, stats) -> extendTrueEngine.score(ctx, hist, stats).value()),
                new NamedEngine(
                        "FNN(default)",
                        (ctx, hist, stats) -> fnnEngine.score(ctx, hist, stats).value()));

        for (NamedEngine engine : engines) {
            Set<Double> distinctScores = new LinkedHashSet<>();
            boolean hasInteriorScore = false;

            for (LoginContext probe : probes) {
                GlobalStatsSnapshot snapshot = snapshotsByProbe.get(probe);
                double repoScore = engine.scorer().score(probe, history, repoGlobalStats);
                double snapshotScore = engine.scorer().score(probe, history, snapshot);

                assertEquals(
                        repoScore,
                        snapshotScore,
                        () -> "Score mismatch for engine=" + engine.label()
                                + ", timestamp=" + probe.metadata().timestamp()
                                + ", features=" + probe.features());

                distinctScores.add(snapshotScore);
                if (snapshotScore > 0.0d && snapshotScore < 1.0d) {
                    hasInteriorScore = true;
                }
            }

            assertTrue(
                    distinctScores.size() > 1,
                    () -> "Expected more than one distinct score for engine=" + engine.label()
                            + ", got=" + distinctScores);
            assertTrue(
                    hasInteriorScore,
                    () -> "Expected at least one score strictly between 0.0 and 1.0 for engine="
                            + engine.label() + ", got=" + distinctScores);
        }
    }

    private List<LoginContext> seedUserContexts(String userId, Instant start, long seed, int count) {
        Random rng = new Random(seed);
        List<String> ips = List.of("203.0.113.10", "198.51.100.24", "192.0.2.55");
        List<String> asns = List.of("64512", "64513", "64514");
        List<String> countries = List.of("DE", "FR", "NL", "SE");
        List<String> uas = List.of(
                "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/605.1.15",
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/124.0.0.0 Mobile Safari/537.36");
        List<String> browsers = List.of("Firefox", "Safari", "Chrome");
        List<String> osList = List.of("Linux", "macOS", "Android");
        List<String> devices = List.of("desktop", "mobile");
        List<String> rtts = List.of("fast", "medium", "slow");

        List<LoginContext> created = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
            values.put(FeatureKey.IP_ADDRESS, pick(rng, ips));
            values.put(FeatureKey.IP_ASN, pick(rng, asns));
            values.put(FeatureKey.IP_COUNTRY, pick(rng, countries));
            values.put(FeatureKey.UA_STRING, pick(rng, uas));
            values.put(FeatureKey.UA_BROWSER, pick(rng, browsers));
            values.put(FeatureKey.UA_OS, pick(rng, osList));
            values.put(FeatureKey.UA_DEVICE_TYPE, pick(rng, devices));
            values.put(FeatureKey.RTT_BUCKET, pick(rng, rtts));

            Instant ts = start.plusSeconds(i * 45L);
            LoginContext ctx = toLoginContext(REALM_ID, userId, ts, FeatureValues.UNRESOLVED, values);
            created.add(ctx);

            RbaLoginHistoryEntity entity = new RbaLoginHistoryEntity();
            entity.setId(UUID.randomUUID().toString());
            entity.setRealmId(REALM_ID);
            entity.setUserId(userId);
            entity.setTimestamp(ts.toEpochMilli());
            entity.setIpAddress(values.get(FeatureKey.IP_ADDRESS));
            entity.setIpAsn(values.get(FeatureKey.IP_ASN));
            entity.setIpCountry(values.get(FeatureKey.IP_COUNTRY));
            entity.setUaString(values.get(FeatureKey.UA_STRING));
            entity.setUaStringSurrogate(ValueSurrogate.of(values.get(FeatureKey.UA_STRING)));
            entity.setUaBrowser(values.get(FeatureKey.UA_BROWSER));
            entity.setUaOs(values.get(FeatureKey.UA_OS));
            entity.setUaDeviceType(values.get(FeatureKey.UA_DEVICE_TYPE));
            entity.setRttRaw(FeatureValues.UNRESOLVED);
            entity.setRttBucket(values.get(FeatureKey.RTT_BUCKET));
            em.persist(entity);
        }
        return created;
    }

    private List<LoginContext> buildProbes(List<LoginContext> userLogins, Instant baseTime) {
        List<LoginContext> probes = new ArrayList<>(userLogins);

        Map<FeatureKey, String> unseen = new EnumMap<>(FeatureKey.class);
        unseen.put(FeatureKey.IP_ADDRESS, "198.51.100.250");
        unseen.put(FeatureKey.IP_ASN, "65530");
        unseen.put(FeatureKey.IP_COUNTRY, "JP");
        unseen.put(FeatureKey.UA_STRING, "CustomUnseenAgent/1.0 (CustomOS; CustomEngine)");
        unseen.put(FeatureKey.UA_BROWSER, "CustomEngine");
        unseen.put(FeatureKey.UA_OS, "CustomOS");
        unseen.put(FeatureKey.UA_DEVICE_TYPE, "tablet");
        unseen.put(FeatureKey.RTT_BUCKET, "very-slow");
        probes.add(toLoginContext(
                REALM_ID,
                PRIMARY_USER_ID,
                baseTime.plusSeconds(3_600L),
                FeatureValues.UNRESOLVED,
                unseen));

        Map<FeatureKey, String> baseMap = extractFeatureMap(userLogins.get(0));
        int idx = 0;
        for (FeatureKey key : FeatureKey.values()) {
            Map<FeatureKey, String> singleUnresolved = new EnumMap<>(baseMap);
            singleUnresolved.put(key, FeatureValues.UNRESOLVED);
            probes.add(toLoginContext(
                    REALM_ID,
                    PRIMARY_USER_ID,
                    baseTime.plusSeconds(7_200L + (++idx) * 10L),
                    FeatureValues.UNRESOLVED,
                    singleUnresolved));
        }

        return probes;
    }

    private static LoginContext toLoginContext(
            String realmId,
            String userId,
            Instant timestamp,
            String rttRaw,
            Map<FeatureKey, String> values) {
        return new LoginContext(
                new FeatureValues(values),
                new EventMetadata(realmId, userId, timestamp, rttRaw));
    }

    private static Map<FeatureKey, String> extractFeatureMap(LoginContext ctx) {
        Map<FeatureKey, String> copy = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            copy.put(key, ctx.features().getValue(key));
        }
        return copy;
    }

    private static <T> T pick(Random rng, List<T> items) {
        return items.get(rng.nextInt(items.size()));
    }
}