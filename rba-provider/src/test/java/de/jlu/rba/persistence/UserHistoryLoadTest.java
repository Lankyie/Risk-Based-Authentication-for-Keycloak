package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.FeatureValues;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.StatEdge;
import de.jlu.rba.model.UserHistory;

class UserHistoryLoadTest extends PersistenceTestBase {

    private static final Instant NOW = Instant.parse("2026-03-01T12:00:00Z");
    private static final int MAX_HISTORY_ROWS = 500;
    private static final long WIDE_START = Instant.parse("2000-01-01T00:00:00Z").toEpochMilli();
    private static final long WIDE_END = Instant.parse("2099-01-01T00:00:00Z").toEpochMilli();

    @Test
    void buildsCounterMapsFromStoredRows() {
        persist(
                login("realm-a", "user-1").ip("ip-1").country("DE").asn("asn-1").userAgent("ua-1"),
                login("realm-a", "user-1").ip("ip-1").country("DE").asn("asn-1").userAgent("ua-1"),
                login("realm-a", "user-1").ip("ip-1").country("AT").asn("asn-1").userAgent("ua-2"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(3, history.totalLogins());
        assertEquals(3, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(2, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, "ip-1", "DE"));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, "ip-1", "AT"));
        assertEquals(2, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, "ip-1"));
    }

    @Test
    void returnsEmptyHistoryForUnknownUser() {
        persist(login("realm-a", "someone-else"));

        UserHistory history = history("realm-a", "nobody");

        assertEquals(0, history.totalLogins());
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(1, history.conditionalUnseen(FeatureKey.IP_ADDRESS, "ip-1"));
    }

    @Test
    void returnsEmptyHistoryForUnknownRealm() {
        persist(login("realm-a", "user-1"));

        assertEquals(0, history("no-such-realm", "user-1").totalLogins());
    }

    @Test
    void returnsEmptyHistoryWhenStatisticsHaveNotBeenBuilt() {
        persist(login("realm-a", "user-1"), login("realm-a", "user-1"));

        StatRepository repository = new StatRepository(em, MAX_HISTORY_ROWS);

        assertTrue(repository.window("realm-a").isEmpty());
        assertEquals(0, repository.loadUserHistory("realm-a", "user-1").totalLogins());
    }

    @Test
    void exposesTheStoredWindow() {
        persist(login("realm-a", "user-1"));
        rebuild("realm-a", daysAgo(30), daysAgo(0));

        StatRepository.StatWindow window = new StatRepository(em, MAX_HISTORY_ROWS)
                .window("realm-a").orElseThrow();

        assertEquals(daysAgo(30), window.start());
        assertEquals(daysAgo(0), window.end());
    }

    @Test
    void returnsAnEmptyWindowForARealmWithoutStatistics() {
        assertTrue(new StatRepository(em, MAX_HISTORY_ROWS).window("realm-x").isEmpty());
    }

    @Test
    void includesLoginsExactlyAtTheWindowStart() {
        persist(loginAt("realm-a", "user-1", NOW.minus(10, ChronoUnit.DAYS)));

        assertEquals(1, history("realm-a", "user-1", MAX_HISTORY_ROWS,
                daysAgo(10), daysAgo(0)).totalLogins());
    }

    @Test
    void excludesLoginsBeforeTheWindowStart() {
        persist(loginAt("realm-a", "user-1", NOW.minus(11, ChronoUnit.DAYS)));

        assertEquals(0, history("realm-a", "user-1", MAX_HISTORY_ROWS,
                daysAgo(10), daysAgo(0)).totalLogins());
    }

    @Test
    void excludesLoginsAtTheWindowEnd() {
        persist(loginAt("realm-a", "user-1", NOW));

        assertEquals(0, history("realm-a", "user-1", MAX_HISTORY_ROWS,
                daysAgo(10), daysAgo(0)).totalLogins());
    }

    @Test
    void excludesLoginsAfterTheWindowEnd() {
        persist(loginAt("realm-a", "user-1", NOW.plus(1, ChronoUnit.DAYS)));

        assertEquals(0, history("realm-a", "user-1", MAX_HISTORY_ROWS,
                daysAgo(10), daysAgo(0)).totalLogins());
    }

    @Test
    void usesTheStoredWindowRatherThanTheCurrentTime() {
        persist(loginAt("realm-a", "user-1", NOW.minus(1, ChronoUnit.DAYS)));

        assertEquals(0, history("realm-a", "user-1", MAX_HISTORY_ROWS,
                daysAgo(400), daysAgo(300)).totalLogins());
    }

    @Test
    void measuresUserHistoryOverTheSameWindowAsTheGlobalCount() {
        persist(
                loginAt("realm-a", "user-1", NOW.minus(2, ChronoUnit.DAYS)),
                loginAt("realm-a", "user-1", NOW.minus(40, ChronoUnit.DAYS)),
                loginAt("realm-a", "user-2", NOW.minus(3, ChronoUnit.DAYS)));
        rebuild("realm-a", daysAgo(30), daysAgo(0));

        StatRepository repository = new StatRepository(em, MAX_HISTORY_ROWS);

        assertEquals(1, repository.loadUserHistory("realm-a", "user-1").totalLogins());
        assertEquals(2, repository.numGlobal("realm-a"));
        assertEquals(2, repository.numUsers("realm-a"));
    }

    @Test
    void loadsUserAgentThroughSurrogateColumn() {
        String longUa = "x".repeat(200);
        persist(login("realm-a", "user-1").userAgent(longUa));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING,
                FeatureKey.UA_STRING.toAggregateValue(longUa)));
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING, longUa));
    }

    @Test
    void separatesUserAgentsThatDifferBeyondTheColumnLength() {
        String prefix = "x".repeat(200);
        persist(
                login("realm-a", "user-1").userAgent(prefix + "-A"),
                login("realm-a", "user-1").userAgent(prefix + "-B"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING,
                FeatureKey.UA_STRING.toAggregateValue(prefix + "-A")));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING,
                FeatureKey.UA_STRING.toAggregateValue(prefix + "-B")));
    }

    @Test
    void surrogateIsUsedAsParentValueForUaEdges() {
        persist(login("realm-a", "user-1").userAgent("ua-1").os("Windows"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.OS_GIVEN_UA,
                FeatureKey.UA_STRING.toAggregateValue("ua-1"), "Windows"));
        assertEquals(0, history.countEdgeCountPerParentValue(StatEdge.OS_GIVEN_UA, "ua-1", "Windows"));
    }

    @Test
    void nonUaFeaturesAreStoredAsRawValues() {
        persist(login("realm-a", "user-1").ip("ip-1").country("DE"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS,
                FeatureKey.UA_STRING.toAggregateValue("ip-1")));
    }

    @Test
    void doesNotLeakAcrossRealmsForTheSameUserId() {
        persist(
                login("realm-a", "shared-user"),
                login("realm-b", "shared-user"),
                login("realm-b", "shared-user"));

        assertEquals(1, history("realm-a", "shared-user").totalLogins());
        assertEquals(2, history("realm-b", "shared-user").totalLogins());
    }

    @Test
    void doesNotLeakAcrossUsersInTheSameRealm() {
        persist(
                login("realm-a", "user-1").ip("ip-1"),
                login("realm-a", "user-2").ip("ip-2"),
                login("realm-a", "user-2").ip("ip-2"));

        UserHistory first = history("realm-a", "user-1");

        assertEquals(1, first.totalLogins());
        assertEquals(1, first.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(0, first.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "ip-2"));
    }

    @Test
    void countsRowsWithSentinelValuesButDropsTheirEdges() {
        persist(
                login("realm-a", "user-1").ip(FeatureValues.UNRESOLVED).country("DE").asn("asn-1"),
                login("realm-a", "user-1").ip("ip-1").country("DE").asn("asn-1"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(2, history.totalLogins());
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(0, history.countValueFrequencyInUserHistory(
                FeatureKey.IP_ADDRESS, FeatureValues.UNRESOLVED));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, "ip-1", "DE"));
        assertEquals(2, history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, "DE"));
    }

    @Test
    void dropsIpEdgesButKeepsUaEdgesWhenIpIsUnresolved() {
        persist(login("realm-a", "user-1")
                .ip(FeatureValues.UNRESOLVED).country("DE")
                .userAgent("ua-1").os("Windows"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(0, history.countEdgeCountPerParentValue(
                StatEdge.COUNTRY_GIVEN_IP, FeatureValues.UNRESOLVED, "DE"));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.OS_GIVEN_UA,
                FeatureKey.UA_STRING.toAggregateValue("ua-1"), "Windows"));
    }

    @Test
    void sentinelUserAgentIsNotHashedAndStaysExcluded() {
        persist(login("realm-a", "user-1").userAgent(FeatureValues.UNRESOLVED).os("Windows"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.totalLogins());
        assertEquals(0, history.countValueFrequencyInUserHistory(
                FeatureKey.UA_STRING, FeatureValues.UNRESOLVED));
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING,
                FeatureKey.UA_STRING.toAggregateValue(FeatureValues.UNRESOLVED)));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_OS, "Windows"));
    }

    @Test
    void allSentinelRowCountsButContributesNoEdges() {
        persist(LoginContextFixtures.allUnresolved("realm-a", "user-1"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.totalLogins());
        for (FeatureKey key : FeatureKey.values()) {
            assertEquals(0, history.countValueFrequencyInUserHistory(key, FeatureValues.UNRESOLVED),
                    "sentinel counted for " + key);
        }
        assertEquals(1, history.conditionalUnseen(FeatureKey.IP_ADDRESS, FeatureValues.UNRESOLVED));
    }

    @Test
    void mapsEveryColumnToItsOwnFeatureKey() {
        persist(login("realm-a", "user-1")
                .ip("v-ip").country("v-country").asn("v-asn")
                .userAgent("v-ua").browser("v-browser").os("v-os").deviceType("v-device"));

        UserHistory history = history("realm-a", "user-1");

        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "v-ip"));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, "v-country"));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ASN, "v-asn"));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING,
                FeatureKey.UA_STRING.toAggregateValue("v-ua")));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_BROWSER, "v-browser"));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_OS, "v-os"));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.UA_DEVICE_TYPE, "v-device"));
    }

    @Test
    void countsAllLoginsButLoadsAtMostTheRowLimit() {
        seed("realm-a", "heavy-user", 2_000);

        UserHistory history = history("realm-a", "heavy-user", 500, WIDE_START, WIDE_END);

        assertEquals(500, history.totalLogins());
        assertEquals(500, history.countValueFrequencyInUserHistory(
                FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1));
    }

    @Test
    void loadsTheMostRecentRowsNotArbitraryOnes() {
        LoginHistoryMapper mapper = new LoginHistoryMapper();
        for (int i = 0; i < 100; i++) {
            em.persist(mapper.toEntity(LoginContextFixtures.builder("realm-a", "user-1")
                    .ip("old-ip")
                    .timestamp(NOW.minus(100 - i, ChronoUnit.DAYS))
                    .build()));
        }
        for (int i = 0; i < 10; i++) {
            em.persist(mapper.toEntity(LoginContextFixtures.builder("realm-a", "user-1")
                    .ip("recent-ip")
                    .timestamp(NOW.minus(i, ChronoUnit.HOURS))
                    .build()));
        }
        em.flush();
        em.clear();

        UserHistory history = history("realm-a", "user-1", 10, WIDE_START, WIDE_END);

        assertEquals(10, history.totalLogins());
        assertEquals(10, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "recent-ip"));
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, "old-ip"));
    }

    @Test
    void loadsFullWindowWellWithinBudget() {
        seed("realm-a", "heavy-user", 2_000);
        seed("realm-a", "noise-user", 20_000);
        rebuild("realm-a", WIDE_START, WIDE_END);

        StatRepository repository = new StatRepository(em, MAX_HISTORY_ROWS);

        long start = System.nanoTime();
        UserHistory history = repository.loadUserHistory("realm-a", "heavy-user");
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertEquals(500, history.totalLogins());
        assertTrue(elapsedMs < 500, "history load took " + elapsedMs + " ms");
    }

    @Test
    void reportsTruncationWhenTheRowLimitApplies() {
        seed("realm-a", "heavy-user", 2_000);

        UserHistory history = history("realm-a", "heavy-user", 500, WIDE_START, WIDE_END);

        assertTrue(history.isTruncated());
        assertEquals(500, history.loadedRows());
        assertEquals(500, history.totalLogins());
    }

    @Test
    void reportsNoTruncationWhenAllRowsFit() {
        seed("realm-a", "light-user", 10);

        UserHistory history = history("realm-a", "light-user", 500, WIDE_START, WIDE_END);

        assertFalse(history.isTruncated());
        assertEquals(10, history.loadedRows());
        assertEquals(10, history.totalLogins());
    }

    @Test
    void reportsNoTruncationWhenRowCountExactlyMatchesTheLimit() {
        int limit = 500;
        seed("realm-a", "exact-user", limit);

        UserHistory history = history("realm-a", "exact-user", limit, WIDE_START, WIDE_END);

        assertFalse(history.isTruncated());
        assertEquals(limit, history.loadedRows());
    }

    private UserHistory history(String realmId, String userId) {
        return history(realmId, userId, MAX_HISTORY_ROWS, WIDE_START, WIDE_END);
    }

    private UserHistory history(String realmId, String userId, int maxRows,
            long windowStart, long windowEnd) {
        rebuild(realmId, windowStart, windowEnd);
        return new StatRepository(em, maxRows).loadUserHistory(realmId, userId);
    }

    private void rebuild(String realmId, long windowStart, long windowEnd) {
        new StatRebuilder(em, windowStart, windowEnd).rebuild(realmId);
        em.clear();
    }

    private static long daysAgo(int days) {
        return NOW.minus(days, ChronoUnit.DAYS).toEpochMilli();
    }

    private LoginContextFixtures.Builder login(String realmId, String userId) {
        return LoginContextFixtures.builder(realmId, userId);
    }

    private LoginContext loginAt(String realmId, String userId, Instant timestamp) {
        return LoginContextFixtures.builder(realmId, userId).timestamp(timestamp).build();
    }

    private void persist(LoginContextFixtures.Builder... builders) {
        LoginContext[] contexts = new LoginContext[builders.length];
        for (int i = 0; i < builders.length; i++) {
            contexts[i] = builders[i].build();
        }
        persist(contexts);
    }

    private void persist(LoginContext... contexts) {
        LoginHistoryMapper mapper = new LoginHistoryMapper();
        for (LoginContext context : contexts) {
            em.persist(mapper.toEntity(context));
        }
        em.flush();
        em.clear();
    }

    private void seed(String realmId, String userId, int count) {
        LoginHistoryMapper mapper = new LoginHistoryMapper();
        for (int i = 0; i < count; i++) {
            em.persist(mapper.toEntity(LoginContextFixtures
                    .builder(realmId, userId)
                    .timestamp(NOW.minus(i, ChronoUnit.HOURS))
                    .build()));
        }
        em.flush();
        em.clear();
    }
}