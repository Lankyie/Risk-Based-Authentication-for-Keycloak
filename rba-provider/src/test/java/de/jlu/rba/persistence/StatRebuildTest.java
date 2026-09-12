package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.StatEdge;

class StatRebuildTest extends PersistenceTestBase {

        private static final String ROOT = StatEdge.ROOT;
        private static final Instant NOW = Instant.parse("2026-03-01T12:00:00Z");
        private static final Instant WIDE_START = Instant.parse("2000-01-01T00:00:00Z");
        private static final Instant WIDE_END = Instant.parse("2099-01-01T00:00:00Z");

        @BeforeEach
        void seedAndRebuild() {
                LoginHistoryMapper mapper = new LoginHistoryMapper();
                for (LoginContext context : LoginContextFixtures.statFixtures()) {
                        em.persist(mapper.toEntity(context));
                }
                em.flush();

                for (String realmId : List.of("realm-a", "realm-b")) {
                        new StatRebuilder(em, WIDE_START, WIDE_END).rebuild(realmId);
                }
                em.clear();
        }

        @Test
        void shouldCountMarginalsExcludingUnresolved() {
                assertEquals(3, marginalCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1));
                assertEquals(1, marginalCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_2));
                assertEquals(1, marginalCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_3));
                assertEquals(0, marginalCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.UNRESOLVED));
        }

        @Test
        void shouldCountUaStringMarginal() {
                assertEquals(3, marginalCnt("realm-a", FeatureKey.UA_STRING, LoginContextFixtures.UA_1));
                assertEquals(2, marginalCnt("realm-a", FeatureKey.UA_STRING, LoginContextFixtures.UA_2));
                assertEquals(1, marginalCnt("realm-a", FeatureKey.UA_STRING, LoginContextFixtures.UA_3));
        }

        @Test
        void shouldConditionOnTopFeatureNotInAChain() {
                assertEquals(2, nodeCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_COUNTRY, "DE"));
                assertEquals(1, nodeCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_COUNTRY, "AT"));
                assertEquals(3, nodeCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_ASN, "asn-1"));
        }

        @Test
        void shouldDropOnlyTheAffectedEdgeWhenChildIsUnresolved() {
                assertEquals(1, nodeCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_3,
                                FeatureKey.IP_ASN, "asn-1"));
                assertEquals(0, parentTotal("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_3,
                                FeatureKey.IP_COUNTRY));
        }

        @Test
        void shouldDropIpEdgesButKeepUaEdgesWhenIpIsUnresolved() {
                assertEquals(0, parentTotal("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.UNRESOLVED,
                                FeatureKey.IP_COUNTRY));
                assertEquals(1, nodeCnt("realm-a", FeatureKey.UA_STRING, LoginContextFixtures.UA_3,
                                FeatureKey.UA_OS, "macOS"));
                assertEquals(1, nodeCnt("realm-a", FeatureKey.UA_STRING, LoginContextFixtures.UA_3,
                                FeatureKey.UA_DEVICE_TYPE, "Mobile"));
        }

        @Test
        void shouldAggregateParentTotalsAndDistinctCounts() {
                assertEquals(3, parentTotal("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_COUNTRY));
                assertEquals(2, parentDistinct("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_COUNTRY));
                assertEquals(3, parentTotal("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_ASN));
                assertEquals(1, parentDistinct("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1,
                                FeatureKey.IP_ASN));
        }

        @Test
        void shouldCountLoginsAndUsersWithoutSentinelFilter() {
                assertEquals(6, globalValue("realm-a", "NUM_GLOBAL"));
                assertEquals(3, globalValue("realm-a", "NUM_USERS"));
                assertEquals(1, globalValue("realm-b", "NUM_GLOBAL"));
                assertEquals(1, globalValue("realm-b", "NUM_USERS"));
        }

        @Test
        void shouldKeepRealmsSeparateForIdenticalValues() {
                assertEquals(3, marginalCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1));
                assertEquals(1, marginalCnt("realm-b", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1));
        }

        @Test
        void shouldRebuildOnlyTheGivenRealm() {
                new StatRebuilder(em, WIDE_START, WIDE_END).rebuild("realm-a");
                em.clear();
                assertEquals(1, marginalCnt("realm-b", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1));
                assertEquals(1, globalValue("realm-b", "NUM_GLOBAL"));
        }

        @Test
        void shouldBeIdempotent() {
                new StatRebuilder(em, WIDE_START, WIDE_END).rebuild("realm-a");
                em.clear();
                assertEquals(3, marginalCnt("realm-a", FeatureKey.IP_ADDRESS, LoginContextFixtures.IP_1));
                assertEquals(6, globalValue("realm-a", "NUM_GLOBAL"));
        }

        @Test
        void shouldSeparateUserAgentsThatDifferBeyondTheColumnLength() {
                String prefix = "x".repeat(200);
                String uaA = prefix + "-A";
                String uaB = prefix + "-B";

                LoginHistoryMapper mapper = new LoginHistoryMapper();
                em.persist(mapper.toEntity(
                                LoginContextFixtures.builder("realm-c", "user-1").userAgent(uaA).build()));
                em.persist(mapper.toEntity(
                                LoginContextFixtures.builder("realm-c", "user-1").userAgent(uaB).build()));
                em.flush();

                new StatRebuilder(em, WIDE_START, WIDE_END).rebuild("realm-c");
                em.clear();

                assertEquals(2, parentDistinctMarginal("realm-c", FeatureKey.UA_STRING));
                assertEquals(1, marginalCnt("realm-c", FeatureKey.UA_STRING, uaA));
                assertEquals(1, marginalCnt("realm-c", FeatureKey.UA_STRING, uaB));
        }

        @Test
        void shouldPersistTheWindowUsedForTheRebuild() {
                assertEquals(WIDE_START, globalInstant("realm-a", "WINDOW_START"));
                assertEquals(WIDE_END, globalInstant("realm-a", "WINDOW_END"));
        }

        @Test
        void shouldPersistANarrowWindowVerbatim() {
                seedWindowRealm();
                new StatRebuilder(em, daysAgo(30), daysAgo(0)).rebuild("realm-w");
                em.clear();

                assertEquals(daysAgo(30), globalInstant("realm-w", "WINDOW_START"));
                assertEquals(daysAgo(0), globalInstant("realm-w", "WINDOW_END"));
        }

        @Test
        void shouldCountUsersInsideTheWindowForNumUsers() {
                seedWindowRealm();
                new StatRebuilder(em, daysAgo(30), daysAgo(0)).rebuild("realm-w");
                em.clear();

                assertEquals(2, globalValue("realm-w", "NUM_USERS"));
        }

        @Test
        void shouldExcludeLoginsOutsideTheWindowFromNodeCounts() {
                seedWindowRealm();
                new StatRebuilder(em, daysAgo(30), daysAgo(0)).rebuild("realm-w");
                em.clear();

                assertEquals(1, marginalCnt("realm-w", FeatureKey.IP_ADDRESS, "ip-recent"));
                assertEquals(1, marginalCnt("realm-w", FeatureKey.IP_ADDRESS, "ip-mid"));
                assertEquals(0, marginalCnt("realm-w", FeatureKey.IP_ADDRESS, "ip-old"));
        }

        @Test
        void shouldExcludeLoginsAtTheWindowEnd() {
                LoginHistoryMapper mapper = new LoginHistoryMapper();
                em.persist(mapper.toEntity(LoginContextFixtures.builder("realm-w", "user-1")
                                .ip("ip-recent").timestamp(NOW).build()));
                em.flush();

                new StatRebuilder(em, daysAgo(30), daysAgo(0)).rebuild("realm-w");
                em.clear();

                assertEquals(0, globalValue("realm-w", "NUM_GLOBAL"));
                assertEquals(0, marginalCnt("realm-w", FeatureKey.IP_ADDRESS, "ip-recent"));
        }

        @Test
        void shouldWriteAGlobalRowWithZeroCountWhenNoLoginFallsInsideTheWindow() {
                seedWindowRealm();
                new StatRebuilder(em, daysAgo(200), daysAgo(150)).rebuild("realm-w");
                em.clear();

                assertEquals(1, globalRows("realm-w"));
                assertEquals(0, globalValue("realm-w", "NUM_GLOBAL"));
                assertEquals(0, globalValue("realm-w", "NUM_USERS"));
                assertEquals(daysAgo(200), globalInstant("realm-w", "WINDOW_START"));
        }

        @Test
        void shouldWriteNoGlobalRowForARealmWithoutLogins() {
                new StatRebuilder(em, WIDE_START, WIDE_END).rebuild("realm-empty");
                em.clear();

                assertEquals(0, globalRows("realm-empty"));
        }

        @Test
        void shouldRejectAWindowThatDoesNotStartBeforeItsEnd() {
                assertThrows(IllegalArgumentException.class,
                                () -> new StatRebuilder(em, WIDE_END, WIDE_START));
                assertThrows(IllegalArgumentException.class,
                                () -> new StatRebuilder(em, WIDE_START, WIDE_START));
        }

        private void seedWindowRealm() {
                LoginHistoryMapper mapper = new LoginHistoryMapper();
                em.persist(mapper.toEntity(LoginContextFixtures.builder("realm-w", "user-1")
                                .ip("ip-recent").timestamp(NOW.minus(10, ChronoUnit.DAYS)).build()));
                em.persist(mapper.toEntity(LoginContextFixtures.builder("realm-w", "user-2")
                                .ip("ip-mid").timestamp(NOW.minus(20, ChronoUnit.DAYS)).build()));
                em.persist(mapper.toEntity(LoginContextFixtures.builder("realm-w", "user-3")
                                .ip("ip-old").timestamp(NOW.minus(100, ChronoUnit.DAYS)).build()));
                em.flush();
        }

        private static Instant daysAgo(int days) {
                return NOW.minus(days, ChronoUnit.DAYS);
        }

        private long marginalCnt(String realmId, FeatureKey child, String childRawValue) {
                return nodeCntRaw(realmId, ROOT, ROOT, child.getKey(), child.toAggregateValue(childRawValue));
        }

        private long nodeCnt(String realmId, FeatureKey parent, String parentRawValue,
                        FeatureKey child, String childRawValue) {
                return nodeCntRaw(realmId, parent.getKey(), parent.toAggregateValue(parentRawValue),
                                child.getKey(), child.toAggregateValue(childRawValue));
        }

        private long nodeCntRaw(String realmId, String parentFeature, String parentValue,
                        String childFeature, String childValue) {
                Object result = em.createNativeQuery(
                                "SELECT COALESCE(MAX(CNT), 0) FROM RBA_STAT_NODE"
                                                + " WHERE REALM_ID = :realmId AND PARENT_FEATURE = :parentFeature"
                                                + " AND PARENT_VALUE = :parentValue AND CHILD_FEATURE = :childFeature"
                                                + " AND CHILD_VALUE = :childValue")
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", parentFeature)
                                .setParameter("parentValue", parentValue)
                                .setParameter("childFeature", childFeature)
                                .setParameter("childValue", childValue)
                                .getSingleResult();
                return ((Number) result).longValue();
        }

        private long parentTotal(String realmId, FeatureKey parent, String parentRawValue,
                        FeatureKey child) {
                return parentColumn(realmId, parent.getKey(), parent.toAggregateValue(parentRawValue),
                                child, "TOTAL_CNT");
        }

        private long parentDistinct(String realmId, FeatureKey parent, String parentRawValue,
                        FeatureKey child) {
                return parentColumn(realmId, parent.getKey(), parent.toAggregateValue(parentRawValue),
                                child, "DISTINCT_CHILD_CNT");
        }

        private long parentDistinctMarginal(String realmId, FeatureKey child) {
                return parentColumn(realmId, ROOT, ROOT, child, "DISTINCT_CHILD_CNT");
        }

        private long parentColumn(String realmId, String parentFeature, String parentValue,
                        FeatureKey child, String column) {
                Object result = em.createNativeQuery(
                                "SELECT COALESCE(MAX(" + column + "), 0) FROM RBA_STAT_PARENT"
                                                + " WHERE REALM_ID = :realmId AND PARENT_FEATURE = :parentFeature"
                                                + " AND PARENT_VALUE = :parentValue AND CHILD_FEATURE = :childFeature")
                                .setParameter("realmId", realmId)
                                .setParameter("parentFeature", parentFeature)
                                .setParameter("parentValue", parentValue)
                                .setParameter("childFeature", child.getKey())
                                .getSingleResult();
                return ((Number) result).longValue();
        }

        private long globalValue(String realmId, String column) {
                Object result = em.createNativeQuery(
                                "SELECT COALESCE(MAX(" + column + "), 0) FROM RBA_STAT_GLOBAL"
                                                + " WHERE REALM_ID = :realmId")
                                .setParameter("realmId", realmId)
                                .getSingleResult();
                return ((Number) result).longValue();
        }

        private Instant globalInstant(String realmId, String column) {
                Object result = em.createNativeQuery(
                                "SELECT " + column + " FROM RBA_STAT_GLOBAL"
                                                + " WHERE REALM_ID = :realmId")
                                .setParameter("realmId", realmId)
                                .getSingleResult();
                return Instant.ofEpochMilli(((Number) result).longValue());
        }

        private long globalRows(String realmId) {
                Object result = em.createNativeQuery(
                                "SELECT COUNT(*) FROM RBA_STAT_GLOBAL WHERE REALM_ID = :realmId")
                                .setParameter("realmId", realmId)
                                .getSingleResult();
                return ((Number) result).longValue();
        }
}