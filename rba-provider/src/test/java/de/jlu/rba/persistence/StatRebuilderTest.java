package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStatsSnapshot;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.StatWindow;

class StatRebuilderTest extends PersistenceTestBase {

    private static final Instant WIDE_START = Instant.parse("2000-01-01T00:00:00Z");
    private static final Instant WIDE_END = Instant.parse("2099-01-01T00:00:00Z");

    private GlobalStatsSnapshotLoader snapshotLoader;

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

        snapshotLoader = new GlobalStatsSnapshotLoader(em);
    }

    @Test
    void shouldReturnGlobalCounts() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u").ip("ip-1").build();
        GlobalStatsSnapshot snap = snapshot("realm-a", ctx);

        assertEquals(6, snap.numGlobal());
        assertEquals(3, snap.numUsers());
    }

    @Test
    void shouldExposeTheWindowUsedForTheRebuild() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u").ip("ip-1").build();
        StatWindow window = snapshot("realm-a", ctx).window().orElseThrow();

        assertEquals(WIDE_START, window.start());
        assertEquals(WIDE_END, window.end());
    }

    @Test
    void shouldReadNodeCountsForMarginalAndConditionalEdges() {
        LoginContext deCtx = LoginContextFixtures.builder("realm-a", "u")
                .ip("ip-1").country("DE").asn("asn-1").build();
        LoginContext atCtx = LoginContextFixtures.builder("realm-a", "u")
                .ip("ip-1").country("AT").asn("asn-1").build();

        GlobalStatsSnapshot deSnap = snapshot("realm-a", deCtx);
        GlobalStatsSnapshot atSnap = snapshot("realm-a", atCtx);

        assertEquals(3, deSnap.nodeCount(StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, "ip-1"));
        assertEquals(2, deSnap.nodeCount(StatEdge.COUNTRY_GIVEN_IP, "ip-1", "DE"));
        assertEquals(1, atSnap.nodeCount(StatEdge.COUNTRY_GIVEN_IP, "ip-1", "AT"));
        assertEquals(3, deSnap.nodeCount(StatEdge.ASN_GIVEN_IP, "ip-1", "asn-1"));
    }

    @Test
    void shouldReturnZeroForUnseenChildValue() {
        LoginContext frCtx = LoginContextFixtures.builder("realm-a", "u")
                .ip("ip-1").country("FR").build();

        assertEquals(0, snapshot("realm-a", frCtx).nodeCount(StatEdge.COUNTRY_GIVEN_IP, "ip-1", "FR"));
    }

    @Test
    void shouldKeepRealmsSeparateOnRead() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u").ip("ip-1").build();

        assertEquals(3, snapshot("realm-a", ctx).nodeCount(StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, "ip-1"));
        assertEquals(1, snapshot("realm-b", ctx).nodeCount(StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, "ip-1"));
    }

    @Test
    void shouldCountValuesViaMarginalEdge() {
        LoginContext ip1Ctx = LoginContextFixtures.builder("realm-a", "u").ip("ip-1").build();
        LoginContext ua1Ctx = LoginContextFixtures.builder("realm-a", "u").userAgent(LoginContextFixtures.UA_1).build();
        LoginContext unseenIpCtx = LoginContextFixtures.builder("realm-a", "u").ip("ip-never-seen").build();

        assertEquals(3, snapshot("realm-a", ip1Ctx).count(FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(3, snapshot("realm-a", ua1Ctx).count(FeatureKey.UA_STRING, ua(LoginContextFixtures.UA_1)));
        assertEquals(0, snapshot("realm-a", unseenIpCtx).count(FeatureKey.IP_ADDRESS, "ip-never-seen"));
    }

    @Test
    void shouldAgreeBetweenCountAndMarginalNodeCount() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u").ip("ip-1").build();
        GlobalStatsSnapshot snap = snapshot("realm-a", ctx);

        assertEquals(
                snap.nodeCount(StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, "ip-1"),
                snap.count(FeatureKey.IP_ADDRESS, "ip-1"));
    }

    @Test
    void shouldKeepCountsWithinGlobalObservations() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u").ip("ip-1").build();
        GlobalStatsSnapshot snap = snapshot("realm-a", ctx);

        long observations = snap.observations(FeatureKey.IP_ADDRESS);
        assertTrue(observations <= snap.numGlobal(),
                "observations " + observations + " exceed numGlobal");
        assertTrue(snap.count(FeatureKey.IP_ADDRESS, "ip-1") <= observations,
                "count exceeds observations " + observations);
    }

    @Test
    void shouldReturnGlobalDistinctCountForLoadedDistinctFeatures() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u")
                .ip("ip-1")
                .asn("asn-1")
                .country("DE")
                .userAgent(LoginContextFixtures.UA_1)
                .browser("Firefox")
                .os("Linux")
                .deviceType("desktop")
                .rtt("r1", "fast")
                .build();
        GlobalStatsSnapshot snap = snapshot("realm-a", ctx);

        assertEquals(2, snap.distinct(FeatureKey.IP_ASN), "IP_ASN distinct count");
        assertEquals(2, snap.distinct(FeatureKey.IP_COUNTRY), "IP_COUNTRY distinct count");
        assertEquals(3, snap.distinct(FeatureKey.UA_BROWSER), "UA_BROWSER distinct count");
        assertEquals(3, snap.distinct(FeatureKey.UA_OS), "UA_OS distinct count");
        assertEquals(2, snap.distinct(FeatureKey.UA_DEVICE_TYPE), "UA_DEVICE_TYPE distinct count");
    }

    @Test
    void shouldRebuildNestingEdges() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u")
                .country("DE").asn("asn-1").build();
        GlobalStatsSnapshot snap = snapshot("realm-a", ctx);

        assertTrue(snap.nodeCount(StatEdge.ASN_GIVEN_COUNTRY, "DE", "asn-1") >= 2,
                "nesting edge ASN_GIVEN_COUNTRY was not rebuilt");
        assertTrue(snap.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE") >= 2);
    }

    @Test
    void shouldTreatLeafGroupingsAsUnseenOne() {
        LoginContext asnCtx = LoginContextFixtures.builder("realm-a", "u").asn("asn-1").build();
        LoginContext countryCtx = LoginContextFixtures.builder("realm-a", "u").country("country-never-seen").build();

        assertEquals(1, snapshot("realm-a", asnCtx).conditionalUnseen(FeatureKey.IP_ASN, "asn-1"));
        assertEquals(1, snapshot("realm-a", countryCtx).conditionalUnseen(FeatureKey.IP_COUNTRY, "country-never-seen"));
    }

    @Test
    void shouldKeepPairCountsWithinGroupCounts() {
        LoginContext ctx = LoginContextFixtures.builder("realm-a", "u")
                .ip("ip-1").country("DE").asn("asn-1").build();
        GlobalStatsSnapshot snap = snapshot("realm-a", ctx);

        long ipPair = snap.nodeCount(StatEdge.ASN_GIVEN_IP, "ip-1", "asn-1");
        long countryPair = snap.nodeCount(StatEdge.ASN_GIVEN_COUNTRY, "DE", "asn-1");
        long asnGroup = snap.count(FeatureKey.IP_ASN, "asn-1");
        long countryGroup = snap.count(FeatureKey.IP_COUNTRY, "DE");

        assertTrue(ipPair <= asnGroup, "ip pair " + ipPair + " exceeds asn group " + asnGroup);
        assertTrue(countryPair <= asnGroup, "country pair " + countryPair + " exceeds asn group " + asnGroup);
        assertTrue(countryPair <= countryGroup,
                "country pair " + countryPair + " exceeds country group " + countryGroup);
    }

    private GlobalStatsSnapshot snapshot(String realmId, LoginContext context) {
        return snapshotLoader.loadSnapshot(realmId, ReadSet.forLogin(context.features()));
    }

    private static String ua(String raw) {
        return FeatureKey.UA_STRING.toAggregateValue(raw);
    }
}