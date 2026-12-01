package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.StatEdge;

class StatRepositoryTest extends PersistenceTestBase {

    private static final Instant WIDE_START = Instant.parse("2000-01-01T00:00:00Z");
    private static final Instant WIDE_END = Instant.parse("2099-01-01T00:00:00Z");
    private static final int MAX_HISTORY_ROWS = 500_000;

    private StatRepository repository;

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

        repository = new StatRepository(em, MAX_HISTORY_ROWS);
    }

    @Test
    void shouldSumDistinctChildCountsOverTwoIpEdges() {
        assertEquals(4, repository.conditionalUnseen("realm-a", FeatureKey.IP_ADDRESS, "ip-1"));
    }

    @Test
    void shouldReturnOneForUnknownParentValue() {
        assertEquals(1, repository.conditionalUnseen("realm-a", FeatureKey.IP_ADDRESS, "ip-never-seen"));
    }

    @Test
    void shouldReturnGlobalCounts() {
        assertEquals(6, repository.numGlobal("realm-a"));
        assertEquals(3, repository.numUsers("realm-a"));
    }

    @Test
    void shouldReturnZeroForUnknownRealm() {
        StatRepository other = new StatRepository(em, MAX_HISTORY_ROWS);

        assertEquals(0, other.numGlobal("realm-does-not-exist"));
        assertEquals(1, other.conditionalUnseen("realm-does-not-exist", FeatureKey.IP_ADDRESS, "ip-1"));
    }

    @Test
    void shouldExposeTheWindowUsedForTheRebuild() {
        StatRepository.StatWindow window = repository.window("realm-a").orElseThrow();

        assertEquals(WIDE_START, window.start());
        assertEquals(WIDE_END, window.end());
    }

    @Test
    void shouldReturnAnEmptyWindowForAnUnknownRealm() {
        assertTrue(new StatRepository(em, MAX_HISTORY_ROWS)
                .window("realm-does-not-exist").isEmpty());
    }

    @Test
    void shouldReadNodeCountsForMarginalAndConditionalEdges() {
        assertEquals(3, repository.nodeCount("realm-a", StatEdge.IP_ADDRESS_MARGINAL,
                StatEdge.ROOT, "ip-1"));
        assertEquals(2, repository.nodeCount("realm-a", StatEdge.COUNTRY_GIVEN_IP, "ip-1", "DE"));
        assertEquals(1, repository.nodeCount("realm-a", StatEdge.COUNTRY_GIVEN_IP, "ip-1", "AT"));
        assertEquals(3, repository.nodeCount("realm-a", StatEdge.ASN_GIVEN_IP, "ip-1", "asn-1"));
    }

    @Test
    void shouldReturnZeroForUnseenChildValue() {
        assertEquals(0, repository.nodeCount("realm-a", StatEdge.COUNTRY_GIVEN_IP, "ip-1", "FR"));
    }

    @Test
    void shouldReadParentTotals() {
        assertEquals(3, repository.parentTotal("realm-a", StatEdge.COUNTRY_GIVEN_IP, "ip-1"));
        assertEquals(3, repository.parentTotal("realm-a", StatEdge.ASN_GIVEN_IP, "ip-1"));
        assertEquals(0, repository.parentTotal("realm-a", StatEdge.COUNTRY_GIVEN_IP, "ip-3"));
    }

    @Test
    void shouldKeepRealmsSeparateOnRead() {
        assertEquals(3, repository.nodeCount("realm-a", StatEdge.IP_ADDRESS_MARGINAL,
                StatEdge.ROOT, "ip-1"));
        assertEquals(1, repository.nodeCount("realm-b", StatEdge.IP_ADDRESS_MARGINAL,
                StatEdge.ROOT, "ip-1"));
    }

    @Test
    void shouldNotConvertRawUserAgentValues() {
        assertEquals(0, repository.nodeCount("realm-a", StatEdge.UA_STRING_MARGINAL,
                StatEdge.ROOT, LoginContextFixtures.UA_1));
        assertEquals(1, repository.conditionalUnseen("realm-a", FeatureKey.UA_STRING, "ua-2"));
    }

    @Test
    void shouldCountValuesViaMarginalEdge() {
        assertEquals(3, repository.count("realm-a", FeatureKey.IP_ADDRESS, "ip-1"));
        assertEquals(3, repository.count("realm-a", FeatureKey.UA_STRING, ua(LoginContextFixtures.UA_1)));
        assertEquals(0, repository.count("realm-a", FeatureKey.IP_ADDRESS, "ip-never-seen"));
        assertEquals(0, repository.count("realm-does-not-exist", FeatureKey.IP_ADDRESS, "ip-1"));
    }

    @Test
    void shouldAgreeBetweenCountAndMarginalNodeCount() {
        assertEquals(
                repository.nodeCount("realm-a", StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, "ip-1"),
                repository.count("realm-a", FeatureKey.IP_ADDRESS, "ip-1"));
    }

    @Test
    void shouldKeepCountsWithinGlobalObservations() {
        long observations = repository.globalObservations("realm-a", FeatureKey.IP_ADDRESS);
        assertTrue(observations <= repository.numGlobal("realm-a"),
                "observations " + observations + " exceed numGlobal");
        assertTrue(repository.count("realm-a", FeatureKey.IP_ADDRESS, "ip-1") <= observations,
                "count exceeds observations " + observations);
    }

    @Test
    void shouldReturnGlobalDistinctCountForEachFeature() {
        assertEquals(3, repository.distinct("realm-a", FeatureKey.IP_ADDRESS),
                "IP_ADDRESS distinct count");
        assertEquals(2, repository.distinct("realm-a", FeatureKey.IP_ASN),
                "IP_ASN distinct count");
        assertEquals(2, repository.distinct("realm-a", FeatureKey.IP_COUNTRY),
                "IP_COUNTRY distinct count");
        assertEquals(3, repository.distinct("realm-a", FeatureKey.UA_STRING),
                "UA_STRING distinct count");
        assertEquals(3, repository.distinct("realm-a", FeatureKey.UA_BROWSER),
                "UA_BROWSER distinct count");
        assertEquals(3, repository.distinct("realm-a", FeatureKey.UA_OS),
                "UA_OS distinct count");
        assertEquals(2, repository.distinct("realm-a", FeatureKey.UA_DEVICE_TYPE),
                "UA_DEVICE_TYPE distinct count");
        assertEquals(4, repository.distinct("realm-a", FeatureKey.RTT_BUCKET),
                "RTT_BUCKET distinct count");
    }

    @Test
    void shouldReturnZeroDistinctValuesForUnknownRealm() {
        assertEquals(0, repository.distinct("realm-does-not-exist", FeatureKey.IP_ADDRESS));
        assertEquals(0, repository.distinct("realm-does-not-exist", FeatureKey.IP_ASN));
    }

    @Test
    void shouldReturnDistinctCountIndependentOfConditionalUnseenCount() {
        long distinct = repository.distinct("realm-a", FeatureKey.IP_ADDRESS);
        long conditionalUnseen = repository.conditionalUnseen("realm-a", FeatureKey.IP_ADDRESS, "ip-1");

        assertEquals(3, distinct);
        assertEquals(4, conditionalUnseen);
        assertTrue(distinct < conditionalUnseen);
    }

    @Test
    void shouldRebuildNestingEdges() {
        assertTrue(repository.nodeCount("realm-a", StatEdge.ASN_GIVEN_COUNTRY, "DE", "asn-1") >= 2,
                "nesting edge ASN_GIVEN_COUNTRY was not rebuilt");
        assertTrue(repository.conditionalUnseen("realm-a", FeatureKey.IP_COUNTRY, "DE") >= 2);
    }

    @Test
    void shouldTreatLeafGroupingsAsUnseenOne() {
        assertEquals(1, repository.conditionalUnseen("realm-a", FeatureKey.IP_ASN, "asn-1"));
        assertEquals(1, repository.conditionalUnseen("realm-a", FeatureKey.IP_COUNTRY, "country-never-seen"));
    }

    @Test
    void shouldKeepPairCountsWithinGroupCounts() {
        long ipPair = repository.nodeCount("realm-a", StatEdge.ASN_GIVEN_IP, "ip-1", "asn-1");
        long countryPair = repository.nodeCount("realm-a", StatEdge.ASN_GIVEN_COUNTRY, "DE", "asn-1");
        long asnGroup = repository.count("realm-a", FeatureKey.IP_ASN, "asn-1");
        long countryGroup = repository.count("realm-a", FeatureKey.IP_COUNTRY, "DE");

        assertTrue(ipPair <= asnGroup, "ip pair " + ipPair + " exceeds asn group " + asnGroup);
        assertTrue(countryPair <= asnGroup, "country pair " + countryPair + " exceeds asn group " + asnGroup);
        assertTrue(countryPair <= countryGroup,
                "country pair " + countryPair + " exceeds country group " + countryGroup);
    }

    @Test
    void shouldLeaveTopLevelUnseenUnchangedByNestingEdges() {
        assertEquals(4, repository.conditionalUnseen("realm-a", FeatureKey.IP_ADDRESS, "ip-1"));
    }

    private static String ua(String raw) {
        return FeatureKey.UA_STRING.toAggregateValue(raw);
    }

    @Test
    void shouldFailLoudlyForFeatureWithoutMarginalEdge() {
        for (FeatureKey key : FeatureKey.values()) {
            boolean hasMarginal = false;
            for (StatEdge edge : StatEdge.values()) {
                hasMarginal |= edge.isMarginal() && edge.child() == key;
            }
            if (!hasMarginal) {
                IllegalArgumentException ex = assertThrows(
                        IllegalArgumentException.class,
                        () -> repository.count("realm-a", key, "anything"),
                        "feature " + key);
                assertTrue(ex.getMessage().contains(key.name()),
                        "expected feature key " + key + " in message: " + ex.getMessage());
            }
        }
    }
}