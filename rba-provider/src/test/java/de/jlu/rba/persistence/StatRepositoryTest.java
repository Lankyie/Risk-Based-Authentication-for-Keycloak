package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.FeatureKey;
import de.jlu.rba.model.LoginContext;
import de.jlu.rba.model.StatEdge;

class StatRepositoryTest extends PersistenceTestBase {

    private static final long WIDE_START = Instant.parse("2000-01-01T00:00:00Z").toEpochMilli();
    private static final long WIDE_END = Instant.parse("2099-01-01T00:00:00Z").toEpochMilli();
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
    void shouldSumDistinctChildCountsOverThreeUaEdges() {
        assertEquals(6, repository.conditionalUnseen("realm-a", FeatureKey.UA_STRING, "ua-2"));
        assertEquals(4, repository.conditionalUnseen("realm-a", FeatureKey.UA_STRING, "ua-1"));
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
    void shouldFindNodeCountByRawUserAgentValue() {
        assertEquals(3, repository.nodeCount("realm-a", StatEdge.UA_STRING_MARGINAL,
                StatEdge.ROOT, LoginContextFixtures.UA_1));
    }
}