package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.LoginContext;

class RealmDataRemovalTest extends PersistenceTestBase {

    private static final long WIDE_START = Instant.parse("2000-01-01T00:00:00Z").toEpochMilli();
    private static final long WIDE_END = Instant.parse("2099-01-01T00:00:00Z").toEpochMilli();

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
    void shouldRemoveOnlyTheGivenRealm() {
        new RealmDataCleaner(em).deleteRealmData("realm-a");
        em.clear();

        assertEquals(0L, countRows("RBA_LOGIN_HISTORY", "realm-a"));
        assertEquals(0L, countRows("RBA_STAT_NODE", "realm-a"));
        assertEquals(0L, countRows("RBA_STAT_PARENT", "realm-a"));
        assertEquals(0L, countRows("RBA_STAT_GLOBAL", "realm-a"));

        assertEquals(1L, countRows("RBA_LOGIN_HISTORY", "realm-b"));
        assertTrue(countRows("RBA_STAT_NODE", "realm-b") > 0);
        assertTrue(countRows("RBA_STAT_PARENT", "realm-b") > 0);
        assertEquals(1L, countRows("RBA_STAT_GLOBAL", "realm-b"));
    }

    @Test
    void shouldLeaveNoWindowBehindForTheRemovedRealm() {
        new RealmDataCleaner(em).deleteRealmData("realm-a");
        em.clear();

        assertTrue(new StatRepository(em, 500).window("realm-a").isEmpty());
        assertTrue(new StatRepository(em, 500).window("realm-b").isPresent());
    }

    private long countRows(String table, String realmId) {
        Object result = em.createNativeQuery(
                "SELECT COUNT(*) FROM " + table + " WHERE REALM_ID = :realmId")
                .setParameter("realmId", realmId)
                .getSingleResult();
        return ((Number) result).longValue();
    }
}