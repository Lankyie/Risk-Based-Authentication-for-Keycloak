package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.stats.ReadSet;

class GlobalStatsSnapshotLoaderPersistenceTest extends PersistenceTestBase {

    @Test
    void loadSnapshotThrowsIllegalStateWithIllegalArgumentCauseWhenWindowStartAfterWindowEnd() {
        em.createNativeQuery(
                "INSERT INTO rba_stat_global (realm_id, window_start, window_end, num_global, num_users) "
                        + "VALUES (:realmId, :windowStart, :windowEnd, :numGlobal, :numUsers)")
                .setParameter("realmId", "realm-invalid-window")
                .setParameter("windowStart", 5_000L)
                .setParameter("windowEnd", 1_000L)
                .setParameter("numGlobal", 10L)
                .setParameter("numUsers", 2L)
                .executeUpdate();
        em.flush();
        em.clear();

        GlobalStatsSnapshotLoader loader = new GlobalStatsSnapshotLoader(em);

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> loader.loadSnapshot("realm-invalid-window", ReadSet.empty()));

        assertInstanceOf(IllegalArgumentException.class, exception.getCause());
    }
}