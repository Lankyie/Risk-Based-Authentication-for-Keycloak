package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.stats.GlobalStatsSnapshot;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatWindow;
import de.jlu.rba.model.stats.UserHistory;

class PersistenceDifferentialTest extends PersistenceTestBase {

    @Test
    void snapshotMatchesUserHistoryAcrossProbesAndWindow() {
        String realmId = "realm-diff-primary";
        String userId = "user-1";

        Instant windowStart = Instant.parse("2026-01-01T00:00:00Z");
        Instant windowEnd = Instant.parse("2026-01-02T00:00:00Z");

        List<FeatureValues> probes = DifferentialTestFixture.seedSingleUserLogins(
                em, realmId, userId, windowStart, 42L, 30);
        em.flush();

        new StatRebuilder(em, windowStart, windowEnd).rebuild(realmId);

        LoginHistoryReader historyReader = new LoginHistoryReader(em, 100);
        GlobalStatsSnapshotLoader loader = new GlobalStatsSnapshotLoader(em);
        StatWindow expectedWindow = new StatWindow(windowStart, windowEnd);
        UserHistory history = historyReader.loadUserHistory(realmId, userId, expectedWindow);
        DifferentialTestFixture fixture = new DifferentialTestFixture();

        for (FeatureValues probe : probes) {
            ReadSet readSet = ReadSet.forLogin(probe);
            GlobalStatsSnapshot snapshot = loader.loadSnapshot(realmId, readSet);

            assertNotNull(snapshot);
            assertEquals(expectedWindow, snapshot.window().orElseThrow());
            fixture.assertMatchesOracle(history, snapshot, "GlobalStatsSnapshot", readSet, true);
        }

        fixture.assertProbesWereNonTrivial();

        ReadSet unseenReadSet = ReadSet.forLogin(DifferentialTestFixture.unseenProbeValues());
        GlobalStatsSnapshot unseenSnapshot = loader.loadSnapshot(realmId, unseenReadSet);
        assertEquals(expectedWindow, unseenSnapshot.window().orElseThrow());
        fixture.assertMatchesOracle(history, unseenSnapshot, "GlobalStatsSnapshot(unseen)", unseenReadSet, false);
    }

    @Test
    void isolatesRealmsAcrossEntireSnapshotWithOverlappingValues() {
        String realmA = "realm-diff-a";
        String realmB = "realm-diff-b";

        Instant windowStart = Instant.parse("2026-01-01T00:00:00Z");
        Instant windowEnd = Instant.parse("2026-01-02T00:00:00Z");

        List<FeatureValues> probesA = DifferentialTestFixture.seedSingleUserLogins(
                em, realmA, "user-a", windowStart, 10L, 15);
        probesA.add(DifferentialTestFixture.unseenProbeValues());
        DifferentialTestFixture.seedSingleUserLogins(
                em, realmB, "user-b", windowStart, 10L, 25);
        em.flush();

        StatRebuilder rebuilder = new StatRebuilder(em, windowStart, windowEnd);
        rebuilder.rebuild(realmA);
        rebuilder.rebuild(realmB);

        LoginHistoryReader historyReader = new LoginHistoryReader(em, 100);
        GlobalStatsSnapshotLoader loader = new GlobalStatsSnapshotLoader(em);
        StatWindow window = new StatWindow(windowStart, windowEnd);
        UserHistory historyA = historyReader.loadUserHistory(realmA, "user-a", window);
        DifferentialTestFixture fixture = new DifferentialTestFixture();

        for (FeatureValues probe : probesA) {
            ReadSet readSet = ReadSet.forLogin(probe);
            GlobalStatsSnapshot snapA = loader.loadSnapshot(realmA, readSet);
            fixture.assertMatchesOracle(historyA, snapA, "Snapshot(realmA)", readSet, false);
        }
    }

    @Test
    void leavesWindowEmptyAndThrowsOnGlobalGettersWhenNoGlobalRowExists() {
        String realmWithoutGlobal = "realm-no-global";
        ReadSet readSet = ReadSet.forLogin(DifferentialTestFixture.unseenProbeValues());

        GlobalStatsSnapshotLoader loader = new GlobalStatsSnapshotLoader(em);
        GlobalStatsSnapshot snapshot = loader.loadSnapshot(realmWithoutGlobal, readSet);

        assertTrue(snapshot.window().isEmpty());
        assertThrows(IllegalStateException.class, snapshot::numGlobal);
        assertThrows(IllegalStateException.class, snapshot::numUsers);
        assertThrows(IllegalStateException.class, () -> snapshot.observations(FeatureKey.IP_COUNTRY));
    }

    @Test
    void enforcesUnresolvedInvariantForAllUnresolvedProbe() {
        String realmId = "realm-all-unresolved";
        String userId = "user-unres";
        Instant windowStart = Instant.parse("2026-01-01T00:00:00Z");
        Instant windowEnd = Instant.parse("2026-01-02T00:00:00Z");

        DifferentialTestFixture.seedExplicitUnresolvedRows(em, realmId, userId, windowStart, 5);
        DifferentialTestFixture.seedSingleUserLogins(em, realmId, userId, windowStart, 7L, 5);
        em.flush();

        new StatRebuilder(em, windowStart, windowEnd).rebuild(realmId);

        ReadSet readSet = ReadSet.forLogin(DifferentialTestFixture.allUnresolvedProbeValues());
        assertTrue(readSet.nodeKeys().isEmpty(), "Expected empty nodeKeys for all-UNRESOLVED probe");

        GlobalStatsSnapshotLoader loader = new GlobalStatsSnapshotLoader(em);
        GlobalStatsSnapshot snapshot = loader.loadSnapshot(realmId, readSet);

        assertNotNull(snapshot);
        assertEquals(10L, snapshot.numGlobal());
    }
}