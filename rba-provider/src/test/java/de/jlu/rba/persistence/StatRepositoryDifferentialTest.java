package de.jlu.rba.persistence;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.UserHistory;

class StatRepositoryDifferentialTest extends PersistenceTestBase {

    @Test
    void globalStatsMatchSingleUserHistoryAfterRebuild() {
        String realmId = "realm-diff-single-user";
        String userId = "user-1";

        Instant windowStart = Instant.parse("2026-01-01T00:00:00Z");
        Instant windowEnd = Instant.parse("2026-01-02T00:00:00Z");

        List<FeatureValues> probes = DifferentialTestFixture.seedSingleUserLogins(
                em, realmId, userId, windowStart, 42L, 30);
        em.flush();

        StatRebuilder rebuilder = new StatRebuilder(em, windowStart, windowEnd);
        rebuilder.rebuild(realmId);

        StatRepository repository = new StatRepository(em, 100);
        UserHistory history = repository.loadUserHistory(realmId, userId);
        RepositoryGlobalStats stats = new RepositoryGlobalStats(repository, realmId);
        DifferentialTestFixture fixture = new DifferentialTestFixture();

        for (FeatureValues probeValues : probes) {
            ReadSet readSet = ReadSet.forLogin(probeValues);
            fixture.assertMatchesOracle(history, stats, "StatRepository", readSet, true);
        }

        fixture.assertProbesWereNonTrivial();

        ReadSet unseenReadSet = ReadSet.forLogin(DifferentialTestFixture.unseenProbeValues());
        fixture.assertMatchesOracle(history, stats, "StatRepository(unseen)", unseenReadSet, false);
    }
}