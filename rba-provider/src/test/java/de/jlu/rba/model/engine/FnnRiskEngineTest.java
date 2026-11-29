package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;

class FnnRiskEngineTest {

    private static final double EXACT = 1e-12;

    private static final String IP_1 = "203.0.113.10";
    private static final String IP_2 = "198.51.100.20";
    private static final String IP_3 = "192.0.2.30";

    private static final String UA_1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0";
    private static final String UA_2 = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0";

    private FnnModel model;
    private FnnRiskEngine engine;

    @BeforeEach
    void setUp() {
        model = FnnModelLoader.loadDefault();
        engine = new FnnRiskEngine(model);
    }

    @Test
    void rejectsNullLoginContext() {
        assertThrows(
                NullPointerException.class,
                () -> engine.score(null, history(userRows()), standardGlobal()));
    }

    @Test
    void rejectsNullUserHistory() {
        assertThrows(
                NullPointerException.class,
                () -> engine.score(context(knownAttempt()), null, standardGlobal()));
    }

    @Test
    void constructorRejectsNullModel() {
        assertThrows(
                NullPointerException.class,
                () -> new FnnRiskEngine(null));
    }

    @Test
    void rejectsNullGlobalStats() {
        assertThrows(
                NullPointerException.class,
                () -> engine.score(context(knownAttempt()), history(userRows()), null));
    }

    @Test
    void emptyUserHistoryFailsLoudly() {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> engine.score(
                        context(knownAttempt()),
                        UserHistory.empty(),
                        standardGlobal()));

        assertEquals(
                "User history must contain at least one row.",
                exception.getMessage());
    }

    @Test
    void zeroGlobalUsersFailsLoudly() {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> engine.score(
                        context(knownAttempt()),
                        history(userRows()),
                        new FakeGlobalStats(0, concat(userRows(), otherRows()))));

        assertEquals(
                "Global stats must not be empty, scoring with FnnRiskEngine not possible: numGlobal=4, numUsers=0",
                exception.getMessage());
    }

    @Test
    void zeroGlobalRowsFailsLoudly() {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> engine.score(
                        context(knownAttempt()),
                        history(userRows()),
                        new FakeGlobalStats(1, List.of())));

        assertEquals(
                "Global stats must not be empty, scoring with FnnRiskEngine not possible: numGlobal=0, numUsers=1",
                exception.getMessage());
    }

    @Test
    void negativeGlobalUserCountFailsLoudly() {
        GlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long numUsers() {
                return -1;
            }
        };

        assertThrows(
                IllegalStateException.class,
                () -> engine.score(context(knownAttempt()), history(userRows()), broken));
    }

    @Test
    void negativeGlobalRowCountFailsLoudly() {
        GlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long numGlobal() {
                return -1;
            }
        };

        assertThrows(
                IllegalStateException.class,
                () -> engine.score(context(knownAttempt()), history(userRows()), broken));
    }

    @Test
    void userHistoryLargerThanGlobalHistoryFailsLoudly() {
        List<Map<FeatureKey, String>> threeRows = concat(
                userRows(),
                List.of(row(IP_3, "asn-2", "FR", UA_2, "Firefox.130", "Linux", "Desktop")));

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> engine.score(
                        context(knownAttempt()),
                        history(threeRows),
                        new FakeGlobalStats(2, otherRows())));

        assertTrue(
                exception.getMessage().contains("exceeds global history"),
                exception.getMessage());
    }

    @Test
    void scoreMatchesIndependentlyAssembledModelInput() {
        LoginContext loginContext = context(knownAttempt());
        UserHistory userHistory = history(userRows());
        GlobalStats globalStats = standardGlobal();

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                userHistory,
                globalStats,
                LikelihoodConfiguration.fnn());

        double[] inputs = FnnInputs.assemble(
                feature -> estimator.marginalLikelihood(
                        feature,
                        loginContext.features().getValue(feature),
                        LikelihoodSide.LOCAL),
                feature -> estimator.marginalLikelihood(
                        feature,
                        loginContext.features().getValue(feature),
                        LikelihoodSide.GLOBAL),
                (double) userHistory.loadedRows() / globalStats.numGlobal(),
                1.0 / globalStats.numUsers());

        double expected = model.score(inputs);
        double actual = engine.score(loginContext, userHistory, globalStats).value();

        assertEquals(expected, actual, EXACT);
    }

    @Test
    void scoreIsFiniteAndWithinUnitInterval() {
        double score = engine.score(
                context(knownAttempt()),
                history(userRows()),
                standardGlobal()).value();

        assertTrue(Double.isFinite(score), "score=" + score);
        assertTrue(score >= 0.0 && score <= 1.0, "score=" + score);
    }

    @Test
    void scoreIsRepeatableAndDoesNotMutateHistoryOrGlobalStats() {
        LoginContext loginContext = context(knownAttempt());
        UserHistory userHistory = history(userRows());
        GlobalStats globalStats = standardGlobal();

        double expected = engine.score(loginContext, userHistory, globalStats).value();

        for (int i = 0; i < 50; i++) {
            assertEquals(
                    expected,
                    engine.score(loginContext, userHistory, globalStats).value(),
                    0.0,
                    "iteration=" + i);
        }

        assertEquals(2, userHistory.loadedRows());
        assertEquals(4, globalStats.numGlobal());
        assertEquals(
                2,
                userHistory.countValueFrequencyInUserHistory(
                        FeatureKey.IP_ADDRESS,
                        FeatureKey.IP_ADDRESS.toAggregateValue(IP_1)));
    }

    @Test
    void usesLoadedRowsRatherThanTotalLoginsForPrior() {
        LoginContext loginContext = context(knownAttempt());
        GlobalStats globalStats = standardGlobal();

        UserHistory.Builder builder = new UserHistory.Builder().setTruncated(true);
        for (Map<FeatureKey, String> row : userRows()) {
            builder.addRow(aggregate(row));
        }
        UserHistory truncated = builder.build(100);

        double actual = engine.score(loginContext, truncated, globalStats).value();

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                truncated,
                globalStats,
                LikelihoodConfiguration.fnn());

        double[] inputs = FnnInputs.assemble(
                feature -> estimator.marginalLikelihood(
                        feature,
                        loginContext.features().getValue(feature),
                        LikelihoodSide.LOCAL),
                feature -> estimator.marginalLikelihood(
                        feature,
                        loginContext.features().getValue(feature),
                        LikelihoodSide.GLOBAL),
                (double) truncated.loadedRows() / globalStats.numGlobal(),
                1.0 / globalStats.numUsers());

        assertEquals(model.score(inputs), actual, EXACT);
    }

    @Test
    void unresolvedValuesStillProduceFiniteScore() {
        Map<FeatureKey, String> unresolved = knownAttempt();
        for (FeatureKey key : FnnInputs.featureOrder()) {
            unresolved.put(key, FeatureValues.UNRESOLVED);
        }

        double score = engine.score(
                context(unresolved),
                history(userRows()),
                standardGlobal()).value();

        assertTrue(Double.isFinite(score), "score=" + score);
        assertTrue(score >= 0.0 && score <= 1.0, "score=" + score);
    }

    @Test
    void modelIsLoadedAndHasExpectedInputOrder() {
        FnnModel loaded = FnnModelLoader.loadDefault();

        assertNotNull(loaded);
        assertEquals(FnnInputs.declaredOrder().length, FnnModel.INPUTS);
        assertEquals(String.join(" ", FnnInputs.declaredOrder()), loaded.inputOrder());
        assertTrue(!loaded.name().isBlank());
        assertTrue(!loaded.sourceSha256().isBlank());
    }

    @Test
    void modelOutputStaysWithinUnitIntervalForRegularAttempts() {
        UserHistory userHistory = history(userRows());
        GlobalStats globalStats = standardGlobal();

        List<Map<FeatureKey, String>> attempts = List.of(
                knownAttempt(),
                newAttempt(),
                row(IP_2, "asn-1", "DE", UA_1, "Firefox.120", "Windows.10", "Desktop"),
                row(FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED,
                        FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED));

        for (Map<FeatureKey, String> attempt : attempts) {
            double score = engine.score(context(attempt), userHistory, globalStats).value();

            assertTrue(Double.isFinite(score), "score=" + score + ", attempt=" + attempt);
            assertTrue(score >= 0.0 && score <= 1.0, "score=" + score + ", attempt=" + attempt);
        }
    }

    private static LoginContext context(Map<FeatureKey, String> values) {
        return new LoginContext(
                new FeatureValues(values),
                new EventMetadata(
                        "fnn-test-realm",
                        "fnn-test-user",
                        Instant.parse("2026-01-15T12:00:00Z"),
                        "42"));
    }

    private static Map<FeatureKey, String> knownAttempt() {
        return row(IP_1, "asn-1", "DE", UA_1, "Firefox.120", "Windows.10", "Desktop");
    }

    private static Map<FeatureKey, String> newAttempt() {
        return row(IP_3, "asn-unseen", "KP", UA_2, "Firefox.130", "Linux", "Mobile");
    }

    private static Map<FeatureKey, String> row(
            String ip,
            String asn,
            String country,
            String ua,
            String browser,
            String os,
            String deviceType) {

        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

        for (FeatureKey key : FeatureKey.values()) {
            values.put(key, FeatureValues.UNRESOLVED);
        }

        values.put(FeatureKey.IP_ADDRESS, ip);
        values.put(FeatureKey.IP_ASN, asn);
        values.put(FeatureKey.IP_COUNTRY, country);
        values.put(FeatureKey.UA_STRING, ua);
        values.put(FeatureKey.UA_BROWSER, browser);
        values.put(FeatureKey.UA_OS, os);
        values.put(FeatureKey.UA_DEVICE_TYPE, deviceType);
        values.put(FeatureKey.RTT_BUCKET, FeatureValues.UNRESOLVED);

        return values;
    }

    private static List<Map<FeatureKey, String>> userRows() {
        return List.of(
                row(IP_1, "asn-1", "DE", UA_1, "Firefox.120", "Windows.10", "Desktop"),
                row(IP_1, "asn-1", "DE", UA_1, "Firefox.120", "Windows.10", "Desktop"));
    }

    private static List<Map<FeatureKey, String>> otherRows() {
        return List.of(
                row(IP_2, "asn-1", "DE", UA_1, "Firefox.120", "Windows.10", "Desktop"),
                row(IP_3, "asn-2", "FR", UA_2, "Firefox.130", "Linux", "Mobile"));
    }

    @SafeVarargs
    private static List<Map<FeatureKey, String>> concat(
            List<Map<FeatureKey, String>>... lists) {

        List<Map<FeatureKey, String>> result = new ArrayList<>();
        for (List<Map<FeatureKey, String>> list : lists) {
            result.addAll(list);
        }
        return result;
    }

    private static UserHistory history(List<Map<FeatureKey, String>> rows) {
        UserHistory.Builder builder = new UserHistory.Builder();

        for (Map<FeatureKey, String> row : rows) {
            builder.addRow(aggregate(row));
        }

        return builder.build(rows.size());
    }

    private static Map<FeatureKey, String> aggregate(Map<FeatureKey, String> raw) {
        Map<FeatureKey, String> result = new EnumMap<>(FeatureKey.class);

        for (Map.Entry<FeatureKey, String> entry : raw.entrySet()) {
            FeatureKey key = entry.getKey();
            String value = entry.getValue();

            result.put(
                    key,
                    FeatureValues.UNRESOLVED.equals(value)
                            ? value
                            : key.toAggregateValue(value));
        }

        return result;
    }

    private static FakeGlobalStats standardGlobal() {
        return new FakeGlobalStats(2, concat(userRows(), otherRows()));
    }

    private static class FakeGlobalStats implements GlobalStats {

        private final long numUsers;
        private final List<Map<FeatureKey, String>> rows;
        private final UserHistory aggregate;

        private FakeGlobalStats(long numUsers, List<Map<FeatureKey, String>> rawRows) {
            this.numUsers = numUsers;
            this.rows = new ArrayList<>();

            UserHistory.Builder builder = new UserHistory.Builder();

            for (Map<FeatureKey, String> raw : rawRows) {
                Map<FeatureKey, String> aggregatedRow = aggregate(raw);
                this.rows.add(aggregatedRow);
                builder.addRow(aggregatedRow);
            }

            this.aggregate = builder.build(this.rows.size());
        }

        @Override
        public long numGlobal() {
            return rows.size();
        }

        @Override
        public long numUsers() {
            return numUsers;
        }

        @Override
        public long observations(FeatureKey key) {
            return aggregate.observations(key);
        }

        @Override
        public long count(FeatureKey key, String aggregateValue) {
            return aggregate.countValueFrequencyInUserHistory(key, aggregateValue);
        }

        @Override
        public long parentTotal(StatEdge edge, String parentAggregateValue) {
            return aggregate.countEdgeTotalPerParentValue(edge, parentAggregateValue);
        }

        @Override
        public long nodeCount(
                StatEdge edge,
                String parentAggregateValue,
                String childAggregateValue) {
            return aggregate.countEdgeCountPerParentValue(
                    edge,
                    parentAggregateValue,
                    childAggregateValue);
        }

        @Override
        public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
            return aggregate.conditionalUnseen(parent, parentAggregateValue);
        }

        @Override
        public long distinct(FeatureKey key) {
            return aggregate.distinct(key);
        }
    }
}