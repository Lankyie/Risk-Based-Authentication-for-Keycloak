package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.engine.FeatureWeightings.WeightedSubfeature;
import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;

class ExtendRiskEngineCharacterizationTest {

        private static final double EXACT = 1e-12;

        private static final double EXPECTED_KNOWN_DENSE_HISTORY_FREEMAN = 0.19625812359446718
                        / (1.0 - 0.19625812359446718);

        private static final double EXPECTED_NEW_IP_KNOWN_UA_FREEMAN = 0.7506134070161384 / (1.0 - 0.7506134070161384);

        private static final double EXPECTED_UNRESOLVED_UA_FREEMAN = 0.5648464163822525 / (1.0 - 0.5648464163822525);

        private static final double EXPECTED_CHANGED_PRIOR_FREEMAN = 0.149957206503003 / (1.0 - 0.149957206503003);

        private static final double EXPECTED_IP_AND_RTT_FREEMAN = 0.16297390448055143 / (1.0 - 0.16297390448055143);
        
        private static final String NEW_IP = "192.0.2.30";
        private static final String NEW_ASN = "asn-unseen";
        private static final String NEW_COUNTRY = "KP";

        private static final String NEW_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0";

        private final ExtendRiskEngine engine = new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));

        @Test
        void characterizesKnownIpAndUaWithDenseHistory() {
                assertFreeman(
                                EXPECTED_KNOWN_DENSE_HISTORY_FREEMAN,
                                scoreKnownDenseHistory());
        }

        @Test
        void characterizesNewIpWithKnownUa() {
                assertFreeman(
                                EXPECTED_NEW_IP_KNOWN_UA_FREEMAN,
                                scoreNewIpKnownUa());
        }

        @Test
        void characterizesNewIpAndNewUa() {
                assertFreeman(16.0, scoreNewIpNewUa());
        }

        @Test
        void characterizesUnresolvedUaValue() {
                assertFreeman(
                                EXPECTED_UNRESOLVED_UA_FREEMAN,
                                scoreUnresolvedUa());
        }

        @Test
        void characterizesDifferentHistoryAndGlobalPriorDimensions() {
                assertFreeman(
                                EXPECTED_CHANGED_PRIOR_FREEMAN,
                                scoreChangedPrior());
        }

        @Test
        void allCharacterizedScoresArePairwiseDistinct() {
                double[] scores = characterizationScores();

                for (int i = 0; i < scores.length; i++) {
                        for (int j = i + 1; j < scores.length; j++) {
                                assertNotEquals(
                                                scores[i],
                                                scores[j],
                                                EXACT,
                                                "Characterization scores must be pairwise distinct: index "
                                                                + i + " and index " + j);
                        }
                }
        }

        @Test
        void newIpAndUaScoreIsHigherThanKnownIpAndUaScore() {
                double known = scoreKnownDenseHistory();
                double newIp = scoreNewIpKnownUa();
                double newIpAndUa = scoreNewIpNewUa();

                assertTrue(
                                known < newIp,
                                "Known IP and UA score must be lower than new IP with known UA");

                assertTrue(
                                newIp < newIpAndUa,
                                "New IP with known UA score must be lower than new IP and new UA");

                assertTrue(
                                newIpAndUa > 0.9,
                                "New IP and UA score should be near 1.0");
        }

        @Test
        void characterizesIpAndRttWeightings() {
                assertFreeman(
                                EXPECTED_IP_AND_RTT_FREEMAN,
                                scoreIpAndRtt());
        }

        private double[] characterizationScores() {
                return new double[] {
                                scoreKnownDenseHistory(),
                                scoreNewIpKnownUa(),
                                scoreNewIpNewUa(),
                                scoreUnresolvedUa(),
                                scoreChangedPrior(),
                                scoreIpAndRtt()
                };
        }

        private double scoreKnownDenseHistory() {
                return score(
                                engine,
                                knownAttempt(),
                                userRows(),
                                standardGlobal());
        }

        private double scoreNewIpKnownUa() {
                Map<FeatureKey, String> attempt = knownAttempt();

                attempt.put(FeatureKey.IP_ADDRESS, NEW_IP);
                attempt.put(FeatureKey.IP_ASN, NEW_ASN);
                attempt.put(FeatureKey.IP_COUNTRY, NEW_COUNTRY);

                return score(
                                engine,
                                attempt,
                                userRows(),
                                standardGlobal());
        }

        private double scoreNewIpNewUa() {
                Map<FeatureKey, String> attempt = knownAttempt();

                attempt.put(FeatureKey.IP_ADDRESS, NEW_IP);
                attempt.put(FeatureKey.IP_ASN, NEW_ASN);
                attempt.put(FeatureKey.IP_COUNTRY, NEW_COUNTRY);

                attempt.put(FeatureKey.UA_STRING, NEW_UA);
                attempt.put(FeatureKey.UA_BROWSER, "Firefox.130");
                attempt.put(FeatureKey.UA_OS, "Linux");
                attempt.put(FeatureKey.UA_DEVICE_TYPE, "Mobile");

                return score(
                                engine,
                                attempt,
                                userRows(),
                                standardGlobal());
        }

        private double scoreUnresolvedUa() {
                Map<FeatureKey, String> attempt = knownAttempt();
                attempt.put(FeatureKey.UA_STRING, FeatureValues.UNRESOLVED);

                return score(
                                engine,
                                attempt,
                                userRows(),
                                standardGlobal());
        }

        private double scoreChangedPrior() {
                List<Map<FeatureKey, String>> changedUserRows = new ArrayList<>(userRows());

                changedUserRows.add(row("203.0.113.10", "asn-1", "DE"));

                List<Map<FeatureKey, String>> changedGlobalRows = new ArrayList<>(changedUserRows);

                changedGlobalRows.addAll(otherRows());

                FakeGlobalStats changedGlobal = new FakeGlobalStats(3, changedGlobalRows);

                return score(
                                engine,
                                knownAttempt(),
                                changedUserRows,
                                changedGlobal);
        }

        private double scoreIpAndRtt() {
                ExtendRiskEngine rttEngine = new ExtendRiskEngine(ipAndRttWeightings());

                return score(
                                rttEngine,
                                knownAttempt(),
                                userRows(),
                                rttGlobal());
        }

        private static double score(
                        RiskEngine riskEngine,
                        Map<FeatureKey, String> attempt,
                        List<Map<FeatureKey, String>> userRows,
                        GlobalStats global) {

                return riskEngine.score(
                                context(attempt),
                                history(userRows),
                                global).value();
        }

        private static void assertFreeman(
                        double expectedFreeman,
                        double actualScore) {

                assertEquals(
                                expectedFreeman / (1.0 + expectedFreeman),
                                actualScore,
                                EXACT,
                                "expected Freeman score " + expectedFreeman);
        }

        private static Map<FeatureKey, String> knownAttempt() {
                return row("203.0.113.10", "asn-1", "DE");
        }

        private static Map<FeatureKey, String> baseline() {
                Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

                for (FeatureKey key : FeatureKey.values()) {
                        values.put(key, "value-" + key.name());
                }

                values.put(FeatureKey.IP_ADDRESS, "203.0.113.10");
                values.put(FeatureKey.IP_ASN, "asn-1");
                values.put(FeatureKey.IP_COUNTRY, "DE");

                values.put(
                                FeatureKey.UA_STRING,
                                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0");
                values.put(FeatureKey.UA_BROWSER, "Firefox.120");
                values.put(FeatureKey.UA_OS, "Windows.10");
                values.put(FeatureKey.UA_DEVICE_TYPE, "Desktop");
                values.put(FeatureKey.RTT_BUCKET, "20");

                return values;
        }

        private static Map<FeatureKey, String> row(
                        String ip,
                        String asn,
                        String country) {

                Map<FeatureKey, String> values = baseline();

                values.put(FeatureKey.IP_ADDRESS, ip);
                values.put(FeatureKey.IP_ASN, asn);
                values.put(FeatureKey.IP_COUNTRY, country);

                return values;
        }

        private static List<Map<FeatureKey, String>> userRows() {
                return List.of(
                                row("203.0.113.10", "asn-1", "DE"),
                                row("203.0.113.10", "asn-1", "DE"));
        }

        private static List<Map<FeatureKey, String>> otherRows() {
                return List.of(
                                row("198.51.100.20", "asn-1", "DE"),
                                row("192.0.2.30", "asn-2", "FR"));
        }

        private static LoginContext context(
                        Map<FeatureKey, String> values) {

                return new LoginContext(
                                new FeatureValues(values),
                                new EventMetadata(
                                                "characterization-realm",
                                                "characterization-user",
                                                java.time.Instant.parse("2026-01-15T12:00:00Z"),
                                                "42"));
        }

        private static UserHistory history(
                        List<Map<FeatureKey, String>> rows) {

                UserHistory.Builder builder = new UserHistory.Builder();

                for (Map<FeatureKey, String> row : rows) {
                        builder.addRow(aggregate(row));
                }

                return builder.build(rows.size());
        }

        private static Map<FeatureKey, String> aggregate(
                        Map<FeatureKey, String> raw) {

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

        private static FeatureWeightings ipAndRttWeightings() {
                Map<FeatureKey, List<WeightedSubfeature>> weights = new EnumMap<>(FeatureKey.class);

                weights.put(
                                FeatureKey.IP_ADDRESS,
                                List.of(
                                                new WeightedSubfeature(FeatureKey.IP_ADDRESS, 0.6),
                                                new WeightedSubfeature(FeatureKey.IP_ASN, 0.3),
                                                new WeightedSubfeature(FeatureKey.IP_COUNTRY, 0.1)));

                weights.put(
                                FeatureKey.RTT_BUCKET,
                                List.of(
                                                new WeightedSubfeature(FeatureKey.RTT_BUCKET, 1.0)));

                return new FeatureWeightings(weights);
        }

        private static FakeGlobalStats standardGlobal() {
                List<Map<FeatureKey, String>> rows = new ArrayList<>(userRows());

                rows.addAll(otherRows());

                return new FakeGlobalStats(2, rows);
        }

        private static FakeGlobalStats rttGlobal() {
                List<Map<FeatureKey, String>> rows = new ArrayList<>(userRows());

                rows.add(row("198.51.100.20", "asn-1", "DE"));

                Map<FeatureKey, String> fourth = row("192.0.2.30", "asn-2", "FR");
                fourth.put(FeatureKey.RTT_BUCKET, "50");
                rows.add(fourth);

                return new FakeGlobalStats(2, rows);
        }

        private static final class FakeGlobalStats implements GlobalStats {

                private final long numUsers;
                private final List<Map<FeatureKey, String>> rows;
                private final UserHistory aggregate;

                private FakeGlobalStats(
                                long numUsers,
                                List<Map<FeatureKey, String>> rawRows) {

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
                public long count(
                                FeatureKey key,
                                String aggregateValue) {

                        return aggregate.countValueFrequencyInUserHistory(
                                        key,
                                        aggregateValue);
                }

                @Override
                public long parentTotal(
                                StatEdge edge,
                                String parentAggregateValue) {

                        return aggregate.countEdgeTotalPerParentValue(
                                        edge,
                                        parentAggregateValue);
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
                public long conditionalUnseen(
                                FeatureKey parent,
                                String parentAggregateValue) {

                        return aggregate.conditionalUnseen(
                                        parent,
                                        parentAggregateValue);
                }

                @Override
                public long distinct(FeatureKey key) {
                        return aggregate.distinct(key);
                }
        }
}