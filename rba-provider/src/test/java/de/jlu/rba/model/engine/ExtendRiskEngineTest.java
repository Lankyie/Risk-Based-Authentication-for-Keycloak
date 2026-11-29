package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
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
import de.jlu.rba.persistence.LoginContextFixtures;

class ExtendRiskEngineTest {

    private static final double EXACT = 1.0e-12;
    private static final double KNOWN_IP_RATIO = 331.0 / 1020.0;

    private static final String IP_1 = "203.0.113.10";
    private static final String IP_2 = "198.51.100.20";
    private static final String IP_3 = "192.0.2.30";
    private static final String IP_4 = "203.0.113.99";
    private static final String IP_9 = "100.64.0.9";
    private static final String UA_1 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0";
    private static final String UA_2 = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

    private static final EventMetadata METADATA = LoginContextFixtures.builder("realm-a", "user-a").build().metadata();

    private final ExtendRiskEngine ipOnly = new ExtendRiskEngine(ipWeightings(0.6, 0.3, 0.1));

    @Test
    void rejectsNullWeightings() {
        assertThrows(NullPointerException.class, () -> new ExtendRiskEngine(null));
    }

    @Test
    void rejectsEmptyWeightings() {
        FeatureWeightings empty = FeatureWeightings.of(Map.of());
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(empty));
    }

    @Test
    void acceptsDefaultWeightingsWithAndWithoutRtt() {
        new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));
        new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(true));
    }

    @Test
    void rejectsHandBuiltWeightingsWithSelfNotFirst() {
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(handBuiltIp(
                sub(FeatureKey.IP_ASN, 0.3), sub(FeatureKey.IP_ADDRESS, 0.6), sub(FeatureKey.IP_COUNTRY, 0.1))));
    }

    @Test
    void rejectsHandBuiltWeightingsWithZeroSelfWeight() {
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(handBuiltIp(
                sub(FeatureKey.IP_ADDRESS, 0.0), sub(FeatureKey.IP_ASN, 0.9), sub(FeatureKey.IP_COUNTRY, 0.1))));
    }

    @Test
    void rejectsHandBuiltWeightingsWithMissingChild() {
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(handBuiltIp(
                sub(FeatureKey.IP_ADDRESS, 0.7), sub(FeatureKey.IP_ASN, 0.3))));
    }

    @Test
    void rejectsHandBuiltWeightingsWithForeignChild() {
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(handBuiltIp(
                sub(FeatureKey.IP_ADDRESS, 0.6), sub(FeatureKey.IP_ASN, 0.2),
                sub(FeatureKey.IP_COUNTRY, 0.1), sub(FeatureKey.UA_BROWSER, 0.1))));
    }

    @Test
    void rejectsHandBuiltWeightingsWithDuplicateChild() {
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(handBuiltIp(
                sub(FeatureKey.IP_ADDRESS, 0.6), sub(FeatureKey.IP_ASN, 0.2),
                sub(FeatureKey.IP_ASN, 0.1), sub(FeatureKey.IP_COUNTRY, 0.1))));
    }

    @Test
    void rejectsHandBuiltWeightingsListingFeatureAsOwnChild() {
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(handBuiltIp(
                sub(FeatureKey.IP_ADDRESS, 0.5), sub(FeatureKey.IP_ADDRESS, 0.1),
                sub(FeatureKey.IP_ASN, 0.3), sub(FeatureKey.IP_COUNTRY, 0.1))));
    }

    @Test
    void rejectsNestingParentAsTopLevelFeature() {
        Map<FeatureKey, List<WeightedSubfeature>> weights = new LinkedHashMap<>();
        weights.put(FeatureKey.IP_COUNTRY, List.of(sub(FeatureKey.IP_COUNTRY, 1.0)));
        assertThrows(IllegalArgumentException.class, () -> new ExtendRiskEngine(new FeatureWeightings(weights)));
    }

    @Test
    void rejectsNullLoginContext() {
        assertThrows(NullPointerException.class,
                () -> ipOnly.score(null, history(userRows()), standardGlobal()));
    }

    @Test
    void rejectsNullUserHistory() {
        assertThrows(NullPointerException.class,
                () -> ipOnly.score(context(knownAttempt()), null, standardGlobal()));
    }

    @Test
    void rejectsNullGlobalStats() {
        assertThrows(NullPointerException.class,
                () -> ipOnly.score(context(knownAttempt()), history(userRows()), null));
    }

    @Test
    void emptyUserHistoryIsMaximumRisk() {
        assertEquals(1.0, ipOnly.score(context(knownAttempt()), UserHistory.empty(), standardGlobal()).value(), 0.0);
    }

    @Test
    void userHistoryLargerThanGlobalHistoryFailsLoudly() {
        List<Map<FeatureKey, String>> threeRows = concat(userRows(), List.of(row(IP_1, "asn-1", "DE")));
        assertThrows(IllegalStateException.class,
                () -> ipOnly.score(context(knownAttempt()), history(threeRows), new FakeGlobalStats(2, otherRows())));
    }

    @Test
    void fullyKnownLoginMatchesHandCalculation() {
        assertFreeman(KNOWN_IP_RATIO, score(ipOnly, knownAttempt(), userRows(), standardGlobal()));
    }

    @Test
    void newIpWithKnownAsnAndCountryIsBackedOff() {
        double value = score(ipOnly, row(IP_2, "asn-1", "DE"), userRows(), standardGlobal());
        assertFreeman(331.0 / 300.0, value);
        assertTrue(value < freemanToScore(4.0), "backoff must stay below factor four, got " + value);
    }

    @Test
    void newIpWithKnownCountryOnlyIsBackedOff() {
        assertFreeman(49.0 / 15.0, score(ipOnly, row(IP_9, "asn-999", "DE"), userRows(), standardGlobal()));
    }

    @Test
    void newIpWithForeignGroupingsIsFactorFour() {
        assertFreeman(4.0, score(ipOnly, row(IP_3, "asn-2", "FR"), userRows(), standardGlobal()));
        assertFreeman(4.0, score(ipOnly, row(IP_9, "asn-999", "KP"), userRows(), standardGlobal()));
    }

    @Test
    void knownGroupingsLowerRiskOfNewIp() {
        double sameAsnAndCountry = score(ipOnly, row(IP_2, "asn-1", "DE"), userRows(), standardGlobal());
        double sameCountryOnly = score(ipOnly, row(IP_9, "asn-999", "DE"), userRows(), standardGlobal());
        double foreign = score(ipOnly, row(IP_3, "asn-2", "FR"), userRows(), standardGlobal());

        assertTrue(sameAsnAndCountry < sameCountryOnly, sameAsnAndCountry + " vs " + sameCountryOnly);
        assertTrue(sameCountryOnly < foreign, sameCountryOnly + " vs " + foreign);
    }

    @Test
    void asnMismatchOnKnownIpLowersScoreBelowFullyKnownLogin() {
        double mismatch = score(ipOnly, row(IP_1, "asn-2", "DE"), userRows(), standardGlobal());
        double known = score(ipOnly, knownAttempt(), userRows(), standardGlobal());

        assertFreeman(241.0 / 780.0, mismatch);
        assertTrue(mismatch < known, "mismatch " + mismatch + " vs known " + known);
    }

    @Test
    void unresolvedAsnMatchesHandCalculation() {
        assertFreeman(49.0 / 195.0,
                score(ipOnly, row(IP_1, FeatureValues.UNRESOLVED, "DE"), userRows(), standardGlobal()));
    }

    @Test
    void unresolvedIpIsFactorFour() {
        assertFreeman(4.0,
                score(ipOnly, row(FeatureValues.UNRESOLVED, "asn-1", "DE"), userRows(), standardGlobal()));
    }

    @Test
    void priorAndUnseenGrowWithGlobalHistory() {
        FakeGlobalStats global = new FakeGlobalStats(3,
                concat(userRows(), otherRows(), List.of(row(IP_4, "asn-3", "US"))));
        assertFreeman(107.0 / 510.0, score(ipOnly, knownAttempt(), userRows(), global));
    }

    @Test
    void additionalAsnInCountryRaisesCountryUnseen() {
        FakeGlobalStats global = new FakeGlobalStats(3,
                concat(userRows(), otherRows(), List.of(row(IP_4, "asn-3", "DE"))));

        assertEquals(3, global.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
        assertFreeman((6.0 / 55.0 + 0.09 + 4.0 / 175.0) / 0.85 * 5.0 / 6.0,
                score(ipOnly, knownAttempt(), userRows(), global));
    }

    @Test
    void sentinelRowsCountInNumGlobalButNotInObservations() {
        Map<FeatureKey, String> unresolved = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            unresolved.put(key, FeatureValues.UNRESOLVED);
        }
        FakeGlobalStats global = new FakeGlobalStats(2, concat(userRows(), otherRows(), List.of(unresolved)));

        assertEquals(5, global.numGlobal());
        assertEquals(4, global.observations(FeatureKey.IP_ADDRESS));
        assertFreeman(331.0 / 816.0, score(ipOnly, knownAttempt(), userRows(), global));
    }

    @Test
    void weightsComeFromFeatureWeightings() {
        ExtendRiskEngine selfOnly = new ExtendRiskEngine(ipWeightings(1.0, 0.0, 0.0));
        assertFreeman(2.0 / 9.0, score(selfOnly, knownAttempt(), userRows(), standardGlobal()));
    }

    @Test
    void usesLoadedRowsNotTotalLogins() {
        UserHistory.Builder builder = new UserHistory.Builder().setTruncated(true);
        for (Map<FeatureKey, String> row : userRows()) {
            builder.addRow(aggregate(row));
        }
        UserHistory truncated = builder.build(100);

        assertFreeman(KNOWN_IP_RATIO, ipOnly.score(context(knownAttempt()), truncated, standardGlobal()).value());
    }

    @Test
    void globalConditionalIsQueriedWithParentValue() {
        FakeGlobalStats guarded = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
                if (parentAggregateValue.equals(childAggregateValue)) {
                    throw new AssertionError("child value passed as parent for " + edge);
                }
                return super.nodeCount(edge, parentAggregateValue, childAggregateValue);
            }
        };
        assertFreeman(KNOWN_IP_RATIO, score(ipOnly, knownAttempt(), userRows(), guarded));
    }

    @Test
    void conditionalUnseenIsQueriedForGroupingNotFeature() {
        FakeGlobalStats guarded = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
                if (parent == FeatureKey.IP_ADDRESS || parent == FeatureKey.UA_STRING) {
                    throw new AssertionError("conditionalUnseen queried for top-level feature " + parent);
                }
                return super.conditionalUnseen(parent, parentAggregateValue);
            }
        };
        assertFreeman(KNOWN_IP_RATIO, score(ipOnly, knownAttempt(), userRows(), guarded));
    }

    @Test
    void engineNeverQueriesParentTotal() {
        FakeGlobalStats guarded = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long parentTotal(StatEdge edge, String parentAggregateValue) {
                throw new AssertionError("parentTotal queried for " + edge);
            }
        };
        assertFreeman(KNOWN_IP_RATIO, score(ipOnly, knownAttempt(), userRows(), guarded));
    }

    @Test
    void defaultWeightingsKnownContextMatchesHandCalculation() {
        ExtendRiskEngine engine = new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));
        assertFreeman(KNOWN_IP_RATIO * knownGlobalUa() / knownLocalUa(),
                score(engine, knownAttempt(), userRows(), standardGlobal()));
    }

    @Test
    void defaultWeightingsNewUaWithKnownBrowserOsAndDeviceIsBackedOff() {
        ExtendRiskEngine engine = new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));
        Map<FeatureKey, String> newUa = with(knownAttempt(), FeatureKey.UA_STRING, UA_2);
        assertFreeman(KNOWN_IP_RATIO * newGlobalUa() / backedOffLocalUa(),
                score(engine, newUa, userRows(), standardGlobal()));
    }

    @Test
    void defaultWeightingsNewUaWithUnknownBrowserOsAndDeviceIsFactorFour() {
        ExtendRiskEngine engine = new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));
        Map<FeatureKey, String> foreignUa = with(with(with(with(knownAttempt(),
                FeatureKey.UA_STRING, UA_2),
                FeatureKey.UA_BROWSER, "Chrome.126"),
                FeatureKey.UA_OS, "Linux"),
                FeatureKey.UA_DEVICE_TYPE, "Mobile");
        assertFreeman(KNOWN_IP_RATIO * 4.0, score(engine, foreignUa, userRows(), standardGlobal()));
    }

    @Test
    void uaStringIsComparedInAggregateForm() {
        assertNotEquals(UA_1, FeatureKey.UA_STRING.toAggregateValue(UA_1),
                "precondition: UA_STRING must have a surrogate aggregate form");

        ExtendRiskEngine engine = new ExtendRiskEngine(FeatureWeightingsFactory.defaultWeightings(false));
        UserHistory.Builder builder = new UserHistory.Builder();
        for (Map<FeatureKey, String> row : userRows()) {
            Map<FeatureKey, String> rawUa = aggregate(row);
            rawUa.put(FeatureKey.UA_STRING, UA_1);
            builder.addRow(rawUa);
        }

        double withRawHistory = engine.score(context(knownAttempt()), builder.build(2), standardGlobal()).value();
        assertFreeman(KNOWN_IP_RATIO * knownGlobalUa() / backedOffLocalUa(), withRawHistory);
    }

    @Test
    void knownRttMatchesHandCalculation() {
        ExtendRiskEngine engine = new ExtendRiskEngine(ipAndRttWeightings());
        assertFreeman(KNOWN_IP_RATIO * 0.6, score(engine, knownAttempt(), userRows(), rttGlobal()));
    }

    @Test
    void unresolvedRttQuadruplesFreemanScore() {
        ExtendRiskEngine engine = new ExtendRiskEngine(ipAndRttWeightings());
        Map<FeatureKey, String> failedRtt = with(knownAttempt(), FeatureKey.RTT_BUCKET, FeatureValues.UNRESOLVED);
        assertFreeman(KNOWN_IP_RATIO * 4.0, score(engine, failedRtt, userRows(), rttGlobal()));
    }

    @Test
    void disabledRttIgnoresRttValues() {
        double baseline = score(ipOnly, knownAttempt(), userRows(), rttGlobal());
        for (String rtt : List.of("50", "990", FeatureValues.UNRESOLVED, "")) {
            double variant = score(ipOnly, with(knownAttempt(), FeatureKey.RTT_BUCKET, rtt), userRows(), rttGlobal());
            assertEquals(baseline, variant, EXACT, "rtt: '" + rtt + "'");
        }
    }

    @Test
    void featureOrderDoesNotMatter() {
        Map<FeatureKey, List<WeightedSubfeature>> reversed = new LinkedHashMap<>();
        reversed.put(FeatureKey.RTT_BUCKET, List.of(sub(FeatureKey.RTT_BUCKET, 1.0)));
        reversed.put(FeatureKey.IP_ADDRESS, List.of(sub(FeatureKey.IP_ADDRESS, 0.6),
                sub(FeatureKey.IP_ASN, 0.3), sub(FeatureKey.IP_COUNTRY, 0.1)));
        ExtendRiskEngine engine = new ExtendRiskEngine(new FeatureWeightings(reversed));

        assertFreeman(KNOWN_IP_RATIO * 0.6, score(engine, knownAttempt(), userRows(), rttGlobal()));
    }

    @Test
    void globalMarginalUnseenIsAtLeastOne() {
        FakeGlobalStats global = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long distinct(FeatureKey key) {
                return 0;
            }
        };

        assertEquals(0, global.distinct(FeatureKey.IP_ADDRESS));

        assertDoesNotThrow(() -> score(ipOnly, knownAttempt(), userRows(), global));
    }

    @Test
    void conditionalUnseenBelowOneFailsLoudly() {
        FakeGlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
                return 0;
            }
        };
        assertThrows(IllegalStateException.class, () -> score(ipOnly, knownAttempt(), userRows(), broken));
    }

    @Test
    void globalCountAboveObservationsFailsLoudly() {
        FakeGlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long observations(FeatureKey key) {
                return 1;
            }
        };
        assertThrows(IllegalStateException.class, () -> score(ipOnly, knownAttempt(), userRows(), broken));
    }

    @Test
    void globalPairAboveGroupCountFailsLoudly() {
        FakeGlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
                return 100;
            }
        };
        assertThrows(IllegalStateException.class, () -> score(ipOnly, knownAttempt(), userRows(), broken));
    }

    @Test
    void negativeGlobalCountFailsLoudly() {
        FakeGlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long count(FeatureKey key, String aggregateValue) {
                return -1;
            }
        };
        assertThrows(IllegalStateException.class, () -> score(ipOnly, knownAttempt(), userRows(), broken));
    }

    @Test
    void negativeNumUsersFailsLoudly() {
        FakeGlobalStats broken = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long numUsers() {
                return -1;
            }
        };
        assertThrows(IllegalStateException.class, () -> score(ipOnly, knownAttempt(), userRows(), broken));
    }

    @Test
    void extremeMagnitudesStayInUnitInterval() {
        FakeGlobalStats hugeGlobal = new FakeGlobalStats(1, concat(userRows(), otherRows())) {
            @Override
            public long numGlobal() {
                return Long.MAX_VALUE;
            }
        };
        FakeGlobalStats hugeUsers = new FakeGlobalStats(2, concat(userRows(), otherRows())) {
            @Override
            public long numUsers() {
                return Long.MAX_VALUE;
            }
        };

        for (FakeGlobalStats global : List.of(hugeGlobal, hugeUsers)) {
            double value = score(ipOnly, knownAttempt(), userRows(), global);
            assertFalse(Double.isNaN(value), "NaN score");
            assertTrue(value >= 0.0 && value <= 1.0, "score out of range: " + value);
        }
    }

    @Test
    void scoresStayStrictlyInsideUnitIntervalForRegularInput() {
        List<Map<FeatureKey, String>> attempts = List.of(
                knownAttempt(),
                row(IP_2, "asn-1", "DE"),
                row(IP_9, "asn-999", "DE"),
                row(IP_9, "asn-999", "KP"),
                row(IP_1, "asn-2", "DE"),
                row(IP_1, FeatureValues.UNRESOLVED, "DE"),
                row(FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED, FeatureValues.UNRESOLVED));

        for (Map<FeatureKey, String> attempt : attempts) {
            double value = score(ipOnly, attempt, userRows(), standardGlobal());
            assertTrue(value > 0.0 && value < 1.0, "score out of range for " + attempt + ": " + value);
        }
    }

    @Test
    void scoringIsRepeatableAndDoesNotMutateInputs() {
        UserHistory history = history(userRows());
        FakeGlobalStats global = standardGlobal();
        LoginContext context = context(knownAttempt());

        double first = ipOnly.score(context, history, global).value();
        for (int i = 0; i < 50; i++) {
            assertEquals(first, ipOnly.score(context, history, global).value(), 0.0);
        }
        assertEquals(2, history.loadedRows());
        assertEquals(4, global.numGlobal());
        assertEquals(2, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void zeroUsersIsRejected() {
        IllegalStateException e = assertThrows(
                IllegalStateException.class,
                () -> ipOnly.score(
                        context(knownAttempt()),
                        history(userRows()),
                        new FakeGlobalStats(0, concat(userRows(), otherRows()))));

        assertTrue(e.getMessage().contains("numUsers=0"), e.getMessage());
    }

    @Test
    void emptyGlobalHistoryIsRejected() {
        IllegalStateException e = assertThrows(
                IllegalStateException.class,
                () -> ipOnly.score(
                        context(knownAttempt()),
                        history(List.of()),
                        new FakeGlobalStats(1, List.of())));

        assertTrue(e.getMessage().contains("numGlobal=0"), e.getMessage());
    }

    private static double knownLocalUa() {
        return 0.5387 + 0.2680 * 2.0 / 3.0 + 0.1882 * 0.5 + 0.0051 * 0.4;
    }

    private static double knownGlobalUa() {
        return 0.5387 * 0.5 + 0.2680 * 0.8 + 0.1882 * 2.0 / 3.0 + 0.0051 * 4.0 / 7.0;
    }

    private static double backedOffLocalUa() {
        return 0.2680 / 3.0 + 0.1882 / 4.0 + 0.0051 / 5.0;
    }

    private static double newGlobalUa() {
        return 0.5387 / 8.0 + 0.2680 / 5.0 + 0.1882 / 6.0 + 0.0051 / 7.0;
    }

    private static class FakeGlobalStats implements GlobalStats {

        private final List<Map<FeatureKey, String>> rows;
        private final UserHistory aggregate;
        private final long numUsers;

        FakeGlobalStats(long numUsers, List<Map<FeatureKey, String>> rawRows) {
            this.numUsers = numUsers;
            this.rows = new ArrayList<>();
            UserHistory.Builder builder = new UserHistory.Builder();
            for (Map<FeatureKey, String> raw : rawRows) {
                Map<FeatureKey, String> row = aggregate(raw);
                rows.add(row);
                builder.addRow(row);
            }
            this.aggregate = builder.build(rows.size());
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
        public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
            return aggregate.countEdgeCountPerParentValue(edge, parentAggregateValue, childAggregateValue);
        }

        @Override
        public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
            return aggregate.conditionalUnseen(parent, parentAggregateValue);
        }

        @Override
        public long distinct(FeatureKey key) {
            return rows.stream()
                    .map(row -> row.get(key))
                    .filter(value -> value != null && !FeatureValues.UNRESOLVED.equals(value))
                    .distinct()
                    .count();
        }
    }

    private static List<Map<FeatureKey, String>> userRows() {
        return List.of(row(IP_1, "asn-1", "DE"), row(IP_1, "asn-1", "DE"));
    }

    private static List<Map<FeatureKey, String>> otherRows() {
        return List.of(row(IP_2, "asn-1", "DE"), row(IP_3, "asn-2", "FR"));
    }

    private static FakeGlobalStats standardGlobal() {
        return new FakeGlobalStats(2, concat(userRows(), otherRows()));
    }

    private static FakeGlobalStats rttGlobal() {
        return new FakeGlobalStats(2, concat(userRows(),
                List.of(row(IP_2, "asn-1", "DE"), with(row(IP_3, "asn-2", "FR"), FeatureKey.RTT_BUCKET, "50"))));
    }

    private static Map<FeatureKey, String> knownAttempt() {
        return row(IP_1, "asn-1", "DE");
    }

    private static FeatureWeightings ipWeightings(double self, double asn, double country) {
        Map<FeatureKey, Map<FeatureKey, Double>> weights = new LinkedHashMap<>();
        weights.put(FeatureKey.IP_ADDRESS,
                Map.of(FeatureKey.IP_ADDRESS, self, FeatureKey.IP_ASN, asn, FeatureKey.IP_COUNTRY, country));
        return FeatureWeightings.of(weights);
    }

    private static FeatureWeightings ipAndRttWeightings() {
        Map<FeatureKey, Map<FeatureKey, Double>> weights = new LinkedHashMap<>();
        weights.put(FeatureKey.IP_ADDRESS,
                Map.of(FeatureKey.IP_ADDRESS, 0.6, FeatureKey.IP_ASN, 0.3, FeatureKey.IP_COUNTRY, 0.1));
        weights.put(FeatureKey.RTT_BUCKET, Map.of(FeatureKey.RTT_BUCKET, 1.0));
        return FeatureWeightings.of(weights);
    }

    private static FeatureWeightings handBuiltIp(WeightedSubfeature... subfeatures) {
        Map<FeatureKey, List<WeightedSubfeature>> weights = new LinkedHashMap<>();
        weights.put(FeatureKey.IP_ADDRESS, List.of(subfeatures));
        return new FeatureWeightings(weights);
    }

    private static WeightedSubfeature sub(FeatureKey key, double weight) {
        return new WeightedSubfeature(key, weight);
    }

    private static Map<FeatureKey, String> baseline() {
        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            values.put(key, "value-" + key.name());
        }
        values.put(FeatureKey.IP_ADDRESS, IP_1);
        values.put(FeatureKey.IP_ASN, "asn-1");
        values.put(FeatureKey.IP_COUNTRY, "DE");
        values.put(FeatureKey.UA_STRING, UA_1);
        values.put(FeatureKey.UA_BROWSER, "Firefox.120");
        values.put(FeatureKey.UA_OS, "Windows.10");
        values.put(FeatureKey.UA_DEVICE_TYPE, "Desktop");
        values.put(FeatureKey.RTT_BUCKET, "20");
        return values;
    }

    private static Map<FeatureKey, String> row(String ip, String asn, String country) {
        return with(with(with(baseline(), FeatureKey.IP_ADDRESS, ip), FeatureKey.IP_ASN, asn),
                FeatureKey.IP_COUNTRY, country);
    }

    private static Map<FeatureKey, String> with(Map<FeatureKey, String> base, FeatureKey key, String value) {
        Map<FeatureKey, String> copy = new EnumMap<>(base);
        copy.put(key, value);
        return copy;
    }

    private static Map<FeatureKey, String> aggregate(Map<FeatureKey, String> raw) {
        Map<FeatureKey, String> result = new EnumMap<>(FeatureKey.class);
        for (Map.Entry<FeatureKey, String> entry : raw.entrySet()) {
            String value = entry.getValue();
            result.put(entry.getKey(),
                    FeatureValues.UNRESOLVED.equals(value) ? value : entry.getKey().toAggregateValue(value));
        }
        return result;
    }

    @SafeVarargs
    private static List<Map<FeatureKey, String>> concat(List<Map<FeatureKey, String>>... parts) {
        List<Map<FeatureKey, String>> result = new ArrayList<>();
        for (List<Map<FeatureKey, String>> part : parts) {
            result.addAll(part);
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

    private static LoginContext context(Map<FeatureKey, String> values) {
        return new LoginContext(new FeatureValues(values), METADATA);
    }

    private static double score(RiskEngine engine, Map<FeatureKey, String> attempt,
            List<Map<FeatureKey, String>> userRows, GlobalStats global) {
        return engine.score(context(attempt), history(userRows), global).value();
    }

    private static double freemanToScore(double freeman) {
        return freeman / (1.0 + freeman);
    }

    private static void assertFreeman(double expectedFreeman, double actualScore) {
        assertEquals(freemanToScore(expectedFreeman), actualScore, EXACT,
                "expected Freeman score " + expectedFreeman);
    }
}