package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class LikelihoodEstimatorTest {

    private static final double EXACT = 1e-12;

    @Test
    void rejectsSmoothedLikelihoodWhenUnseenIsZero() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(0, 10, 0, true));

        assertEquals(
                "Smoothed likelihood requires unseen >= 1, got 0",
                exception.getMessage());
    }

    @Test
    void rejectsSmoothedLikelihoodWhenUnseenIsZeroEvenWithPositiveAppearance() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(5, 10, 0, true));

        assertEquals(
                "Smoothed likelihood requires unseen >= 1, got 0",
                exception.getMessage());
    }

    @Test
    void rejectsNegativeAppearance() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(-1, 10, 2, false));

        assertTrue(exception.getMessage().contains("Counts must not be negative"));
        assertTrue(exception.getMessage().contains("appearance=-1"));
    }

    @Test
    void rejectsNegativeObservationCount() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(0, -1, 2, false));

        assertTrue(exception.getMessage().contains("Counts must not be negative"));
        assertTrue(exception.getMessage().contains("numLogs=-1"));
    }

    @Test
    void rejectsNegativeUnseenCount() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(0, 10, -1, false));

        assertTrue(exception.getMessage().contains("Counts must not be negative"));
        assertTrue(exception.getMessage().contains("unseen=-1"));
    }

    @Test
    void rejectsAppearanceGreaterThanObservationCount() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(11, 10, 2, false));

        assertEquals(
                "Appearance (11) exceeds number of observations (10).",
                exception.getMessage());
    }

    @Test
    void rejectsZeroUnseenBeforeCalculatingSmoothedPositiveAppearance() throws Exception {
        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> invokeLikelihood(1, 1, 0, true));

        assertEquals(
                "Smoothed likelihood requires unseen >= 1, got 0",
                exception.getMessage());
    }

    @Test
    void calculatesSmoothedLikelihoodForPositiveAppearance() throws Exception {
        assertEquals(5.0 / 12.0, invokeLikelihood(5, 10, 2, true), EXACT);
    }

    @Test
    void calculatesSmoothedLikelihoodForZeroAppearance() throws Exception {
        assertEquals(1.0 / 12.0, invokeLikelihood(0, 10, 2, true), EXACT);
    }

    @Test
    void calculatesUnsmoothedLikelihoodForPositiveAppearance() throws Exception {
        assertEquals(0.5, invokeLikelihood(5, 10, 0, false), EXACT);
    }

    @Test
    void returnsZeroForUnsmoothedLikelihoodWithZeroAppearance() throws Exception {
        assertEquals(0.0, invokeLikelihood(0, 10, 0, false), EXACT);
    }

    @Test
    void calculatesSmoothedLikelihoodWithZeroObservations() throws Exception {
        assertEquals(1.0 / 3.0, invokeLikelihood(0, 0, 3, true), EXACT);
    }

    @Test
    void returnsZeroForUnsmoothedLikelihoodWithZeroObservations() throws Exception {
        assertEquals(0.0, invokeLikelihood(0, 0, 0, false), EXACT);
    }

    @Test
    void unresolvedParentReturnsZeroWithoutAccessingStatistics() throws Exception {
        StatEdge edge = edge(FeatureKey.IP_ADDRESS, FeatureKey.IP_COUNTRY);
        FeatureValues values = featureValues(
                FeatureKey.IP_ADDRESS, FeatureValues.UNRESOLVED,
                FeatureKey.IP_COUNTRY, "DE");

        assertEquals(0.0, invokeConditionalLikelihood(null, edge, values), EXACT);
    }

    @Test
    void unresolvedChildReturnsZeroWithoutAccessingStatistics() throws Exception {
        StatEdge edge = edge(FeatureKey.IP_ADDRESS, FeatureKey.IP_COUNTRY);
        FeatureValues values = featureValues(
                FeatureKey.IP_ADDRESS, "81.2.69.160",
                FeatureKey.IP_COUNTRY, FeatureValues.UNRESOLVED);

        assertEquals(0.0, invokeConditionalLikelihood(null, edge, values), EXACT);
    }

    @Test
    void unresolvedParentAndChildBothReturnZeroWithoutAccessingStatistics() throws Exception {
        StatEdge edge = edge(FeatureKey.IP_ADDRESS, FeatureKey.IP_COUNTRY);
        FeatureValues values = featureValues(
                FeatureKey.IP_ADDRESS, FeatureValues.UNRESOLVED,
                FeatureKey.IP_COUNTRY, FeatureValues.UNRESOLVED);

        assertEquals(0.0, invokeConditionalLikelihood(null, edge, values), EXACT);
    }

    @Test
    void localMarginalLikelihoodUsesLocalStarUnseenCountWhenSmoothingIsEnabled() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));
        builder.addRow(row(
                "ip-2", "asn-2", "AT", "ua-2",
                "browser-2", "os-2", "mobile", "50"));

        UserHistory history = builder.build(2);

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                history,
                globalStats(),
                new LikelihoodConfiguration(true, true, UnseenModel.STAR));

        assertEquals(5L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_ADDRESS));

        double actual = estimator.marginalLikelihood(
                FeatureKey.IP_ADDRESS,
                "ip-1",
                LikelihoodSide.LOCAL);

        assertEquals(1.0 / 7.0, actual, EXACT);
    }

    @Test
    void localMarginalLikelihoodReturnsZeroForUnknownValueWithoutSmoothing() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));
        builder.addRow(row(
                "ip-2", "asn-2", "AT", "ua-2",
                "browser-2", "os-2", "mobile", "50"));

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                builder.build(2),
                globalStats(),
                new LikelihoodConfiguration(false, true, UnseenModel.STAR));

        double actual = estimator.marginalLikelihood(
                FeatureKey.IP_ADDRESS,
                "ip-unknown",
                LikelihoodSide.LOCAL);

        assertEquals(0.0, actual, EXACT);
    }

    @Test
    void globalMarginalLikelihoodUsesGlobalUnseenCountWhenSmoothingIsEnabled() {
        LikelihoodEstimator estimator = new LikelihoodEstimator(
                UserHistory.empty(),
                globalStats(10, 2, 10, 2),
                new LikelihoodConfiguration(false, true, UnseenModel.CHAIN));

        double actual = estimator.marginalLikelihood(
                FeatureKey.IP_ADDRESS,
                "ip-1",
                LikelihoodSide.GLOBAL);

        assertEquals(1.0 / 12.0, actual, EXACT);
    }

    @Test
    void unresolvedMarginalValueHasZeroLikelihoodWithoutSmoothing() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                builder.build(1),
                globalStats(),
                new LikelihoodConfiguration(false, false, UnseenModel.STAR));

        double actual = estimator.marginalLikelihood(
                FeatureKey.IP_ADDRESS,
                FeatureValues.UNRESOLVED,
                LikelihoodSide.LOCAL);

        assertEquals(0.0, actual, EXACT);
    }

    @Test
    void starUnseenCountsDistinctDirectChildrenPlusOne() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));
        builder.addRow(row(
                "ip-2", "asn-1", "DE", "ua-2",
                "browser-1", "os-1", "desktop", "50"));
        builder.addRow(row(
                "ip-3", "asn-2", "AT", "ua-3",
                "browser-2", "os-2", "mobile", "75"));

        UserHistory history = builder.build(3);

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                history,
                globalStats(),
                new LikelihoodConfiguration(true, true, UnseenModel.STAR));

        assertEquals(
                1L + directChildDistinct(history, FeatureKey.IP_ADDRESS),
                estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_ADDRESS));

        assertEquals(
                1L + directChildDistinct(history, FeatureKey.UA_STRING),
                estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.UA_STRING));
    }

    @Test
    void starUnseenIsOneWhenFeatureHasNoDistinctDirectChildren() {
        LikelihoodEstimator estimator = new LikelihoodEstimator(
                UserHistory.empty(),
                globalStats(),
                new LikelihoodConfiguration(true, true, UnseenModel.STAR));

        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_ADDRESS));
        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.UA_STRING));
    }

    @Test
    void chainUnseenUsesExplicitCoarserFeatureInsteadOfStatEdges() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));
        builder.addRow(row(
                "ip-2", "asn-2", "DE", "ua-2",
                "browser-1", "os-2", "mobile", "50"));
        builder.addRow(row(
                "ip-3", "asn-3", "AT", "ua-3",
                "browser-2", "os-2", "tablet", "75"));

        UserHistory history = builder.build(3);

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                history,
                globalStats(),
                new LikelihoodConfiguration(true, true, UnseenModel.CHAIN));

        assertEquals(history.distinct(FeatureKey.IP_COUNTRY),
                estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_ASN));
        assertEquals(1L,
                estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_COUNTRY));
        assertEquals(history.distinct(FeatureKey.UA_OS),
                estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.UA_BROWSER));
        assertEquals(history.distinct(FeatureKey.UA_DEVICE_TYPE),
                estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.UA_OS));
    }

    @Test
    void chainUnseenHasMinimumOneWhenCoarserFeatureHasNoDistinctValues() {
        LikelihoodEstimator estimator = new LikelihoodEstimator(
                UserHistory.empty(),
                globalStats(),
                new LikelihoodConfiguration(true, true, UnseenModel.CHAIN));

        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_ASN));
        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.UA_BROWSER));
    }

    @Test
    void chainUnseenUsesMinimumOneForFeaturesWithoutCoarserFeature() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                builder.build(1),
                globalStats(),
                new LikelihoodConfiguration(true, true, UnseenModel.CHAIN));

        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_COUNTRY));
        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.UA_DEVICE_TYPE));
        assertEquals(1L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.RTT_BUCKET));
    }

    @Test
    void unseenCalculationSupportsBothLocalAndGlobalSides() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));
        builder.addRow(row(
                "ip-2", "asn-2", "AT", "ua-2",
                "browser-2", "os-2", "mobile", "50"));

        GlobalStats stats = new GlobalStats() {
            @Override
            public long numGlobal() {
                return 3;
            }

            @Override
            public long numUsers() {
                return 2;
            }

            @Override
            public long observations(FeatureKey key) {
                return 3;
            }

            @Override
            public long count(FeatureKey key, String aggregateValue) {
                return 1;
            }

            @Override
            public long parentTotal(StatEdge edge, String parentAggregateValue) {
                return 1;
            }

            @Override
            public long nodeCount(
                    StatEdge edge,
                    String parentAggregateValue,
                    String childAggregateValue) {
                return 1;
            }

            @Override
            public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
                return 1;
            }

            @Override
            public long distinct(FeatureKey key) {
                return switch (key) {
                    case IP_COUNTRY -> 4;
                    case UA_OS -> 5;
                    default -> 1;
                };
            }
        };

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                builder.build(2),
                stats,
                new LikelihoodConfiguration(true, true, UnseenModel.CHAIN));

        assertEquals(2L, estimator.marginalUnseen(LikelihoodSide.LOCAL, FeatureKey.IP_ASN));
        assertEquals(4L, estimator.marginalUnseen(LikelihoodSide.GLOBAL, FeatureKey.IP_ASN));
    }

    @Test
    void fnnConfigurationProducesPositiveMarginalUnseenCountsLocallyAndGlobally() {
        UserHistory.Builder builder = new UserHistory.Builder();

        builder.addRow(row(
                "ip-1", "asn-1", "DE", "ua-1",
                "browser-1", "os-1", "desktop", "25"));
        builder.addRow(row(
                "ip-2", "asn-2", "AT", "ua-2",
                "browser-2", "os-2", "mobile", "50"));

        LikelihoodEstimator estimator = new LikelihoodEstimator(
                builder.build(2),
                globalStats(),
                LikelihoodConfiguration.fnn());

        for (FeatureKey feature : FeatureKey.values()) {
            assertTrue(
                    estimator.marginalUnseen(LikelihoodSide.LOCAL, feature) >= 1,
                    "Local marginal unseen count must be at least one for " + feature);
            assertTrue(
                    estimator.marginalUnseen(LikelihoodSide.GLOBAL, feature) >= 1,
                    "Global marginal unseen count must be at least one for " + feature);
        }
    }

    @Test
    void chainUsesExpectedCoarserFeatureForEveryFeatureKey() {
        UserHistory local = historyFromRows(
                row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"),
                row("ip-2", "asn-2", "AT", "ua-2", "browser-2", "os-2", "mobile", "50"));

        LikelihoodEstimator estimator = unseenEstimator(
                local,
                local,
                LikelihoodConfiguration.fnn());

        // D33.4 reference table for this fixture:
        // FeatureKey | Expected CHAIN unseen
        // IP_ADDRESS | 2 (distinct IP_ASN values)
        // IP_ASN | 2 (distinct IP_COUNTRY values)
        // IP_COUNTRY | 1 (no coarser feature)
        // UA_STRING | 2 (distinct UA_BROWSER values)
        // UA_BROWSER | 2 (distinct UA_OS values)
        // UA_OS | 2 (distinct UA_DEVICE_TYPE values)
        // UA_DEVICE_TYPE | 1 (no coarser feature)
        // RTT_BUCKET | 1 (no coarser feature)
        Map<FeatureKey, Long> expected = Map.of(
                FeatureKey.IP_ADDRESS, 2L,
                FeatureKey.IP_ASN, 2L,
                FeatureKey.IP_COUNTRY, 1L,
                FeatureKey.UA_STRING, 2L,
                FeatureKey.UA_BROWSER, 2L,
                FeatureKey.UA_OS, 2L,
                FeatureKey.UA_DEVICE_TYPE, 1L,
                FeatureKey.RTT_BUCKET, 1L);

        assertEquals(
                FeatureKey.values().length,
                expected.size(),
                "The reference table must cover every FeatureKey");

        for (FeatureKey feature : FeatureKey.values()) {
            assertEquals(
                    expected.get(feature),
                    estimator.marginalUnseen(LikelihoodSide.LOCAL, feature),
                    "Incorrect CHAIN unseen count for " + feature);
        }
    }

    @Test
    void chainMarginalUnseenMatchesReferenceTableLocallyAndGlobally() {
        UserHistory local = historyFromRows(
                row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"),
                row("ip-2", "asn-2", "AT", "ua-2", "browser-2", "os-2", "mobile", "50"));

        UserHistory global = historyFromRows(
                row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"),
                row("ip-2", "asn-2", "AT", "ua-2", "browser-2", "os-2", "mobile", "50"),
                row("ip-3", "asn-3", "FR", "ua-3", "browser-3", "os-2", "tablet", "75"),
                row("ip-4", "asn-3", "FR", "ua-4", "browser-4", "os-3", "mobile", "100"));

        LikelihoodEstimator estimator = unseenEstimator(
                local,
                global,
                LikelihoodConfiguration.fnn());

        // CHAIN reference table:
        // FeatureKey | LOCAL | GLOBAL
        // IP_ADDRESS | 2 | 3
        // IP_ASN | 2 | 3
        // IP_COUNTRY | 1 | 1
        // UA_STRING | 2 | 4
        // UA_BROWSER | 2 | 3
        // UA_OS | 2 | 3
        // UA_DEVICE_TYPE | 1 | 1
        // RTT_BUCKET | 1 | 1
        Map<FeatureKey, Long> expectedLocal = Map.of(
                FeatureKey.IP_ADDRESS, 2L,
                FeatureKey.IP_ASN, 2L,
                FeatureKey.IP_COUNTRY, 1L,
                FeatureKey.UA_STRING, 2L,
                FeatureKey.UA_BROWSER, 2L,
                FeatureKey.UA_OS, 2L,
                FeatureKey.UA_DEVICE_TYPE, 1L,
                FeatureKey.RTT_BUCKET, 1L);

        Map<FeatureKey, Long> expectedGlobal = Map.of(
                FeatureKey.IP_ADDRESS, 3L,
                FeatureKey.IP_ASN, 3L,
                FeatureKey.IP_COUNTRY, 1L,
                FeatureKey.UA_STRING, 4L,
                FeatureKey.UA_BROWSER, 3L,
                FeatureKey.UA_OS, 3L,
                FeatureKey.UA_DEVICE_TYPE, 1L,
                FeatureKey.RTT_BUCKET, 1L);

        for (FeatureKey feature : FeatureKey.values()) {
            assertEquals(
                    expectedLocal.get(feature),
                    estimator.marginalUnseen(LikelihoodSide.LOCAL, feature),
                    "Incorrect local CHAIN unseen count for " + feature);

            assertEquals(
                    expectedGlobal.get(feature),
                    estimator.marginalUnseen(LikelihoodSide.GLOBAL, feature),
                    "Incorrect global CHAIN unseen count for " + feature);
        }
    }

    private static long directChildDistinct(UserHistory history, FeatureKey feature) {
        long distinct = 0L;

        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal() && edge.parent() == feature) {
                distinct += history.distinct(edge.child());
            }
        }

        return distinct;
    }

    @Test
    void fnnConfigurationProducesExactlyOneUnseenValueForEveryFlatFeature() {
        UserHistory local = historyFromRows(
                row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"),
                row("ip-2", "asn-1", "DE", "ua-2", "browser-1", "os-1", "desktop", "50"));

        UserHistory global = historyFromRows(
                row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"),
                row("ip-2", "asn-1", "DE", "ua-2", "browser-1", "os-1", "desktop", "50"));

        LikelihoodEstimator estimator = unseenEstimator(
                local,
                global,
                LikelihoodConfiguration.fnn());

        List<FeatureKey> fnnFeatures = List.of(
                FeatureKey.IP_ADDRESS,
                FeatureKey.IP_ASN,
                FeatureKey.IP_COUNTRY,
                FeatureKey.UA_STRING,
                FeatureKey.UA_BROWSER,
                FeatureKey.UA_OS,
                FeatureKey.UA_DEVICE_TYPE);

        assertEquals(7, fnnFeatures.size());

        for (FeatureKey feature : fnnFeatures) {
            assertEquals(
                    1L,
                    estimator.marginalUnseen(LikelihoodSide.LOCAL, feature),
                    "FNN requires local unseen=1 for " + feature);

            assertEquals(
                    1L,
                    estimator.marginalUnseen(LikelihoodSide.GLOBAL, feature),
                    "FNN requires global unseen=1 for " + feature);
        }
    }

    private static UserHistory historyFromRows(
            Map<FeatureKey, String>... rows) {

        UserHistory.Builder builder = new UserHistory.Builder();

        for (Map<FeatureKey, String> row : rows) {
            builder.addRow(row);
        }

        return builder.build(rows.length);
    }

    private static LikelihoodEstimator unseenEstimator(
            UserHistory local,
            UserHistory global,
            LikelihoodConfiguration configuration) {

        GlobalStats stats = org.mockito.Mockito.mock(GlobalStats.class);

        for (FeatureKey feature : FeatureKey.values()) {
            org.mockito.Mockito.when(stats.distinct(feature))
                    .thenReturn(global.distinct(feature));
        }

        return new LikelihoodEstimator(local, stats, configuration);
    }

    private static double invokeLikelihood(
            long appearance,
            long numLogs,
            long unseen,
            boolean smoothing) throws Exception {

        Method method = LikelihoodEstimator.class.getDeclaredMethod(
                "likelihood",
                long.class,
                long.class,
                long.class,
                boolean.class);

        method.setAccessible(true);

        try {
            return (double) method.invoke(null, appearance, numLogs, unseen, smoothing);
        } catch (InvocationTargetException exception) {
            throwCause(exception);
            throw new AssertionError("Unreachable");
        }
    }

    private static double invokeConditionalLikelihood(
            Object side,
            StatEdge edge,
            FeatureValues values) throws Exception {

        Class<?> sideType = Class.forName("de.jlu.rba.model.LikelihoodEstimator$Side");

        Method method = LikelihoodEstimator.class.getDeclaredMethod(
                "conditionalLikelihood",
                sideType,
                StatEdge.class,
                FeatureValues.class);

        method.setAccessible(true);

        try {
            return (double) method.invoke(null, side, edge, values);
        } catch (InvocationTargetException exception) {
            throwCause(exception);
            throw new AssertionError("Unreachable");
        }
    }

    private static void throwCause(InvocationTargetException exception) throws Exception {
        Throwable cause = exception.getCause();

        if (cause instanceof Exception e) {
            throw e;
        }

        if (cause instanceof Error e) {
            throw e;
        }

        throw new AssertionError("Unexpected invocation failure", cause);
    }

    private static StatEdge edge(FeatureKey parent, FeatureKey child) {
        return java.util.Arrays.stream(StatEdge.values())
                .filter(candidate -> !candidate.isMarginal())
                .filter(candidate -> candidate.parent() == parent)
                .filter(candidate -> candidate.child() == child)
                .findFirst()
                .orElseThrow(() -> new AssertionError(
                        "Missing StatEdge for " + parent + " -> " + child));
    }

    private static FeatureValues featureValues(
            FeatureKey firstKey,
            String firstValue,
            FeatureKey secondKey,
            String secondValue) {

        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

        for (FeatureKey key : FeatureKey.values()) {
            values.put(key, FeatureValues.UNRESOLVED);
        }

        values.put(firstKey, firstValue);
        values.put(secondKey, secondValue);

        return new FeatureValues(values);
    }

    private static Map<FeatureKey, String> row(
            String ip,
            String asn,
            String country,
            String ua,
            String browser,
            String os,
            String deviceType,
            String rttBucket) {

        EnumMap<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

        values.put(FeatureKey.IP_ADDRESS, ip);
        values.put(FeatureKey.IP_ASN, asn);
        values.put(FeatureKey.IP_COUNTRY, country);
        values.put(FeatureKey.UA_STRING, ua);
        values.put(FeatureKey.UA_BROWSER, browser);
        values.put(FeatureKey.UA_OS, os);
        values.put(FeatureKey.UA_DEVICE_TYPE, deviceType);
        values.put(FeatureKey.RTT_BUCKET, rttBucket);

        return values;
    }

    private static GlobalStats globalStats() {
        return globalStats(10, 2, 10, 2);
    }

    private static GlobalStats globalStats(
            long numGlobal,
            long numUsers,
            long observations,
            long distinct) {

        return new GlobalStats() {
            @Override
            public long numGlobal() {
                return numGlobal;
            }

            @Override
            public long numUsers() {
                return numUsers;
            }

            @Override
            public long observations(FeatureKey key) {
                return observations;
            }

            @Override
            public long count(FeatureKey key, String aggregateValue) {
                return 1L;
            }

            @Override
            public long parentTotal(StatEdge edge, String parentAggregateValue) {
                return 1L;
            }

            @Override
            public long nodeCount(
                    StatEdge edge,
                    String parentAggregateValue,
                    String childAggregateValue) {
                return 1L;
            }

            @Override
            public long conditionalUnseen(
                    FeatureKey parent,
                    String parentAggregateValue) {
                return 1L;
            }

            @Override
            public long distinct(FeatureKey key) {
                return distinct;
            }
        };
    }
}