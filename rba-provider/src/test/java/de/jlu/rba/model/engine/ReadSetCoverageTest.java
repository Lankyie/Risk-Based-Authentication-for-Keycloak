package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import de.jlu.rba.model.feature.EventMetadata;
import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;
import de.jlu.rba.model.feature.ValueSurrogate;
import de.jlu.rba.model.stats.GlobalStats;
import de.jlu.rba.model.stats.NodeKey;
import de.jlu.rba.model.stats.ParentKey;
import de.jlu.rba.model.stats.ReadSet;
import de.jlu.rba.model.stats.StatEdge;
import de.jlu.rba.model.stats.UserHistory;

class ReadSetCoverageTest {

    static List<FeatureValues> valueSets() {
        FeatureValues resolved = baseResolved();
        FeatureValues allUnresolved = allWith(FeatureValues.UNRESOLVED);

        List<FeatureValues> values = new ArrayList<>();
        values.add(resolved);
        values.add(allUnresolved);
        for (FeatureKey key : FeatureKey.values()) {
            values.add(withSingleUnresolved(resolved, key));
        }
        return values;
    }

    static List<Scenario> scenarios() {
        List<FeatureValues> valueMatrix = valueSets();

        List<LikelihoodConfiguration> configs = List.of(
                LikelihoodConfiguration.extend(),
                LikelihoodConfiguration.fnn(),
                new LikelihoodConfiguration(false, false, UnseenModel.STAR),
                new LikelihoodConfiguration(true, false, UnseenModel.CHAIN));

        List<FeatureWeightings> weightingsList = sampleWeightings();

        List<Scenario> cases = new ArrayList<>();
        for (FeatureValues values : valueMatrix) {
            for (LikelihoodConfiguration cfg : configs) {
                for (FeatureWeightings weightings : weightingsList) {
                    cases.add(new Scenario(values, cfg, weightings));
                }
            }
        }
        return cases;
    }

    @ParameterizedTest
    @MethodSource("scenarios")
    void everyRecordedGlobalAccessInEstimatorIsContainedInReadSetForLogin(Scenario scenario) {
        UserHistory history = nonEmptyHistory();
        ReadSet readSet = ReadSet.forLogin(scenario.values());

        RecordingGlobalStats estimatorStats = new RecordingGlobalStats(100L, 20L, 5L);
        LikelihoodEstimator estimator = new LikelihoodEstimator(
                history,
                estimatorStats,
                scenario.configuration());
        for (FeatureKey feature : FeatureKey.values()) {
            estimator.featureLikelihood(
                    feature,
                    scenario.values(),
                    scenario.weightings(),
                    LikelihoodSide.GLOBAL);
        }
        assertRecordedSubsetOfReadSet("LikelihoodEstimator", estimatorStats, readSet);
    }

    @ParameterizedTest
    @MethodSource("valueSets")
    void everyRecordedGlobalAccessInEnginesIsContainedInReadSetForLogin(FeatureValues values) {
        UserHistory history = nonEmptyHistory();
        LoginContext loginContext = loginContextFor(values);
        ReadSet readSet = ReadSet.forLogin(values);

        RecordingGlobalStats extendNoDefaultStats = new RecordingGlobalStats(100L, 20L, 5L);
        ExtendRiskEngine extendNoDefault = new ExtendRiskEngine(
                FeatureWeightingsFactory.defaultWeightings(false));
        extendNoDefault.score(loginContext, history, extendNoDefaultStats);
        assertRecordedSubsetOfReadSet("ExtendRiskEngine(defaultWeightings=false)", extendNoDefaultStats, readSet);

        RecordingGlobalStats extendDefaultStats = new RecordingGlobalStats(100L, 20L, 5L);
        ExtendRiskEngine extendDefault = new ExtendRiskEngine(
                FeatureWeightingsFactory.defaultWeightings(true));
        extendDefault.score(loginContext, history, extendDefaultStats);
        assertRecordedSubsetOfReadSet("ExtendRiskEngine(defaultWeightings=true)", extendDefaultStats, readSet);

        RecordingGlobalStats fnnStats = new RecordingGlobalStats(100L, 20L, 5L);
        FnnRiskEngine fnnEngine = new FnnRiskEngine(fnnModel());
        fnnEngine.score(loginContext, history, fnnStats);
        assertRecordedSubsetOfReadSet("FnnRiskEngine", fnnStats, readSet);
    }

    private static FnnModel fnnModel() {
        FnnModel.Layer[] layers = new FnnModel.Layer[FnnModel.LAYER_COUNT];
        int in = FnnModel.INPUTS;
        for (int i = 0; i < FnnModel.LAYER_COUNT; i++) {
            int out = (i == FnnModel.HIDDEN_LAYERS) ? FnnModel.OUTPUTS : FnnModel.HIDDEN_UNITS;
            layers[i] = new FnnModel.Layer(new double[out][in], new double[out]);
            in = out;
        }
        String order = "f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15";
        return new FnnModel("coverage-model", "0".repeat(64), order, 0.01, layers);
    }

    private static LoginContext loginContextFor(FeatureValues values) {
        return new LoginContext(
                values,
                new EventMetadata("realm-1", "user-1", Instant.EPOCH, FeatureValues.UNRESOLVED));
    }

    private static void assertRecordedSubsetOfReadSet(
            String engineLabel,
            RecordingGlobalStats stats,
            ReadSet readSet) {
        assertTrue(
                readSet.nodeKeys().containsAll(stats.recordedNodeKeys),
                "[" + engineLabel + "] Missing nodeKeys in ReadSet: "
                        + diff(stats.recordedNodeKeys, readSet.nodeKeys()));
        assertTrue(
                readSet.parentKeys().containsAll(stats.recordedParentKeys),
                "[" + engineLabel + "] Missing parentKeys in ReadSet: "
                        + diff(stats.recordedParentKeys, readSet.parentKeys()));
        assertTrue(
                readSet.distinctFeatures().containsAll(stats.recordedDistinctFeatures),
                "[" + engineLabel + "] Missing distinctFeatures in ReadSet: "
                        + diff(stats.recordedDistinctFeatures, readSet.distinctFeatures()));
    }

    record Scenario(FeatureValues values, LikelihoodConfiguration configuration, FeatureWeightings weightings) {
    }

    private static <T> Set<T> diff(Set<T> actual, Set<T> expected) {
        Set<T> missing = new LinkedHashSet<>(actual);
        missing.removeAll(expected);
        return missing;
    }

    private static FeatureValues baseResolved() {
        Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
        map.put(FeatureKey.IP_ADDRESS, "198.51.100.42");
        map.put(FeatureKey.IP_ASN, "64500");
        map.put(FeatureKey.IP_COUNTRY, "DE");
        map.put(FeatureKey.UA_STRING, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)");
        map.put(FeatureKey.UA_BROWSER, "Chrome");
        map.put(FeatureKey.UA_OS, "macOS");
        map.put(FeatureKey.UA_DEVICE_TYPE, "desktop");
        map.put(FeatureKey.RTT_BUCKET, "medium");
        return new FeatureValues(map);
    }

    private static FeatureValues allWith(String val) {
        Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            map.put(key, val);
        }
        return new FeatureValues(map);
    }

    private static FeatureValues withSingleUnresolved(FeatureValues base, FeatureKey unresolvedKey) {
        Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
        for (FeatureKey key : FeatureKey.values()) {
            map.put(key, key == unresolvedKey ? FeatureValues.UNRESOLVED : base.getValue(key));
        }
        return new FeatureValues(map);
    }

    private static final class RecordingGlobalStats implements GlobalStats {

        private final long observations;
        private final long countValue;
        private final long distinctValue;

        final Set<NodeKey> recordedNodeKeys = new LinkedHashSet<>();
        final Set<ParentKey> recordedParentKeys = new LinkedHashSet<>();
        final Set<FeatureKey> recordedDistinctFeatures = EnumSet.noneOf(FeatureKey.class);

        RecordingGlobalStats(long observations, long countValue, long distinctValue) {
            this.observations = observations;
            this.countValue = countValue;
            this.distinctValue = distinctValue;
        }

        @Override
        public long numGlobal() {
            return observations;
        }

        @Override
        public long numUsers() {
            return Math.max(1L, countValue);
        }

        @Override
        public long observations(FeatureKey key) {
            return observations;
        }

        @Override
        public long count(FeatureKey key, String aggregateValue) {
            StatEdge marginal = StatEdge.marginalEdge(key).orElseThrow();
            recordedNodeKeys.add(NodeKey.of(marginal, StatEdge.ROOT, aggregateValue));
            return countValue;
        }

        @Override
        public long nodeCount(StatEdge edge, String parentAggregateValue, String childAggregateValue) {
            recordedNodeKeys.add(NodeKey.of(edge, parentAggregateValue, childAggregateValue));
            return Math.min(countValue, observations);
        }

        @Override
        public long conditionalUnseen(FeatureKey parent, String parentAggregateValue) {
            recordedParentKeys.add(new ParentKey(parent, parentAggregateValue));
            return 1L;
        }

        @Override
        public long distinct(FeatureKey key) {
            recordedDistinctFeatures.add(key);
            return distinctValue;
        }
    }

    private static List<FeatureWeightings> sampleWeightings() {
        return List.of(
                fullHierarchyEqualWeights(),
                marginalOnlyWeights());
    }

    private static FeatureWeightings fullHierarchyEqualWeights() {
        Map<FeatureKey, Map<FeatureKey, Double>> map = new EnumMap<>(FeatureKey.class);
        for (StatEdge marginal : StatEdge.values()) {
            if (!marginal.isMarginal()) {
                continue;
            }
            FeatureKey feature = marginal.child();
            List<FeatureKey> keys = new ArrayList<>();
            keys.add(feature);
            for (StatEdge edge : StatEdge.values()) {
                if (!edge.isMarginal() && edge.parent() == feature) {
                    keys.add(edge.child());
                }
            }
            double w = 1.0 / keys.size();
            Map<FeatureKey, Double> perFeature = new EnumMap<>(FeatureKey.class);
            for (FeatureKey k : keys) {
                perFeature.put(k, w);
            }
            map.put(feature, perFeature);
        }
        return FeatureWeightings.of(map);
    }

    private static FeatureWeightings marginalOnlyWeights() {
        Map<FeatureKey, Map<FeatureKey, Double>> map = new EnumMap<>(FeatureKey.class);
        for (StatEdge marginal : StatEdge.values()) {
            if (!marginal.isMarginal()) {
                continue;
            }
            FeatureKey feature = marginal.child();
            Map<FeatureKey, Double> perFeature = new EnumMap<>(FeatureKey.class);
            perFeature.put(feature, 1.0);
            for (StatEdge edge : StatEdge.values()) {
                if (!edge.isMarginal() && edge.parent() == feature) {
                    perFeature.put(edge.child(), 0.0);
                }
            }
            map.put(feature, perFeature);
        }
        return FeatureWeightings.of(map);
    }

    private static UserHistory nonEmptyHistory() {
        Map<FeatureKey, String> row = new EnumMap<>(FeatureKey.class);
        String ua = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0";
        row.put(FeatureKey.IP_ADDRESS, "203.0.113.10");
        row.put(FeatureKey.IP_ASN, "64512");
        row.put(FeatureKey.IP_COUNTRY, "DE");
        row.put(FeatureKey.UA_STRING, ValueSurrogate.of(ua));
        row.put(FeatureKey.UA_BROWSER, "Firefox");
        row.put(FeatureKey.UA_OS, "Linux");
        row.put(FeatureKey.UA_DEVICE_TYPE, "desktop");
        row.put(FeatureKey.RTT_BUCKET, "fast");

        UserHistory.Builder builder = new UserHistory.Builder();
        builder.addRow(row);
        return builder.build();
    }
}