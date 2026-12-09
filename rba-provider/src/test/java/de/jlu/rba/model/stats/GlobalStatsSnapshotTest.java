package de.jlu.rba.model.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;

class GlobalStatsSnapshotTest {

        private static Map<FeatureKey, Long> allObservations(long baseValue) {
                Map<FeatureKey, Long> map = new EnumMap<>(FeatureKey.class);
                for (FeatureKey key : FeatureKey.values()) {
                        map.put(key, baseValue);
                }
                return map;
        }

        private static GlobalStatsSnapshot.GlobalRow sampleGlobalRow() {
                return new GlobalStatsSnapshot.GlobalRow(
                                new StatWindow(Instant.ofEpochMilli(1_000L), Instant.ofEpochMilli(5_000L)),
                                100L,
                                25L,
                                allObservations(10L));
        }

        @Test
        void defaultsMissingKeysInReadSetToZero() {
                NodeKey marginalKey = NodeKey.of(
                                StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow(),
                                "ignored-for-marginal",
                                "DE");
                ParentKey parentKey = new ParentKey(FeatureKey.IP_COUNTRY, "DE");
                ReadSet readSet = new ReadSet(
                                Set.of(marginalKey),
                                Set.of(parentKey),
                                EnumSet.of(FeatureKey.IP_ASN));

                GlobalStatsSnapshot snapshot = GlobalStatsSnapshot.builder(readSet)
                                .globalRow(sampleGlobalRow())
                                .build();

                assertEquals(100L, snapshot.numGlobal());
                assertEquals(25L, snapshot.numUsers());
                assertEquals(0L, snapshot.count(FeatureKey.IP_COUNTRY, "DE"));
                assertEquals(0L, snapshot.nodeCount(
                                StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow(),
                                "ignored-for-marginal",
                                "DE"));
                assertEquals(1L, snapshot.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
                assertEquals(0L, snapshot.distinct(FeatureKey.IP_ASN));
                assertEquals(10L, snapshot.observations(FeatureKey.IP_COUNTRY));
        }

        @Test
        void addsPlusOneForConditionalUnseenOnlyOnRead() {
                ParentKey parentKey = new ParentKey(FeatureKey.IP_COUNTRY, "DE");
                ReadSet readSet = new ReadSet(Set.of(), Set.of(parentKey), Set.of());

                GlobalStatsSnapshot zeroSnapshot = GlobalStatsSnapshot.builder(readSet)
                                .putRawConditionalSum(parentKey, 0L)
                                .build();
                assertEquals(1L, zeroSnapshot.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));

                GlobalStatsSnapshot sevenSnapshot = GlobalStatsSnapshot.builder(readSet)
                                .putRawConditionalSum(parentKey, 7L)
                                .build();
                assertEquals(8L, sevenSnapshot.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
        }

        @Test
        void throwsIllegalStateExceptionForKeysOutsideReadSet() {
                GlobalStatsSnapshot snapshot = GlobalStatsSnapshot.builder(ReadSet.empty()).build();

                StatEdge marginalCountry = StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow();
                assertThrows(IllegalStateException.class,
                                () -> snapshot.nodeCount(marginalCountry, StatEdge.ROOT, "DE"));
                assertThrows(IllegalStateException.class,
                                () -> snapshot.count(FeatureKey.IP_COUNTRY, "DE"));
                assertThrows(IllegalStateException.class,
                                () -> snapshot.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
                assertThrows(IllegalStateException.class,
                                () -> snapshot.distinct(FeatureKey.IP_ASN));
        }

        @Test
        void rejectsPuttingKeysOutsideReadSetInBuilder() {
                GlobalStatsSnapshot.Builder builder = GlobalStatsSnapshot.builder(ReadSet.empty());

                NodeKey nodeKey = NodeKey.of(
                                StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow(),
                                StatEdge.ROOT,
                                "DE");
                ParentKey parentKey = new ParentKey(FeatureKey.IP_COUNTRY, "DE");

                assertThrows(IllegalStateException.class, () -> builder.putNodeCount(nodeKey, 1L));
                assertThrows(IllegalStateException.class, () -> builder.putRawConditionalSum(parentKey, 1L));
                assertThrows(IllegalStateException.class, () -> builder.putDistinct(FeatureKey.IP_ASN, 1L));
        }

        @Test
        void rejectsDuplicateKeysInBuilder() {
                NodeKey nodeKey = NodeKey.of(
                                StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow(),
                                StatEdge.ROOT,
                                "DE");
                ParentKey parentKey = new ParentKey(FeatureKey.IP_COUNTRY, "DE");
                ReadSet readSet = new ReadSet(Set.of(nodeKey), Set.of(parentKey), EnumSet.of(FeatureKey.IP_ASN));

                GlobalStatsSnapshot.Builder nodeBuilder = GlobalStatsSnapshot.builder(readSet)
                                .putNodeCount(nodeKey, 1L);
                assertThrows(IllegalStateException.class, () -> nodeBuilder.putNodeCount(nodeKey, 2L));

                GlobalStatsSnapshot.Builder parentBuilder = GlobalStatsSnapshot.builder(readSet)
                                .putRawConditionalSum(parentKey, 1L);
                assertThrows(IllegalStateException.class, () -> parentBuilder.putRawConditionalSum(parentKey, 2L));

                GlobalStatsSnapshot.Builder distinctBuilder = GlobalStatsSnapshot.builder(readSet)
                                .putDistinct(FeatureKey.IP_ASN, 1L);
                assertThrows(IllegalStateException.class, () -> distinctBuilder.putDistinct(FeatureKey.IP_ASN, 2L));
        }

        @Test
        void remainsImmutableIfBuilderIsMutatedAfterBuild() {
                ParentKey firstParent = new ParentKey(FeatureKey.IP_COUNTRY, "DE");
                ParentKey secondParent = new ParentKey(FeatureKey.IP_COUNTRY, "NL");
                ReadSet readSet = new ReadSet(Set.of(), Set.of(firstParent, secondParent), Set.of());

                GlobalStatsSnapshot.Builder builder = GlobalStatsSnapshot.builder(readSet)
                                .putRawConditionalSum(firstParent, 2L);
                GlobalStatsSnapshot snapshot = builder.build();

                builder.putRawConditionalSum(secondParent, 99L);

                assertEquals(3L, snapshot.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
                assertEquals(1L, snapshot.conditionalUnseen(FeatureKey.IP_COUNTRY, "NL"));
        }

        @Test
        void returnsEmptyWindowWhenGlobalRowIsMissing() {
                GlobalStatsSnapshot snapshot = GlobalStatsSnapshot.builder(ReadSet.empty()).build();

                assertTrue(snapshot.window().isEmpty());
                assertThrows(IllegalStateException.class, snapshot::numGlobal);
                assertThrows(IllegalStateException.class, snapshot::numUsers);
                assertThrows(IllegalStateException.class, () -> snapshot.observations(FeatureKey.IP_COUNTRY));
        }

        @Test
        void rejectsMissingObservationInGlobalRow() {
                Map<FeatureKey, Long> incomplete = allObservations(5L);
                incomplete.remove(FeatureKey.values()[0]);
                StatWindow window = new StatWindow(Instant.ofEpochMilli(1_000L), Instant.ofEpochMilli(2_000L));

                assertThrows(IllegalArgumentException.class,
                                () -> new GlobalStatsSnapshot.GlobalRow(window, 10L, 5L, incomplete));
        }

        @Test
        void rejectsNegativeCountsInGlobalRowAndBuilder() {
                StatWindow window = new StatWindow(Instant.ofEpochMilli(1_000L), Instant.ofEpochMilli(2_000L));
                Map<FeatureKey, Long> validObs = allObservations(5L);

                assertThrows(IllegalArgumentException.class,
                                () -> new GlobalStatsSnapshot.GlobalRow(window, -1L, 5L, validObs));
                assertThrows(IllegalArgumentException.class,
                                () -> new GlobalStatsSnapshot.GlobalRow(window, 10L, -1L, validObs));

                Map<FeatureKey, Long> negativeObs = allObservations(5L);
                negativeObs.put(FeatureKey.IP_COUNTRY, -1L);
                assertThrows(IllegalArgumentException.class,
                                () -> new GlobalStatsSnapshot.GlobalRow(window, 10L, 5L, negativeObs));

                NodeKey nodeKey = NodeKey.of(
                                StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow(),
                                StatEdge.ROOT,
                                "DE");
                ParentKey parentKey = new ParentKey(FeatureKey.IP_COUNTRY, "DE");
                ReadSet readSet = new ReadSet(Set.of(nodeKey), Set.of(parentKey), EnumSet.of(FeatureKey.IP_ASN));
                GlobalStatsSnapshot.Builder builder = GlobalStatsSnapshot.builder(readSet);

                assertThrows(IllegalArgumentException.class, () -> builder.putNodeCount(nodeKey, -1L));
                assertThrows(IllegalArgumentException.class, () -> builder.putRawConditionalSum(parentKey, -1L));
                assertThrows(IllegalArgumentException.class, () -> builder.putDistinct(FeatureKey.IP_ASN, -1L));
        }

        @Test
        void rejectsNullSetsInReadSet() {
                assertThrows(NullPointerException.class,
                                () -> new ReadSet(null, Set.of(), Set.of()));
                assertThrows(NullPointerException.class,
                                () -> new ReadSet(Set.of(), null, Set.of()));
                assertThrows(NullPointerException.class,
                                () -> new ReadSet(Set.of(), Set.of(), null));
        }

        @Test
        void normalizesMarginalParentValueViaNodeKeyOfAndEnforcesRootDiscriminatorRule() {
                StatEdge marginalEdge = StatEdge.marginalEdge(FeatureKey.IP_COUNTRY).orElseThrow();
                NodeKey fromMarginalEdge = NodeKey.of(marginalEdge, "ANY_PARENT", "DE");
                NodeKey explicitRoot = new NodeKey(
                                marginalEdge.parentDiscriminator(),
                                StatEdge.ROOT,
                                FeatureKey.IP_COUNTRY,
                                "DE");

                assertEquals(explicitRoot, fromMarginalEdge);
                assertThrows(IllegalArgumentException.class,
                                () -> new NodeKey(StatEdge.ROOT, "DE", FeatureKey.IP_COUNTRY, "DE"));

                NodeKey nonRootDiscriminatorWithRootValue = new NodeKey(
                                "ua_os",
                                StatEdge.ROOT,
                                FeatureKey.UA_BROWSER,
                                "Firefox");
                assertEquals("ua_os", nonRootDiscriminatorWithRootValue.parentDiscriminator());
                assertEquals(StatEdge.ROOT, nonRootDiscriminatorWithRootValue.parentValue());

                GlobalStatsSnapshot snapshot = GlobalStatsSnapshot.builder(
                                new ReadSet(Set.of(explicitRoot), Set.of(), Set.of()))
                                .putNodeCount(fromMarginalEdge, 42L)
                                .build();

                assertEquals(42L, snapshot.count(FeatureKey.IP_COUNTRY, "DE"));
        }
}