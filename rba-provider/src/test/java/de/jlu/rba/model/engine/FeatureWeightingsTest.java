package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;

class FeatureWeightingsTest {

        @Test
        void preservesSubfeatureOrderDerivedFromStatEdges() {
                Map<FeatureKey, Map<FeatureKey, Double>> configured = new LinkedHashMap<>();

                configured.put(
                                FeatureKey.IP_ADDRESS,
                                new LinkedHashMap<>(Map.of(
                                                FeatureKey.IP_ASN, 0.3,
                                                FeatureKey.IP_COUNTRY, 0.1,
                                                FeatureKey.IP_ADDRESS, 0.6)));

                FeatureWeightings weightings = FeatureWeightings.of(configured);

                List<FeatureWeightings.WeightedSubfeature> subfeatures = weightings.subfeatures(FeatureKey.IP_ADDRESS);

                assertEquals(3, subfeatures.size());
                assertEquals(
                                FeatureKey.IP_ADDRESS,
                                subfeatures.get(0).feature());
                assertEquals(
                                FeatureKey.IP_COUNTRY,
                                subfeatures.get(1).feature());
                assertEquals(
                                FeatureKey.IP_ASN,
                                subfeatures.get(2).feature());
        }

        @Test
        void firstSubfeatureIsTheFeatureItself() {
                Map<FeatureKey, Map<FeatureKey, Double>> configured = new LinkedHashMap<>();

                configured.put(
                                FeatureKey.UA_STRING,
                                Map.of(
                                                FeatureKey.UA_STRING, 0.5387,
                                                FeatureKey.UA_BROWSER, 0.2680,
                                                FeatureKey.UA_OS, 0.1882,
                                                FeatureKey.UA_DEVICE_TYPE, 0.0051));

                FeatureWeightings weightings = FeatureWeightings.of(configured);

                assertEquals(
                                FeatureKey.UA_STRING,
                                weightings.firstSubfeature(FeatureKey.UA_STRING).feature());
        }

        @Test
        void supportsFeatureWithOnlyItselfAsSubfeature() {
                FeatureWeightings weightings = FeatureWeightings.of(Map.of(
                                FeatureKey.RTT_BUCKET,
                                Map.of(FeatureKey.RTT_BUCKET, 1.0)));

                List<FeatureWeightings.WeightedSubfeature> subfeatures = weightings.subfeatures(FeatureKey.RTT_BUCKET);

                assertEquals(1, subfeatures.size());
                assertEquals(
                                FeatureKey.RTT_BUCKET,
                                subfeatures.get(0).feature());
                assertEquals(1.0, subfeatures.get(0).weight());
        }

        @Test
        void acceptsWeightsThatSumToOneWithinTolerance() {
                FeatureWeightings weightings = FeatureWeightings.of(Map.of(
                                FeatureKey.IP_ADDRESS,
                                Map.of(
                                                FeatureKey.IP_ADDRESS, 0.6,
                                                FeatureKey.IP_COUNTRY, 0.1,
                                                FeatureKey.IP_ASN, 0.3)));

                assertEquals(
                                0.6,
                                weightings.weight(
                                                FeatureKey.IP_ADDRESS,
                                                FeatureKey.IP_ADDRESS));
        }

        @Test
        void rejectsWeightsThatDoNotSumToOne() {
                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FeatureWeightings.of(Map.of(
                                                FeatureKey.IP_ADDRESS,
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS, 0.6,
                                                                FeatureKey.IP_COUNTRY, 0.1,
                                                                FeatureKey.IP_ASN, 0.2))));

                assertEquals(
                                "Weights for feature IP_ADDRESS must sum to 1.0, got 0.8999999999999999",
                                exception.getMessage());
        }

        @Test
        void rejectsMissingSelfWeight() {
                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FeatureWeightings.of(Map.of(
                                                FeatureKey.IP_ADDRESS,
                                                Map.of(
                                                                FeatureKey.IP_COUNTRY, 0.4,
                                                                FeatureKey.IP_ASN, 0.6))));

                assertEquals(
                                "Missing self weight for feature IP_ADDRESS",
                                exception.getMessage());
        }

        @Test
        void rejectsMissingChildWeight() {
                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FeatureWeightings.of(Map.of(
                                                FeatureKey.IP_ADDRESS,
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS, 0.7,
                                                                FeatureKey.IP_COUNTRY, 0.3))));

                assertEquals(
                                "Missing weight for subfeature IP_ASN of feature IP_ADDRESS",
                                exception.getMessage());
        }

        @Test
        void rejectsUnknownConfiguredSubfeature() {
                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FeatureWeightings.of(Map.of(
                                                FeatureKey.IP_ADDRESS,
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS, 0.5,
                                                                FeatureKey.IP_COUNTRY, 0.3,
                                                                FeatureKey.IP_ASN, 0.1,
                                                                FeatureKey.RTT_BUCKET, 0.1))));

                assertEquals(
                                "Unknown subfeature configured for feature IP_ADDRESS",
                                exception.getMessage());
        }

        @Test
        void rejectsNegativeWeight() {
                assertThrows(
                                IllegalArgumentException.class,
                                () -> new FeatureWeightings(
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS,
                                                                List.of(
                                                                                new FeatureWeightings.WeightedSubfeature(
                                                                                                FeatureKey.IP_ADDRESS,
                                                                                                -0.1),
                                                                                new FeatureWeightings.WeightedSubfeature(
                                                                                                FeatureKey.IP_COUNTRY,
                                                                                                1.1)))));
        }

        @Test
        void rejectsNaNWeight() {
                assertThrows(
                                IllegalArgumentException.class,
                                () -> new FeatureWeightings(
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS,
                                                                List.of(
                                                                                new FeatureWeightings.WeightedSubfeature(
                                                                                                FeatureKey.IP_ADDRESS,
                                                                                                Double.NaN)))));
        }

        @Test
        void rejectsInfiniteWeight() {
                assertThrows(
                                IllegalArgumentException.class,
                                () -> new FeatureWeightings(
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS,
                                                                List.of(
                                                                                new FeatureWeightings.WeightedSubfeature(
                                                                                                FeatureKey.IP_ADDRESS,
                                                                                                Double.POSITIVE_INFINITY)))));
        }

        @Test
        void rejectsEmptySubfeatureList() {
                assertThrows(
                                IllegalArgumentException.class,
                                () -> new FeatureWeightings(
                                                Map.of(
                                                                FeatureKey.IP_ADDRESS,
                                                                List.of())));
        }

        @Test
        void makesDefensiveCopyOfOuterAndInnerCollections() {
                Map<FeatureKey, List<FeatureWeightings.WeightedSubfeature>> input = new LinkedHashMap<>();

                List<FeatureWeightings.WeightedSubfeature> subfeatures = new ArrayList<>();

                subfeatures.add(
                                new FeatureWeightings.WeightedSubfeature(
                                                FeatureKey.RTT_BUCKET,
                                                1.0));

                input.put(FeatureKey.RTT_BUCKET, subfeatures);

                FeatureWeightings weightings = new FeatureWeightings(input);

                input.clear();
                subfeatures.clear();

                assertEquals(
                                List.of(
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.RTT_BUCKET,
                                                                1.0)),
                                weightings.subfeatures(FeatureKey.RTT_BUCKET));

                assertEquals(
                                1,
                                weightings.features().size());
        }

        @Test
        void exposesConfiguredFeatureKeys() {
                FeatureWeightings weightings = FeatureWeightings.of(Map.of(
                                FeatureKey.RTT_BUCKET,
                                Map.of(FeatureKey.RTT_BUCKET, 1.0)));

                assertEquals(
                                Set.of(FeatureKey.RTT_BUCKET),
                                weightings.features());
        }

        @Test
        void returnsEmptyListForUnknownFeature() {
                FeatureWeightings weightings = FeatureWeightings.of(Map.of(
                                FeatureKey.RTT_BUCKET,
                                Map.of(FeatureKey.RTT_BUCKET, 1.0)));

                assertEquals(
                                List.of(),
                                weightings.subfeatures(FeatureKey.IP_ADDRESS));
        }

        @Test
        void returnsConfiguredWeight() {
                FeatureWeightings weightings = FeatureWeightings.of(Map.of(
                                FeatureKey.IP_ADDRESS,
                                Map.of(
                                                FeatureKey.IP_ADDRESS, 0.6,
                                                FeatureKey.IP_COUNTRY, 0.1,
                                                FeatureKey.IP_ASN, 0.3)));

                assertEquals(
                                0.1,
                                weightings.weight(
                                                FeatureKey.IP_ADDRESS,
                                                FeatureKey.IP_COUNTRY));
        }

        @Test
        void rejectsUnknownWeightLookup() {
                FeatureWeightings weightings = FeatureWeightings.of(Map.of(
                                FeatureKey.RTT_BUCKET,
                                Map.of(FeatureKey.RTT_BUCKET, 1.0)));

                assertThrows(
                                IllegalArgumentException.class,
                                () -> weightings.weight(
                                                FeatureKey.RTT_BUCKET,
                                                FeatureKey.IP_ADDRESS));
        }

        @Test
        void defaultWeightingsWithoutRttBuildsExpectedStructure() {
                FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(false);

                assertEquals(
                                Set.of(
                                                FeatureKey.IP_ADDRESS,
                                                FeatureKey.UA_STRING),
                                weightings.features());

                assertEquals(
                                List.of(
                                                FeatureKey.IP_ADDRESS,
                                                FeatureKey.IP_COUNTRY,
                                                FeatureKey.IP_ASN),
                                weightings.subfeatures(FeatureKey.IP_ADDRESS).stream()
                                                .map(FeatureWeightings.WeightedSubfeature::feature)
                                                .toList());

                assertEquals(
                                List.of(
                                                FeatureKey.UA_STRING,
                                                FeatureKey.UA_BROWSER,
                                                FeatureKey.UA_OS,
                                                FeatureKey.UA_DEVICE_TYPE),
                                weightings.subfeatures(FeatureKey.UA_STRING).stream()
                                                .map(FeatureWeightings.WeightedSubfeature::feature)
                                                .toList());

                assertTrue(
                                !weightings.features().contains(FeatureKey.RTT_BUCKET));
        }

        @Test
        void defaultWeightingsWithRttBuildsExpectedStructure() {
                FeatureWeightings weightings = FeatureWeightingsFactory.defaultWeightings(true);

                assertEquals(
                                Set.of(
                                                FeatureKey.IP_ADDRESS,
                                                FeatureKey.UA_STRING,
                                                FeatureKey.RTT_BUCKET),
                                weightings.features());

                assertEquals(
                                List.of(
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.IP_ADDRESS,
                                                                0.6),
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.IP_COUNTRY,
                                                                0.1),
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.IP_ASN,
                                                                0.3)),
                                weightings.subfeatures(FeatureKey.IP_ADDRESS));

                assertEquals(
                                List.of(
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.UA_STRING,
                                                                0.5387),
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.UA_BROWSER,
                                                                0.2680),
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.UA_OS,
                                                                0.1882),
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.UA_DEVICE_TYPE,
                                                                0.0051)),
                                weightings.subfeatures(FeatureKey.UA_STRING));

                assertEquals(
                                List.of(
                                                new FeatureWeightings.WeightedSubfeature(
                                                                FeatureKey.RTT_BUCKET,
                                                                1.0)),
                                weightings.subfeatures(FeatureKey.RTT_BUCKET));
        }
}