package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;

class FnnInputsTest {

        private static final double EPSILON = 1e-12;

        private static final String[] EXPECTED_ORDER = {
                        "local:ip_address",
                        "local:ip_asn",
                        "local:ip_country",
                        "local:ua_string",
                        "local:ua_browser",
                        "local:ua_os",
                        "local:ua_device_type",
                        "global:ip_address",
                        "global:ip_asn",
                        "global:ip_country",
                        "global:ua_string",
                        "global:ua_browser",
                        "global:ua_os",
                        "global:ua_device_type",
                        "prior:p_user_given_legitimate",
                        "prior:p_user_given_attack"
        };

        private static final FeatureKey[] EXPECTED_FEATURE_ORDER = {
                        FeatureKey.IP_ADDRESS,
                        FeatureKey.IP_ASN,
                        FeatureKey.IP_COUNTRY,
                        FeatureKey.UA_STRING,
                        FeatureKey.UA_BROWSER,
                        FeatureKey.UA_OS,
                        FeatureKey.UA_DEVICE_TYPE
        };

        @Test
        void declaresExpectedNameAtEveryIndex() {
                String[] actual = FnnInputs.declaredOrder();

                assertEquals(EXPECTED_ORDER.length, actual.length);

                for (int i = 0; i < EXPECTED_ORDER.length; i++) {
                        assertEquals(EXPECTED_ORDER[i], actual[i], "Index " + i);
                }
        }

        @Test
        void returnsDefensiveCopyOfDeclaredOrder() {
                String[] first = FnnInputs.declaredOrder();
                String[] second = FnnInputs.declaredOrder();

                assertNotSame(first, second);

                first[0] = "corrupted";
                first[15] = "corrupted";

                assertArrayEquals(EXPECTED_ORDER, FnnInputs.declaredOrder());
                assertArrayEquals(EXPECTED_ORDER, second);
        }

        @Test
        void returnsDefensiveCopyOfFeatureOrder() {
                FeatureKey[] first = FnnInputs.featureOrder();
                FeatureKey[] second = FnnInputs.featureOrder();

                assertNotSame(first, second);
                assertArrayEquals(EXPECTED_FEATURE_ORDER, first);
                assertArrayEquals(EXPECTED_FEATURE_ORDER, second);

                first[0] = FeatureKey.UA_STRING;

                assertArrayEquals(EXPECTED_FEATURE_ORDER, FnnInputs.featureOrder());
                assertArrayEquals(EXPECTED_FEATURE_ORDER, second);
        }

        @Test
        void assemblesInputsInDeclaredOrder() {
                double pUserL = 0.81;
                double pUserA = 0.91;

                double[] actual = FnnInputs.assemble(
                                feature -> indexOf(EXPECTED_FEATURE_ORDER, feature) / 100.0 + 0.01,
                                feature -> indexOf(EXPECTED_FEATURE_ORDER, feature) / 100.0 + 0.11,
                                pUserL,
                                pUserA);

                double[] expected = {
                                0.01, 0.02, 0.03, 0.04, 0.05, 0.06, 0.07,
                                0.11, 0.12, 0.13, 0.14, 0.15, 0.16, 0.17,
                                0.81, 0.91
                };

                assertEquals(EXPECTED_ORDER.length, actual.length);
                assertArrayEquals(expected, actual, EPSILON);
        }

        @Test
        void assemblesLocalValuesBeforeGlobalValues() {
                double[] actual = FnnInputs.assemble(
                                feature -> indexOf(EXPECTED_FEATURE_ORDER, feature) + 1.0,
                                feature -> indexOf(EXPECTED_FEATURE_ORDER, feature) + 8.0,
                                15.0,
                                16.0);

                for (int i = 0; i < EXPECTED_FEATURE_ORDER.length; i++) {
                        assertEquals(i + 1.0, actual[i], EPSILON, "Local input index " + i);
                        assertEquals(i + 8.0, actual[i + EXPECTED_FEATURE_ORDER.length],
                                        EPSILON, "Global input index " + (i + EXPECTED_FEATURE_ORDER.length));
                }

                assertEquals(15.0, actual[14], EPSILON, "Index 14");
                assertEquals(16.0, actual[15], EPSILON, "Index 15");
        }

        @Test
        void assembleRequestsEveryFeatureExactlyOncePerSideInDeclaredOrder() {
                FeatureKey[] order = FnnInputs.featureOrder();

                List<FeatureKey> localCalls = new ArrayList<>();
                List<FeatureKey> globalCalls = new ArrayList<>();

                FnnInputs.assemble(
                                feature -> {
                                        localCalls.add(feature);
                                        return 0.0;
                                },
                                feature -> {
                                        globalCalls.add(feature);
                                        return 0.0;
                                },
                                0.8,
                                0.2);

                assertEquals(Arrays.asList(order), localCalls);
                assertEquals(Arrays.asList(order), globalCalls);
        }

        @Test
        void assembleInterleavesLocalAndGlobalCallsByFeature() {
                List<String> calls = new ArrayList<>();

                FnnInputs.assemble(
                                feature -> {
                                        calls.add("local:" + feature);
                                        return 0.0;
                                },
                                feature -> {
                                        calls.add("global:" + feature);
                                        return 0.0;
                                },
                                0.8,
                                0.2);

                List<String> expected = new ArrayList<>();

                for (FeatureKey feature : EXPECTED_FEATURE_ORDER) {
                        expected.add("local:" + feature);
                        expected.add("global:" + feature);
                }

                assertEquals(expected, calls);
        }

        @Test
        void assemblePlacesValuesInSlotsDefinedByFeatureOrder() {
                FeatureKey[] order = FnnInputs.featureOrder();

                double[] actual = FnnInputs.assemble(
                                feature -> indexOf(order, feature),
                                feature -> 100.0 + indexOf(order, feature),
                                0.8,
                                0.2);

                for (int i = 0; i < order.length; i++) {
                        assertEquals(i, actual[i], EPSILON, "Local slot " + i);
                        assertEquals(100.0 + i, actual[i + order.length],
                                        EPSILON, "Global slot " + (i + order.length));
                }

                assertEquals(0.8, actual[order.length * 2], EPSILON);
                assertEquals(0.2, actual[order.length * 2 + 1], EPSILON);
        }

        @Test
        void rejectsNullLocalFunction() {
                NullPointerException exception = assertThrows(
                                NullPointerException.class,
                                () -> FnnInputs.assemble(
                                                null,
                                                feature -> 0.0,
                                                0.8,
                                                0.2));

                assertEquals("local must not be null.", exception.getMessage());
        }

        @Test
        void rejectsNullGlobalFunction() {
                NullPointerException exception = assertThrows(
                                NullPointerException.class,
                                () -> FnnInputs.assemble(
                                                feature -> 0.0,
                                                null,
                                                0.8,
                                                0.2));

                assertEquals("global must not be null.", exception.getMessage());
        }

        @Test
        void acceptsModelWithExpectedInputOrder() {
                FnnModel model = modelWithOrder(String.join(" ", EXPECTED_ORDER));

                FnnInputs.requireMatches(model);
        }

        @Test
        void rejectsModelWithSwappedLocalAndGlobalBlocks() {
                String[] incorrectOrder = EXPECTED_ORDER.clone();

                for (int i = 0; i < EXPECTED_FEATURE_ORDER.length; i++) {
                        String temporary = incorrectOrder[i];
                        incorrectOrder[i] = incorrectOrder[i + EXPECTED_FEATURE_ORDER.length];
                        incorrectOrder[i + EXPECTED_FEATURE_ORDER.length] = temporary;
                }

                FnnModel model = modelWithOrder(String.join(" ", incorrectOrder));

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FnnInputs.requireMatches(model));

                assertTrue(exception.getMessage().contains("incompatible model input definition"));
        }

        @Test
        void rejectsModelWithTwoSwappedFeatures() {
                String[] incorrectOrder = EXPECTED_ORDER.clone();

                String temporary = incorrectOrder[0];
                incorrectOrder[0] = incorrectOrder[1];
                incorrectOrder[1] = temporary;

                FnnModel model = modelWithOrder(String.join(" ", incorrectOrder));

                assertThrows(
                                IllegalArgumentException.class,
                                () -> FnnInputs.requireMatches(model));
        }

        @Test
        void featureOrderMatchesExpectedModelFeatureOrder() {
                assertArrayEquals(EXPECTED_FEATURE_ORDER, FnnInputs.featureOrder());
        }

        @Test
        void featureOrderMatchesDeclaredInputNames() {
                String[] declaredOrder = FnnInputs.declaredOrder();
                FeatureKey[] featureOrder = FnnInputs.featureOrder();

                assertEquals(
                                featureOrder.length * 2 + 2,
                                declaredOrder.length,
                                "Declared input order must contain local features, global features and two priors");

                for (int i = 0; i < featureOrder.length; i++) {
                        String featureName = featureName(featureOrder[i]);

                        assertEquals(
                                        "local:" + featureName,
                                        declaredOrder[i],
                                        "Local input name at index " + i);

                        assertEquals(
                                        "global:" + featureName,
                                        declaredOrder[i + featureOrder.length],
                                        "Global input name at index " + (i + featureOrder.length));
                }

                assertEquals(
                                "prior:p_user_given_legitimate",
                                declaredOrder[declaredOrder.length - 2]);

                assertEquals(
                                "prior:p_user_given_attack",
                                declaredOrder[declaredOrder.length - 1]);
        }

        @Test
        void rejectsNullModel() {
                NullPointerException exception = assertThrows(
                                NullPointerException.class,
                                () -> FnnInputs.requireMatches(null));

                assertEquals("FNN model must not be null.", exception.getMessage());
        }

        private static int indexOf(FeatureKey[] order, FeatureKey feature) {
                for (int i = 0; i < order.length; i++) {
                        if (order[i] == feature) {
                                return i;
                        }
                }

                throw new AssertionError("Unexpected feature: " + feature);
        }

        private static FnnModel modelWithOrder(String inputOrder) {
                return new FnnModel(
                                "test-model",
                                "a".repeat(64),
                                inputOrder,
                                0.01,
                                zeroLayers());
        }

        private static FnnModel.Layer[] zeroLayers() {
                FnnModel.Layer[] layers = new FnnModel.Layer[FnnModel.LAYER_COUNT];

                int inputCount = FnnModel.INPUTS;

                for (int i = 0; i < layers.length; i++) {
                        int outputCount = i == FnnModel.HIDDEN_LAYERS
                                        ? FnnModel.OUTPUTS
                                        : FnnModel.HIDDEN_UNITS;

                        layers[i] = new FnnModel.Layer(
                                        new double[outputCount][inputCount],
                                        new double[outputCount]);

                        inputCount = outputCount;
                }

                return layers;
        }

        private static String featureName(FeatureKey feature) {
                return switch (feature) {
                        case IP_ADDRESS -> "ip_address";
                        case IP_ASN -> "ip_asn";
                        case IP_COUNTRY -> "ip_country";
                        case UA_STRING -> "ua_string";
                        case UA_BROWSER -> "ua_browser";
                        case UA_OS -> "ua_os";
                        case UA_DEVICE_TYPE -> "ua_device_type";
                        default -> throw new AssertionError(
                                        "Unexpected FNN feature: " + feature);
                };
        }
}