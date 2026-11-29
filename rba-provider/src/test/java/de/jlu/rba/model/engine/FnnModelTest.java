package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class FnnModelTest {

    private static final double EPSILON = 1e-12;

    private static final String INPUT_ORDER = "local:ip_address local:ip_asn local:ip_country "
            + "local:ua_string local:ua_browser local:ua_os local:ua_device_type "
            + "global:ip_address global:ip_asn global:ip_country "
            + "global:ua_string global:ua_browser global:ua_os global:ua_device_type "
            + "prior:p_user_given_legitimate prior:p_user_given_attack";

    private static final String SHA256 = "0123456789abcdef".repeat(4);

    @Test
    void returnsHalfForZeroWeightsAndBiases() {
        FnnModel model = model(zeroLayers());

        assertEquals(0.5, model.score(new double[FnnModel.INPUTS]), EPSILON);
    }

    @Test
    void appliesOutputSigmoidToOutputBias() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[FnnModel.HIDDEN_LAYERS] = new FnnModel.Layer(
                new double[FnnModel.OUTPUTS][FnnModel.HIDDEN_UNITS],
                new double[] { Math.log(3.0) });

        FnnModel model = model(layers);

        assertEquals(0.75, model.score(new double[FnnModel.INPUTS]), EPSILON);
    }

    @Test
    void appliesLeakyReluToNegativeHiddenActivations() {
        FnnModel.Layer[] layers = zeroLayers();

        layers[0] = layerWithFirstNeuron(
                FnnModel.INPUTS, 0.0, -2.0);

        for (int i = 1; i < FnnModel.HIDDEN_LAYERS; i++) {
            layers[i] = layerWithFirstNeuron(
                    FnnModel.HIDDEN_UNITS, 1.0, 0.0);
        }

        layers[FnnModel.HIDDEN_LAYERS] = outputLayer(
                FnnModel.HIDDEN_UNITS, 1.0, 0.0);

        FnnModel model = model(layers);

        double actual = model.score(new double[FnnModel.INPUTS]);

        assertEquals(sigmoid(-0.00486), actual, EPSILON);
    }

    @Test
    void propagatesActivationsThroughAllHiddenLayers() {
        FnnModel.Layer[] layers = zeroLayers();

        double[][] firstWeights = new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS];
        double[] firstBiases = new double[FnnModel.HIDDEN_UNITS];
        firstBiases[0] = 1.0;
        layers[0] = new FnnModel.Layer(firstWeights, firstBiases);

        for (int i = 1; i < FnnModel.HIDDEN_LAYERS; i++) {
            layers[i] = layerWithFirstNeuron(
                    FnnModel.HIDDEN_UNITS, 1.0, 0.0);
        }

        layers[FnnModel.HIDDEN_LAYERS] = outputLayer(
                FnnModel.HIDDEN_UNITS, 1.0, 0.0);

        FnnModel model = model(layers);

        assertEquals(
                sigmoid(1.0),
                model.score(new double[FnnModel.INPUTS]),
                EPSILON);
    }

    @Test
    void readsLayerInputsBeforeWritingLayerOutputs() {
        FnnModel.Layer[] layers = zeroLayers();

        double[][] firstWeights = new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS];
        double[] firstBiases = new double[FnnModel.HIDDEN_UNITS];
        firstBiases[0] = 5.0;
        layers[0] = new FnnModel.Layer(firstWeights, firstBiases);

        double[][] secondWeights = new double[FnnModel.HIDDEN_UNITS][FnnModel.HIDDEN_UNITS];
        secondWeights[1][0] = 1.0;
        layers[1] = new FnnModel.Layer(
                secondWeights,
                new double[FnnModel.HIDDEN_UNITS]);

        double[][] thirdWeights = new double[FnnModel.HIDDEN_UNITS][FnnModel.HIDDEN_UNITS];
        thirdWeights[0][1] = 1.0;
        layers[2] = new FnnModel.Layer(
                thirdWeights,
                new double[FnnModel.HIDDEN_UNITS]);

        for (int i = 3; i < FnnModel.HIDDEN_LAYERS; i++) {
            layers[i] = layerWithFirstNeuron(
                    FnnModel.HIDDEN_UNITS, 1.0, 0.0);
        }

        layers[FnnModel.HIDDEN_LAYERS] = outputLayer(
                FnnModel.HIDDEN_UNITS, 1.0, 0.0);

        FnnModel model = model(layers);

        double actual = model.score(new double[FnnModel.INPUTS]);

        assertEquals(sigmoid(5.0), actual, EPSILON);
    }

    @Test
    void rejectsNullLayer() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[2] = null;

        NullPointerException exception = assertThrows(
                NullPointerException.class,
                () -> model(layers));

        assertEquals("FNN layer 2 must not be null.", exception.getMessage());
    }

    @Test
    void rejectsNullInput() {
        FnnModel model = model(zeroLayers());

        assertThrows(NullPointerException.class, () -> model.score(null));
    }

    @Test
    void rejectsNullName() {
        NullPointerException exception = assertThrows(
                NullPointerException.class,
                () -> new FnnModel(
                        null, SHA256, INPUT_ORDER, 0.3, zeroLayers()));

        assertEquals("Model name must not be null.", exception.getMessage());
    }

    @Test
    void rejectsEmptyName() {
        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "", SHA256, INPUT_ORDER, 0.3, zeroLayers()));

        assertEquals("Model name must not be blank.", exception.getMessage());
    }

    @Test
    void rejectsBlankName() {
        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "   ", SHA256, INPUT_ORDER, 0.3, zeroLayers()));

        assertEquals("Model name must not be blank.", exception.getMessage());
    }

    @Test
    void rejectsNullInputOrder() {
        NullPointerException exception = assertThrows(
                NullPointerException.class,
                () -> new FnnModel(
                        "test-model", SHA256, null, 0.3, zeroLayers()));

        assertEquals("Input order must not be null.", exception.getMessage());
    }

    @Test
    void rejectsEmptyInputOrder() {
        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "test-model", SHA256, "", 0.3, zeroLayers()));

        assertEquals("Input order must not be blank.", exception.getMessage());
    }

    @Test
    void rejectsInputWithTooFewValues() {
        FnnModel model = model(zeroLayers());

        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> model.score(new double[FnnModel.INPUTS - 1]));

        assertTrue(exception.getMessage().contains("expected 16 inputs"));
    }

    @Test
    void rejectsInputWithTooManyValues() {
        FnnModel model = model(zeroLayers());

        assertThrows(
                IllegalArgumentException.class,
                () -> model.score(new double[FnnModel.INPUTS + 1]));
    }

    @Test
    void rejectsNanInput() {
        FnnModel model = model(zeroLayers());
        double[] input = new double[FnnModel.INPUTS];
        input[7] = Double.NaN;

        assertThrows(IllegalArgumentException.class, () -> model.score(input));
    }

    @Test
    void rejectsPositiveInfiniteInput() {
        FnnModel model = model(zeroLayers());
        double[] input = new double[FnnModel.INPUTS];
        input[3] = Double.POSITIVE_INFINITY;

        assertThrows(IllegalArgumentException.class, () -> model.score(input));
    }

    @Test
    void rejectsNegativeInfiniteInput() {
        FnnModel model = model(zeroLayers());
        double[] input = new double[FnnModel.INPUTS];
        input[3] = Double.NEGATIVE_INFINITY;

        assertThrows(IllegalArgumentException.class, () -> model.score(input));
    }

    @Test
    void rejectsWrongNumberOfLayers() {
        assertThrows(
                IllegalArgumentException.class,
                () -> model(new FnnModel.Layer[FnnModel.LAYER_COUNT - 1]));
    }

    @Test
    void rejectsNullLayerArray() {
        assertThrows(
                NullPointerException.class,
                () -> model((FnnModel.Layer[]) null));
    }

    @Test
    void rejectsWrongHiddenLayerWidth() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[0] = zeroLayer(FnnModel.HIDDEN_UNITS - 1, FnnModel.INPUTS);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsWrongOutputLayerWidth() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[FnnModel.HIDDEN_LAYERS] = zeroLayer(
                FnnModel.OUTPUTS + 1, FnnModel.HIDDEN_UNITS);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsWrongInputWidthInFirstLayer() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[0] = zeroLayer(FnnModel.HIDDEN_UNITS, FnnModel.INPUTS - 1);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsWrongInputWidthInLaterLayer() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[2] = zeroLayer(
                FnnModel.HIDDEN_UNITS, FnnModel.HIDDEN_UNITS - 1);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsWrongOutputLayerInputWidth() {
        FnnModel.Layer[] layers = zeroLayers();
        layers[FnnModel.HIDDEN_LAYERS] = zeroLayer(
                FnnModel.OUTPUTS, FnnModel.HIDDEN_UNITS - 1);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsNonFiniteWeights() {
        FnnModel.Layer[] layers = zeroLayers();
        double[][] weights = new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS];
        weights[3][4] = Double.NaN;
        layers[0] = new FnnModel.Layer(weights, new double[FnnModel.HIDDEN_UNITS]);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsInfiniteWeights() {
        FnnModel.Layer[] layers = zeroLayers();
        double[][] weights = new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS];
        weights[3][4] = Double.NEGATIVE_INFINITY;
        layers[0] = new FnnModel.Layer(weights, new double[FnnModel.HIDDEN_UNITS]);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsNonFiniteBiases() {
        FnnModel.Layer[] layers = zeroLayers();
        double[] biases = new double[FnnModel.HIDDEN_UNITS];
        biases[2] = Double.NEGATIVE_INFINITY;
        layers[0] = new FnnModel.Layer(
                new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS],
                biases);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsNanBiases() {
        FnnModel.Layer[] layers = zeroLayers();
        double[] biases = new double[FnnModel.HIDDEN_UNITS];
        biases[2] = Double.NaN;
        layers[0] = new FnnModel.Layer(
                new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS],
                biases);

        assertThrows(IllegalArgumentException.class, () -> model(layers));
    }

    @Test
    void rejectsInvalidSha256() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "test-model", "invalid", INPUT_ORDER, 0.3, zeroLayers()));
    }

    @Test
    void rejectsNullSha256() {
        assertThrows(
                NullPointerException.class,
                () -> new FnnModel(
                        "test-model", null, INPUT_ORDER, 0.3, zeroLayers()));
    }

    @Test
    void acceptsUppercaseSha256() {
        String uppercaseSha256 = "ABCDEF0123456789".repeat(4);

        assertDoesNotThrow(() -> new FnnModel(
                "test-model", uppercaseSha256, INPUT_ORDER, 0.3, zeroLayers()));
    }

    @Test
    void rejectsInputOrderWithWrongNumberOfEntries() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "test-model", SHA256, "only one", 0.3, zeroLayers()));
    }

    @Test
    void normalizesInputOrderWhitespace() {
        String inputOrder = "  " + INPUT_ORDER.replace(" ", "   ") + "  ";

        FnnModel model = new FnnModel(
                "test-model", SHA256, inputOrder, 0.3, zeroLayers());

        assertEquals(INPUT_ORDER, model.inputOrder());
    }

    @Test
    void exposesModelMetadata() {
        FnnModel model = new FnnModel(
                "test-model", SHA256, INPUT_ORDER, 0.3, zeroLayers());

        assertEquals("test-model", model.name());
        assertEquals(SHA256, model.sourceSha256());
        assertEquals(INPUT_ORDER, model.inputOrder());
    }

    @Test
    void returnsFiniteProbabilityBetweenZeroAndOne() {
        FnnModel model = model(zeroLayers());

        double result = model.score(new double[FnnModel.INPUTS]);

        assertTrue(Double.isFinite(result));
        assertTrue(result >= 0.0);
        assertTrue(result <= 1.0);
    }

    @Test
    void differentInputsCanProduceDifferentScores() {
        FnnModel.Layer[] layers = zeroLayers();

        for (int i = 0; i < FnnModel.HIDDEN_LAYERS; i++) {
            layers[i] = layerWithFirstNeuron(
                    i == 0 ? FnnModel.INPUTS : FnnModel.HIDDEN_UNITS,
                    1.0,
                    0.0);
        }

        layers[FnnModel.HIDDEN_LAYERS] = outputLayer(
                FnnModel.HIDDEN_UNITS, 1.0, 0.0);

        FnnModel model = model(layers);

        double[] low = new double[FnnModel.INPUTS];
        double[] high = new double[FnnModel.INPUTS];
        high[0] = 1.0;

        assertNotEquals(model.score(low), model.score(high));
    }

    @Test
    void acceptsPositiveLeakyReluSlope() {
        assertDoesNotThrow(() -> new FnnModel(
                "test-model", SHA256, INPUT_ORDER, 0.3, zeroLayers()));
    }

    @Test
    void acceptsZeroLeakyReluSlope() {
        assertDoesNotThrow(() -> new FnnModel(
                "test-model", SHA256, INPUT_ORDER, 0.0, zeroLayers()));
    }

    @Test
    void rejectsNegativeLeakyReluSlope() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "test-model", SHA256, INPUT_ORDER, -0.3, zeroLayers()));
    }

    @Test
    void rejectsNanLeakyReluSlope() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "test-model", SHA256, INPUT_ORDER, Double.NaN, zeroLayers()));
    }

    @Test
    void rejectsInfiniteLeakyReluSlope() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new FnnModel(
                        "test-model", SHA256, INPUT_ORDER, Double.POSITIVE_INFINITY, zeroLayers()));
    }

    @Test
    void defensivelyCopiesLayerWeightsAndBiases() {
        FnnModel.Layer[] layers = zeroLayers();

        double[][] weights = new double[FnnModel.HIDDEN_UNITS][FnnModel.INPUTS];
        double[] biases = new double[FnnModel.HIDDEN_UNITS];

        weights[0][0] = 1.0;

        layers[0] = new FnnModel.Layer(weights, biases);

        FnnModel model = model(layers);

        double[] inputs = new double[FnnModel.INPUTS];
        inputs[0] = 1.0;

        double before = model.score(inputs);

        weights[0][0] = 100.0;
        biases[0] = 100.0;

        double after = model.score(inputs);

        assertEquals(before, after, EPSILON);
    }

    @Test
    void sigmoidSaturatesToZeroForLargeNegativeLogit() {
        FnnModel.Layer[] layers = zeroLayers();

        layers[FnnModel.HIDDEN_LAYERS] = new FnnModel.Layer(
                new double[FnnModel.OUTPUTS][FnnModel.HIDDEN_UNITS],
                new double[] { -1000.0 });

        FnnModel model = model(layers);

        double score = model.score(new double[FnnModel.INPUTS]);

        assertEquals(0.0, score);
        assertTrue(Double.isFinite(score));
        assertTrue(score >= 0.0);
        assertTrue(score <= 1.0);
    }

    @Test
    void sigmoidSaturatesToOneForLargePositiveLogit() {
        FnnModel.Layer[] layers = zeroLayers();

        layers[FnnModel.HIDDEN_LAYERS] = new FnnModel.Layer(
                new double[FnnModel.OUTPUTS][FnnModel.HIDDEN_UNITS],
                new double[] { 1000.0 });

        FnnModel model = model(layers);

        double score = model.score(new double[FnnModel.INPUTS]);

        assertEquals(1.0, score);
        assertTrue(Double.isFinite(score));
        assertTrue(score >= 0.0);
        assertTrue(score <= 1.0);
    }

    private static FnnModel model(FnnModel.Layer... layers) {
        return new FnnModel(
                "test-model", SHA256, INPUT_ORDER, 0.3, layers);
    }

    private static FnnModel.Layer[] zeroLayers() {
        return new FnnModel.Layer[] {
                zeroLayer(FnnModel.HIDDEN_UNITS, FnnModel.INPUTS),
                zeroLayer(FnnModel.HIDDEN_UNITS, FnnModel.HIDDEN_UNITS),
                zeroLayer(FnnModel.HIDDEN_UNITS, FnnModel.HIDDEN_UNITS),
                zeroLayer(FnnModel.HIDDEN_UNITS, FnnModel.HIDDEN_UNITS),
                zeroLayer(FnnModel.HIDDEN_UNITS, FnnModel.HIDDEN_UNITS),
                zeroLayer(FnnModel.OUTPUTS, FnnModel.HIDDEN_UNITS)
        };
    }

    private static FnnModel.Layer zeroLayer(int outputs, int inputs) {
        return new FnnModel.Layer(
                new double[outputs][inputs],
                new double[outputs]);
    }

    private static double sigmoid(double value) {
        return 1.0 / (1.0 + Math.exp(-value));
    }

    private static FnnModel.Layer layerWithFirstNeuron(
            int inputs,
            double firstWeight,
            double firstBias) {

        double[][] weights = new double[FnnModel.HIDDEN_UNITS][inputs];
        double[] biases = new double[FnnModel.HIDDEN_UNITS];

        weights[0][0] = firstWeight;
        biases[0] = firstBias;

        return new FnnModel.Layer(weights, biases);
    }

    private static FnnModel.Layer outputLayer(
            int inputs,
            double firstWeight,
            double bias) {

        double[][] weights = new double[FnnModel.OUTPUTS][inputs];
        double[] biases = new double[FnnModel.OUTPUTS];

        weights[0][0] = firstWeight;
        biases[0] = bias;

        return new FnnModel.Layer(weights, biases);
    }
}