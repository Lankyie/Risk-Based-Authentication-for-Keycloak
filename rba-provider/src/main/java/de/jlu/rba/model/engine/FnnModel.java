package de.jlu.rba.model.engine;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

public final class FnnModel {

    static final int INPUTS = 16;
    static final int HIDDEN_LAYERS = 5;
    static final int HIDDEN_UNITS = 48;
    static final int OUTPUTS = 1;
    static final int LAYER_COUNT = HIDDEN_LAYERS + 1;

    private static final Pattern SHA256_PATTERN = Pattern.compile("[0-9a-fA-F]{64}");

    private final String name;
    private final String sourceSha256;
    private final String inputOrder;
    private final double negativeSlope;
    private final Layer[] layers;

    FnnModel(String name, String sourceSha256, String inputOrder, double negativeSlope, Layer[] layers) {
        this.name = requireNonBlank(name, "Model name");
        this.sourceSha256 = requireSha256(sourceSha256);
        this.inputOrder = requireInputOrder(inputOrder);
        this.negativeSlope = validateSlope(negativeSlope);
        this.layers = copyAndValidateLayers(layers);
    }

    public double score(double[] inputs) {
        Objects.requireNonNull(inputs, "Model inputs must not be null");

        if (inputs.length != INPUTS) {
            throw new IllegalArgumentException("FNN: expected " + INPUTS + " inputs, got " + inputs.length);
        }

        for (int i = 0; i < inputs.length; i++) {
            if (!Double.isFinite(inputs[i])) {
                throw new IllegalArgumentException("FNN: input " + i + " is not finite.");
            }
        }

        double[] workspace = new double[2 * HIDDEN_UNITS];
        double[] currentInputs = inputs;
        int currentInputOffset = 0;
        int outputOffset = 0;

        for (int layerIndex = 0; layerIndex < HIDDEN_LAYERS; layerIndex++) {
            Layer layer = layers[layerIndex];

            forwardHiddenLayer(layer, currentInputs, currentInputOffset, workspace, outputOffset);

            currentInputs = workspace;
            currentInputOffset = outputOffset;
            outputOffset = outputOffset == 0 ? HIDDEN_UNITS : 0;
        }

        return forwardOutputLayer(layers[HIDDEN_LAYERS], workspace, currentInputOffset);
    }

    public String name() {
        return name;
    }

    public String sourceSha256() {
        return sourceSha256;
    }

    public String inputOrder() {
        return inputOrder;
    }

    private void forwardHiddenLayer(Layer layer, double[] inputs, int inputOffset, double[] workspace,
            int outputOffset) {
        double[][] weights = layer.weights;
        double[] biases = layer.biases;

        for (int output = 0; output < weights.length; output++) {
            double sum = biases[output];

            for (int input = 0; input < weights[output].length; input++) {
                sum += weights[output][input] * inputs[inputOffset + input];
            }

            workspace[outputOffset + output] = sum >= 0.0 ? sum : negativeSlope * sum;
        }
    }

    private double forwardOutputLayer(Layer layer, double[] inputs, int inputOffset) {
        double sum = layer.biases[0];

        for (int input = 0; input < layer.weights[0].length; input++) {
            sum += layer.weights[0][input] * inputs[inputOffset + input];
        }

        return sigmoid(sum);
    }

    private static double sigmoid(double value) {
        if (value >= 0.0) {
            return 1.0 / (1.0 + Math.exp(-value));
        }

        double exp = Math.exp(value);
        return exp / (1.0 + exp);
    }

    private static Layer[] copyAndValidateLayers(Layer[] source) {
        Objects.requireNonNull(source, "FNN layers must not be null.");

        if (source.length != LAYER_COUNT) {
            throw new IllegalArgumentException("FNN: expected " + LAYER_COUNT + " layers, got " + source.length);
        }

        Layer[] copy = new Layer[source.length];
        int expectedInputs = INPUTS;

        for (int i = 0; i < source.length; i++) {
            Layer layer = Objects.requireNonNull(source[i], "FNN layer " + i + " must not be null.");

            int expectedOutputs = i == HIDDEN_LAYERS ? OUTPUTS : HIDDEN_UNITS;

            if (layer.weights.length != expectedOutputs) {
                throw new IllegalArgumentException("FNN: layer " + i + " expected " + expectedOutputs
                        + " output neurons, got " + layer.weights.length);
            }

            if (layer.biases.length != expectedOutputs) {
                throw new IllegalArgumentException(
                        "FNN: layer " + i + " expected " + expectedOutputs + " biases, got " + layer.biases.length);
            }

            for (int output = 0; output < expectedOutputs; output++) {
                if (layer.weights[output].length != expectedInputs) {
                    throw new IllegalArgumentException("FNN: layer " + i + ", neuron " + output + " expected "
                            + expectedInputs + " weights, got " + layer.weights[output].length);
                }

                for (int input = 0; input < expectedInputs; input++) {
                    if (!Double.isFinite(layer.weights[output][input])) {
                        throw new IllegalArgumentException(
                                "FNN: non-finite weight at layer " + i + ", output " + output + ", input " + input);
                    }
                }

                if (!Double.isFinite(layer.biases[output])) {
                    throw new IllegalArgumentException("FNN: non-finite bias at layer " + i + ", neuron " + output);
                }
            }

            copy[i] = layer;
            expectedInputs = expectedOutputs;
        }

        return copy;
    }

    private static double validateSlope(double slope) {
        if (!Double.isFinite(slope) || slope < 0.0) {
            throw new IllegalArgumentException("FNN: Leaky-ReLu slope must be finite and non-negative.");
        }

        return slope;
    }

    private static String requireNonBlank(String value, String description) {
        Objects.requireNonNull(value, description + " must not be null.");

        if (value.isBlank()) {
            throw new IllegalArgumentException(description + " must not be blank.");
        }

        return value;
    }

    private static String requireSha256(String value) {
        Objects.requireNonNull(value, "Source SHA-256 must not be null.");

        if (!SHA256_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException("FNN: SHA-256 must contain 64 hexadecimal characters.");
        }

        return value.toLowerCase(Locale.ROOT);
    }

    private static String requireInputOrder(String value) {
        requireNonBlank(value, "Input order");

        String[] entries = value.trim().split("\\s+");

        if (entries.length != INPUTS) {
            throw new IllegalArgumentException(
                    "FNN: expected " + INPUTS + " input-order entries, got " + entries.length);
        }

        return String.join(" ", entries);
    }

    static final class Layer {

        private final double[][] weights;
        private final double[] biases;

        Layer(double[][] weights, double[] biases) {
            Objects.requireNonNull(weights, "Layer weights must not be null.");
            Objects.requireNonNull(biases, "Layer biases must not be null.");

            this.weights = new double[weights.length][];

            for (int i = 0; i < weights.length; i++) {
                this.weights[i] = Objects.requireNonNull(weights[i], "Weight row " + i + " must not be null.").clone();
            }

            this.biases = biases.clone();
        }
    }
}
