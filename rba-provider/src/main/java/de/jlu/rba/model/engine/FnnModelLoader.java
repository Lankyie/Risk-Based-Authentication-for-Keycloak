package de.jlu.rba.model.engine;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

public final class FnnModelLoader {

    private static final String DEFAULT_RESOURCE = "fnn-rba-rotter-2025.txt";
    private static final int MAX_PHYSICAL_LINES = 2_610;
    private static final List<String> REQUIRED_HEADER_KEYS = List.of("name", "source-sha256", "inputs", "parameters",
            "hidden-activation", "output-activation", "input-order", "layers");
    private static final Set<String> ALLOWED_HEADER_KEYS = Set.copyOf(REQUIRED_HEADER_KEYS);
    private static final int EXPECTED_PARAMETERS = calculateExpectedParameters();

    private FnnModelLoader() {
    }

    public static FnnModel loadDefault() {
        InputStream stream = FnnModelLoader.class.getResourceAsStream(DEFAULT_RESOURCE);

        if (stream == null) {
            throw new IllegalStateException("RBA FNN: bundled model resource not found: " + DEFAULT_RESOURCE);
        }

        try (InputStream input = stream;
                BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {

            FnnModel model = parse(reader, DEFAULT_RESOURCE);
            FnnInputs.requireMatches(model);
            return model;

        } catch (IOException | IllegalArgumentException e) {
            throw new IllegalStateException(
                    "RBA FNN: failed to load bundled model resource: " + DEFAULT_RESOURCE + ":" + e.getMessage(),
                    e);
        }
    }

    public static FnnModel load(Path path) {
        Objects.requireNonNull(path, "Model path must not be null.");

        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {

            FnnModel model = parse(reader, path.toString());
            FnnInputs.requireMatches(model);
            return model;
        } catch (IOException e) {
            throw new IllegalArgumentException("RBA FNN: failed to read model file " + path + ".", e);
        }
    }

    static FnnModel parse(BufferedReader reader, String source) throws IOException {
        Objects.requireNonNull(reader, "RBA FNN: reader must not be null.");
        Objects.requireNonNull(source, "RBA FNN: source must not be null.");

        List<SourceLine> lines = readContent(reader, source);

        Map<String, SourceLine> headers = new LinkedHashMap<>();
        int bodyStart = 0;

        while (bodyStart < lines.size()) {
            SourceLine line = lines.get(bodyStart);

            if ("layer".equals(firstToken(line.content()))) {
                break;
            }

            String[] tokens = splitTokens(line.content());
            String key = tokens[0];

            if (!ALLOWED_HEADER_KEYS.contains(key)) {
                throw error(source, line.number(), "unknown header key '" + key + "'.");
            }

            if (headers.putIfAbsent(key, line) != null) {
                throw error(source, line.number(), "duplicate header key '" + key + "'.");
            }

            bodyStart++;
        }

        validateRequiredHeaders(headers, source);

        String name = parseSingleValue(headers.get("name"), "name", source);
        String sourceSha256 = parseSingleValue(headers.get("source-sha256"), "source-sha256", source);
        if (!sourceSha256.matches("[0-9a-fA-F]{64}")) {
            throw error(source, headers.get("source-sha256").number(),
                    "header 'source-sha256' must contain exactly 64 hexadecimal characters.");
        }

        ModelIdentity identity = new ModelIdentity(name, sourceSha256);

        int inputs = parseIntHeader(headers.get("inputs"), "inputs", source);
        int declaredParameters = parseIntHeader(headers.get("parameters"), "parameters", source);
        double negativeSlope = parseHiddenActivation(headers.get("hidden-activation"), source);
        validateOutputActivation(headers.get("output-activation"), source);
        String inputOrder = parseInputOrder(headers.get("input-order"), source);
        int declaredLayers = parseIntHeader(headers.get("layers"), "layers", source);

        if (inputs != FnnModel.INPUTS) {
            throw error(source, headers.get("inputs").number(), identity,
                    "model topology mismatch: expected " + FnnInputs.EXPECTED_TOPOLOGY + ", but the model declares " + inputs + " inputs.");
        }

        if (declaredLayers != FnnModel.LAYER_COUNT) {
            throw error(source, headers.get("layers").number(), identity,
                    "model topology mismatch: expected " + FnnInputs.EXPECTED_TOPOLOGY + ", but the model declares " + declaredLayers + " layers.");
        }

        if (declaredParameters != EXPECTED_PARAMETERS) {
            throw error(source, headers.get("parameters").number(), identity,
                    "model topology mismatch: expected " + FnnInputs.EXPECTED_TOPOLOGY + ", but the model declares " + declaredParameters + " parameters.");
        }

        List<SourceLine> body = lines.subList(bodyStart, lines.size());
        int cursor = 0;

        FnnModel.Layer[] layers = new FnnModel.Layer[FnnModel.LAYER_COUNT];

        for (int layerIndex = 0; layerIndex < FnnModel.LAYER_COUNT; layerIndex++) {
            if (cursor >= body.size()) {
                int lineNumber = lines.isEmpty() ? 1 : lines.get(lines.size() - 1).number() + 1;
                throw error(source, lineNumber, identity, "missing layer " + layerIndex + ".");
            }

            SourceLine layerLine = body.get(cursor++);
            String[] layerTokens = splitTokens(layerLine.content());

            if (layerTokens.length != 4 || !"layer".equals(layerTokens[0])) {
                throw error(source, layerLine.number(), identity,
                        "expected 'layer <index> <rows> <columns>'.");
            }

            int actualIndex = parseInt(layerTokens[1], source, layerLine.number(), "layer index");
            int rows = parseInt(layerTokens[2], source, layerLine.number(), "layer rows");
            int columns = parseInt(layerTokens[3], source, layerLine.number(), "layer columns");

            if (actualIndex != layerIndex) {
                throw error(source, layerLine.number(), identity,
                        "expected layer index " + layerIndex + ", got " + actualIndex + ".");
            }

            int expectedRows = expectedRows(layerIndex);
            int expectedColumns = expectedColumns(layerIndex);

            if (rows != expectedRows || columns != expectedColumns) {
                throw error(source, layerLine.number(), identity,
                        "model topology mismatch: expected " + FnnInputs.EXPECTED_TOPOLOGY + ", but layer " + layerIndex + " must be "
                                + expectedRows + "x" + expectedColumns
                                + ", got " + rows + "x" + columns + ".");
            }

            double[][] weights = new double[rows][columns];

            for (int row = 0; row < rows; row++) {
                if (cursor >= body.size()) {
                    int lineNumber = lines.isEmpty() ? 1 : lines.get(lines.size() - 1).number() + 1;
                    throw error(source, lineNumber, identity,
                            "missing weight row " + row + " for layer " + layerIndex + ".");
                }

                SourceLine weightLine = body.get(cursor++);
                String[] values = splitTokens(weightLine.content());

                if (values.length != columns) {
                    throw error(source, weightLine.number(), identity,
                            "layer " + layerIndex + " weight row " + row
                                    + " must contain " + columns
                                    + " values, got " + values.length + ".");
                }

                for (int column = 0; column < columns; column++) {
                    weights[row][column] = parseFiniteDouble(values[column], source, weightLine.number(), "weight");
                }
            }

            if (cursor >= body.size()) {
                int lineNumber = lines.isEmpty() ? 1 : lines.get(lines.size() - 1).number() + 1;
                throw error(source, lineNumber, identity, "missing bias line for layer " + layerIndex + ".");
            }

            SourceLine biasLine = body.get(cursor++);
            String[] biasTokens = splitTokens(biasLine.content());
            double[] biases = parseBiases(biasTokens, rows, source, biasLine.number());

            layers[layerIndex] = new FnnModel.Layer(weights, biases);
        }

        if (cursor != body.size()) {
            SourceLine unexpected = body.get(cursor);
            throw error(source, unexpected.number(), identity,
                    "unexpected content after final layer.");
        }

        return new FnnModel(name, sourceSha256, inputOrder, negativeSlope, layers);
    }

    private static List<SourceLine> readContent(BufferedReader reader, String source) throws IOException {
        List<SourceLine> lines = new ArrayList<>();
        String raw;
        int physicalLine = 0;

        while ((raw = reader.readLine()) != null) {
            physicalLine++;

            if (physicalLine > MAX_PHYSICAL_LINES) {
                throw new IllegalArgumentException(
                        "RBA FNN: " + source + ":" + physicalLine + ": file exceeds maximum of "
                                + MAX_PHYSICAL_LINES + " lines.");
            }

            String trimmed = raw.trim();

            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }

            lines.add(new SourceLine(physicalLine, trimmed));
        }

        return lines;
    }

    private static void validateRequiredHeaders(Map<String, SourceLine> headers, String source) {
        List<String> missing = new ArrayList<>();

        for (String key : REQUIRED_HEADER_KEYS) {
            if (!headers.containsKey(key)) {
                missing.add(key);
            }
        }

        if (!missing.isEmpty()) {
            throw new IllegalArgumentException(
                    "RBA FNN: " + source + ": missing required header keys: " + String.join(", ", missing) + ".");
        }
    }

    private static String parseSingleValue(SourceLine line, String key, String source) {
        String[] tokens = splitTokens(line.content());

        if (tokens.length != 2) {
            throw error(source, line.number(),
                    "header '" + key + "' must contain exactly one value.");
        }

        return tokens[1];
    }

    private static String parseInputOrder(SourceLine line, String source) {
        String[] tokens = splitTokens(line.content());

        if (tokens.length < 2 || !"input-order".equals(tokens[0])) {
            throw error(source, line.number(),
                    "header 'input-order' must contain at least one value.");
        }

        return String.join(" ", Arrays.copyOfRange(tokens, 1, tokens.length));
    }

    private static int parseIntHeader(SourceLine line, String key, String source) {
        String[] tokens = splitTokens(line.content());

        if (tokens.length != 2) {
            throw error(source, line.number(),
                    "header '" + key + "' must contain exactly one integer.");
        }

        return parseInt(tokens[1], source, line.number(), key);
    }

    private static double parseHiddenActivation(SourceLine line, String source) {
        String[] tokens = splitTokens(line.content());

        if (tokens.length != 3 || !"hidden-activation".equals(tokens[0]) || !"leaky-relu".equals(tokens[1])) {
            throw error(source, line.number(),
                    "expected 'hidden-activation leaky-relu <slope>'.");
        }

        double slope = parseFiniteDouble(tokens[2], source, line.number(), "hidden activation slope");

        if (slope < 0.0) {
            throw error(source, line.number(),
                    "hidden activation slope must not be negative.");
        }

        return slope;
    }

    private static void validateOutputActivation(SourceLine line, String source) {
        String[] tokens = splitTokens(line.content());

        if (tokens.length != 2 || !"output-activation".equals(tokens[0]) || !"sigmoid".equals(tokens[1])) {
            throw error(source, line.number(),
                    "expected 'output-activation sigmoid'.");
        }
    }

    private static double[] parseBiases(String[] tokens, int expectedCount, String source, int lineNumber) {
        if (tokens.length == 0 || !"bias".equals(tokens[0])) {
            throw error(source, lineNumber, "expected 'bias <values...>'.");
        }

        if (tokens.length != expectedCount + 1) {
            throw error(source, lineNumber,
                    "expected " + expectedCount + " bias values, got " + (tokens.length - 1) + ".");
        }

        double[] biases = new double[expectedCount];

        for (int i = 0; i < expectedCount; i++) {
            biases[i] = parseFiniteDouble(tokens[i + 1], source, lineNumber, "bias");
        }

        return biases;
    }

    private static double parseFiniteDouble(String value, String source, int lineNumber, String description) {

        final double parsed;

        try {
            parsed = Double.parseDouble(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    "RBA FNN: " + source + ":" + lineNumber + ": invalid " + description + " value '" + value + "'.",
                    e);
        }

        if (!Double.isFinite(parsed)) {
            throw new IllegalArgumentException("RBA FNN: " + source + ":" + lineNumber + ": " + description
                    + " must be finite, got '" + value + "'.");
        }

        return parsed;
    }

    private static int parseInt(String value, String source, int lineNumber, String description) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    "RBA FNN: " + source + ":" + lineNumber + ": invalid " + description + " '" + value + "'.", e);
        }
    }

    private static int expectedRows(int layerIndex) {
        return layerIndex < FnnModel.HIDDEN_LAYERS ? FnnModel.HIDDEN_UNITS : FnnModel.OUTPUTS;
    }

    private static int expectedColumns(int layerIndex) {
        if (layerIndex == 0) {
            return FnnModel.INPUTS;
        }

        return FnnModel.HIDDEN_UNITS;
    }

    private static int calculateExpectedParameters() {
        int total = 0;

        for (int i = 0; i < FnnModel.LAYER_COUNT; i++) {
            int rows = expectedRows(i);
            int columns = expectedColumns(i);
            total += rows * columns + rows;
        }

        return total;
    }

    private static String firstToken(String line) {
        int end = 0;

        while (end < line.length() && !Character.isWhitespace(line.charAt(end))) {
            end++;
        }

        return line.substring(0, end);
    }

    private static String[] splitTokens(String line) {
        return line.trim().split("\\s+");
    }

    private record SourceLine(int number, String content) {
    }

    private record ModelIdentity(String name, String sourceSha256) {
        private String displayName() {
            return name + "@" + sourceSha256;
        }
    }

    private static IllegalArgumentException error(String source, int lineNumber, String message) {
        return error(source, lineNumber, null, message);
    }
    private static IllegalArgumentException error(String source, int lineNumber, ModelIdentity identity, String message) {
        String prefix = "RBA FNN: " + source + ":" + lineNumber + ": ";
        
        if (identity != null) {
            prefix += "rejected " + identity.displayName() + ": ";
        }

        return new IllegalArgumentException(prefix + message);
    }
}
