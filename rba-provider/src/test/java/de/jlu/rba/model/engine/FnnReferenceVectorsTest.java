package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class FnnReferenceVectorsTest {

    private static final String REFERENCE_RESOURCE = "/fnn-reference-vectors.txt";

    private static final String EXPECTED_MODEL_SHA256 = "92ed6e94f780782a5486866d32a997fd8a591f078043931bda04aad4510f2ca4";

    private static final int EXPECTED_VECTOR_COUNT = 20;

    private static final String ROTTER_VECTOR_NAME = "rotter_real_likelihoods_01";

    private static final double EPSILON = 1e-5;

    private static final double BLOCK_SWAP_MAX_SCORE = 1e-20;

    private static final double MIN_BLOCK_SWAP_SCORE_GAP = 0.6;

    private static final FnnModel MODEL = FnnModelLoader.loadDefault();

    private static final List<ReferenceVector> VECTORS = loadReferenceVectors();

    @BeforeAll
    static void verifyReferenceData() {
        assertEquals(
                EXPECTED_MODEL_SHA256,
                MODEL.sourceSha256(),
                "The loaded model does not match the expected model artifact.");

        assertEquals(
                EXPECTED_MODEL_SHA256,
                readReferenceMetadataSha256(),
                "The reference vectors do not declare the expected model artifact.");

        assertEquals(
                EXPECTED_VECTOR_COUNT,
                VECTORS.size(),
                "Unexpected number of reference vectors.");

        Set<String> names = new HashSet<>();

        for (ReferenceVector vector : VECTORS) {
            assertTrue(
                    names.add(vector.name()),
                    "Duplicate reference vector name: " + vector.name());
        }

        assertTrue(
                VECTORS.stream().anyMatch(v -> ROTTER_VECTOR_NAME.equals(v.name())),
                "Missing reference vector: " + ROTTER_VECTOR_NAME);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("referenceVectors")
    void matchesReferenceOutput(
            String name,
            double[] inputs,
            double expectedOutput) {

        assertEquals(
                expectedOutput,
                MODEL.score(inputs),
                EPSILON,
                "Unexpected model output for reference vector: " + name);
    }

    @Test
    void swappingLocalAndGlobalInputBlocksChangesRotterScore() {
        ReferenceVector vector = findVector(ROTTER_VECTOR_NAME);

        double expectedScore = vector.expectedOutput();
        double actualScore = MODEL.score(vector.inputs());

        assertEquals(
                expectedScore,
                actualScore,
                EPSILON,
                "The original Rotter vector must match its reference output.");

        double[] swappedInputs = swapLocalAndGlobalBlocks(vector.inputs());
        double swappedScore = MODEL.score(swappedInputs);

        assertTrue(
                swappedScore < BLOCK_SWAP_MAX_SCORE,
                "Swapping the local and global input blocks should produce a "
                        + "near-zero score, but got " + swappedScore);

        assertTrue(
                actualScore - swappedScore > MIN_BLOCK_SWAP_SCORE_GAP,
                "The swapped and original scores must differ substantially. "
                        + "Original: " + actualScore
                        + ", swapped: " + swappedScore);
    }

    static Stream<Arguments> referenceVectors() {
        return VECTORS.stream()
                .map(vector -> Arguments.of(
                        vector.name(),
                        vector.inputs(),
                        vector.expectedOutput()));
    }

    private static List<ReferenceVector> loadReferenceVectors() {
        InputStream stream = FnnReferenceVectorsTest.class.getResourceAsStream(REFERENCE_RESOURCE);

        if (stream == null) {
            throw new IllegalStateException(
                    "Reference vector resource not found: " + REFERENCE_RESOURCE);
        }

        List<ReferenceVector> vectors = new ArrayList<>();
        Set<String> names = new HashSet<>();
        boolean metadataFound = false;

        try (InputStream input = stream;
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(input, StandardCharsets.UTF_8))) {

            String line;
            int lineNumber = 0;

            while ((line = reader.readLine()) != null) {
                lineNumber++;

                String trimmed = line.trim();

                if (trimmed.isEmpty()) {
                    continue;
                }

                if (trimmed.startsWith("#")) {
                    continue;
                }

                String[] tokens = trimmed.split("\\s+");

                if ("source-sha256".equals(tokens[0])) {
                    if (metadataFound) {
                        throw malformed(
                                lineNumber,
                                "duplicate source-sha256 metadata");
                    }

                    if (tokens.length != 2) {
                        throw malformed(
                                lineNumber,
                                "source-sha256 metadata must have exactly two tokens");
                    }

                    validateSha256(tokens[1], lineNumber);
                    metadataFound = true;
                    continue;
                }

                if (tokens.length != FnnModel.INPUTS + 2) {
                    throw malformed(
                            lineNumber,
                            "expected a name, " + FnnModel.INPUTS
                                    + " inputs and one expected output, but got "
                                    + tokens.length + " tokens");
                }

                String name = tokens[0];

                if (name.isBlank()) {
                    throw malformed(lineNumber, "vector name must not be blank");
                }

                if (!names.add(name)) {
                    throw malformed(
                            lineNumber,
                            "duplicate vector name '" + name + "'");
                }

                double[] inputs = new double[FnnModel.INPUTS];

                for (int i = 0; i < FnnModel.INPUTS; i++) {
                    inputs[i] = parseFiniteDouble(tokens[i + 1], lineNumber, i + 1);
                }

                double expectedOutput = parseFiniteDouble(
                        tokens[FnnModel.INPUTS + 1],
                        lineNumber,
                        FnnModel.INPUTS + 1);

                if (expectedOutput < 0.0 || expectedOutput > 1.0) {
                    throw malformed(
                            lineNumber,
                            "expected output must be between 0 and 1");
                }

                vectors.add(new ReferenceVector(name, inputs, expectedOutput));
            }

        } catch (IOException e) {
            throw new IllegalStateException(
                    "Failed to read reference vectors: " + REFERENCE_RESOURCE,
                    e);
        }

        if (!metadataFound) {
            throw new IllegalStateException(
                    "Missing source-sha256 metadata in " + REFERENCE_RESOURCE);
        }

        return List.copyOf(vectors);
    }

    private static String readReferenceMetadataSha256() {
        InputStream stream = FnnReferenceVectorsTest.class.getResourceAsStream(REFERENCE_RESOURCE);

        if (stream == null) {
            throw new IllegalStateException(
                    "Reference vector resource not found: " + REFERENCE_RESOURCE);
        }

        try (InputStream input = stream;
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(input, StandardCharsets.UTF_8))) {

            String line;
            int lineNumber = 0;

            while ((line = reader.readLine()) != null) {
                lineNumber++;

                String trimmed = line.trim();

                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }

                String[] tokens = trimmed.split("\\s+");

                if ("source-sha256".equals(tokens[0])) {
                    if (tokens.length != 2) {
                        throw malformed(
                                lineNumber,
                                "source-sha256 metadata must have exactly two tokens");
                    }

                    validateSha256(tokens[1], lineNumber);
                    return tokens[1];
                }
            }

        } catch (IOException e) {
            throw new IllegalStateException(
                    "Failed to read reference metadata: " + REFERENCE_RESOURCE,
                    e);
        }

        throw new IllegalStateException(
                "Missing source-sha256 metadata in " + REFERENCE_RESOURCE);
    }

    private static void validateSha256(String value, int lineNumber) {
        if (!value.matches("[0-9a-fA-F]{64}")) {
            throw malformed(
                    lineNumber,
                    "source-sha256 must contain exactly 64 hexadecimal characters");
        }
    }

    private static double parseFiniteDouble(
            String token,
            int lineNumber,
            int tokenIndex) {

        final double value;

        try {
            value = Double.parseDouble(token);
        } catch (NumberFormatException e) {
            throw malformed(
                    lineNumber,
                    "token " + (tokenIndex + 1)
                            + " is not a valid double: '" + token + "'");
        }

        if (!Double.isFinite(value)) {
            throw malformed(
                    lineNumber,
                    "token " + (tokenIndex + 1)
                            + " must be finite: '" + token + "'");
        }

        return value;
    }

    private static double[] swapLocalAndGlobalBlocks(double[] inputs) {
        if (inputs.length != FnnModel.INPUTS) {
            throw new IllegalArgumentException(
                    "Expected " + FnnModel.INPUTS + " inputs, got " + inputs.length);
        }

        double[] swapped = inputs.clone();

        for (int i = 0; i < 7; i++) {
            swapped[i] = inputs[i + 7];
            swapped[i + 7] = inputs[i];
        }

        return swapped;
    }

    private static ReferenceVector findVector(String name) {
        return VECTORS.stream()
                .filter(vector -> name.equals(vector.name()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException(
                        "Reference vector not found: " + name));
    }

    private static IllegalArgumentException malformed(
            int lineNumber,
            String message) {

        return new IllegalArgumentException(
                REFERENCE_RESOURCE + ":" + lineNumber + ": " + message);
    }

    private record ReferenceVector(
            String name,
            double[] inputs,
            double expectedOutput) {
    }
}