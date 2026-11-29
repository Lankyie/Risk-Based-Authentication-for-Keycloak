package de.jlu.rba.model.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FnnModelLoaderTest {

        private static final String SOURCE = "test-model.txt";
        private static final String SHA256 = "a".repeat(64);
        private static final int EXPECTED_PARAMETERS = 10_273;
        private static final int HEADER_LINES = 8;
        private static final String EXPECTED_TOPOLOGY = "16 -> 5x48 -> 1";

        private static final String EXPECTED_MODEL_NAME = "fnn-rba-rotter-2025";

        private static final String EXPECTED_SOURCE_SHA256 = "92ed6e94f780782a5486866d32a997fd8a591f078043931bda04aad4510f2ca4";

        private static final String[] EXPECTED_INPUT_ORDER = {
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

        private static final String INPUT_ORDER = String.join(" ",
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
                        "prior:p_user_given_attack");

        @TempDir
        Path tempDir;

        @Test
        void parsesValidModel() throws IOException {
                FnnModel model = parse(validModel());

                assertNotNull(model);
                assertEquals("test-model", model.name());
                assertEquals(SHA256, model.sourceSha256());
                assertEquals(INPUT_ORDER, model.inputOrder());
        }

        @Test
        void acceptsHeadersInDifferentOrder() throws IOException {
                List<String> lines = new ArrayList<>(validModel().lines().toList());
                List<String> headers = new ArrayList<>(lines.subList(0, HEADER_LINES));

                Collections.reverse(headers);
                lines.subList(0, HEADER_LINES).clear();
                lines.addAll(0, headers);

                FnnModel model = parse(String.join("\n", lines));

                assertEquals("test-model", model.name());
                assertEquals(SHA256, model.sourceSha256());
                assertEquals(INPUT_ORDER, model.inputOrder());
        }

        @Test
        void rejectsMissingRequiredHeadersAndListsThemDeterministically() {
                String input = validModel()
                                .lines()
                                .filter(line -> !line.startsWith("name "))
                                .filter(line -> !line.startsWith("inputs "))
                                .reduce((left, right) -> left + "\n" + right)
                                .orElseThrow();

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> parse(input));

                assertTrue(exception.getMessage().contains(
                                "missing required header keys: name, inputs"));
                assertTrue(exception.getMessage().contains(SOURCE));
        }

        @Test
        void rejectsUnknownHeaderWithSourceAndLine() {
                String input = validModel().replace(
                                "name test-model",
                                "unknown-header value\nname test-model");

                assertErrorAtLine(input, 1, "unknown header key 'unknown-header'");
        }

        @Test
        void rejectsDuplicateHeaderWithSourceAndLine() {
                String input = validModel().replace(
                                "source-sha256 " + SHA256,
                                "name duplicate\nsource-sha256 " + SHA256);

                assertErrorAtLine(input, 2, "duplicate header key 'name'");
        }

        @Test
        void rejectsHeaderWithTooManyValues() {
                String input = validModel().replace(
                                "name test-model",
                                "name test-model unexpected");

                assertErrorAtLine(
                                input,
                                1,
                                "header 'name' must contain exactly one value");
        }

        @Test
        void acceptsSyntacticallyValidSha256WithoutCheckingContentHash() throws IOException {
                String differentHash = "b".repeat(64);
                String input = validModel().replace(
                                "source-sha256 " + SHA256,
                                "source-sha256 " + differentHash);

                FnnModel model = parse(input);

                assertEquals(differentHash, model.sourceSha256());
        }

        @Test
        void rejectsMalformedSha256() {
                String input = validModel().replace(
                                "source-sha256 " + SHA256,
                                "source-sha256 invalid");

                assertErrorAtLine(
                                input,
                                2,
                                "header 'source-sha256' must contain exactly 64 hexadecimal characters");
        }

        @Test
        void rejectsNonHexadecimalSha256() {
                String invalidHash = "g" + "a".repeat(63);
                String input = validModel().replace(
                                "source-sha256 " + SHA256,
                                "source-sha256 " + invalidHash);

                assertErrorAtLine(
                                input,
                                2,
                                "header 'source-sha256' must contain exactly 64 hexadecimal characters");
        }

        @Test
        void rejectsWrongDeclaredInputCountWithExpectedTopology() {
                String input = validModel().replace("inputs 16", "inputs 15");

                assertErrorAtLine(
                                input,
                                3,
                                "model topology mismatch: expected " + EXPECTED_TOPOLOGY
                                                + ", but the model declares 15 inputs");
        }

        @Test
        void rejectsNonNumericInputCount() {
                String input = validModel().replace("inputs 16", "inputs sixteen");

                assertErrorAtLine(input, 3, "invalid inputs 'sixteen'");
        }

        @Test
        void rejectsWrongDeclaredLayerCountWithExpectedTopology() {
                String input = validModel().replace("layers 6", "layers 5");

                assertErrorAtLine(
                                input,
                                8,
                                "model topology mismatch: expected " + EXPECTED_TOPOLOGY
                                                + ", but the model declares 5 layers");
        }

        @Test
        void rejectsNonNumericLayerCount() {
                String input = validModel().replace("layers 6", "layers six");

                assertErrorAtLine(input, 8, "invalid layers 'six'");
        }

        @Test
        void rejectsWrongDeclaredParameterCountWithExpectedTopology() {
                String input = validModel().replace(
                                "parameters " + EXPECTED_PARAMETERS,
                                "parameters 10272");

                assertErrorAtLine(
                                input,
                                4,
                                "model topology mismatch: expected " + EXPECTED_TOPOLOGY
                                                + ", but the model declares 10272 parameters");
        }

        @Test
        void rejectsNonNumericParameterCount() {
                String input = validModel().replace(
                                "parameters " + EXPECTED_PARAMETERS,
                                "parameters many");

                assertErrorAtLine(input, 4, "invalid parameters 'many'");
        }

        @Test
        void rejectsUnsupportedHiddenActivation() {
                String input = validModel().replace(
                                "hidden-activation leaky-relu 0.3",
                                "hidden-activation relu 0.3");

                assertErrorAtLine(
                                input,
                                5,
                                "expected 'hidden-activation leaky-relu <slope>'");
        }

        @Test
        void rejectsHiddenActivationWithMissingSlope() {
                String input = validModel().replace(
                                "hidden-activation leaky-relu 0.3",
                                "hidden-activation leaky-relu");

                assertErrorAtLine(
                                input,
                                5,
                                "expected 'hidden-activation leaky-relu <slope>'");
        }

        @Test
        void rejectsNegativeHiddenActivationSlope() {
                String input = validModel().replace(
                                "hidden-activation leaky-relu 0.3",
                                "hidden-activation leaky-relu -0.1");

                assertErrorAtLine(
                                input,
                                5,
                                "hidden activation slope must not be negative");
        }

        @Test
        void acceptsZeroHiddenActivationSlope() throws IOException {
                String input = validModel().replace(
                                "hidden-activation leaky-relu 0.3",
                                "hidden-activation leaky-relu 0.0");

                assertNotNull(parse(input));
        }

        @Test
        void rejectsNonFiniteHiddenActivationSlope() {
                String input = validModel().replace(
                                "hidden-activation leaky-relu 0.3",
                                "hidden-activation leaky-relu NaN");

                assertErrorAtLine(
                                input,
                                5,
                                "hidden activation slope must be finite");
        }

        @Test
        void rejectsPositiveInfiniteHiddenActivationSlope() {
                String input = validModel().replace(
                                "hidden-activation leaky-relu 0.3",
                                "hidden-activation leaky-relu Infinity");

                assertErrorAtLine(
                                input,
                                5,
                                "hidden activation slope must be finite");
        }

        @Test
        void rejectsUnsupportedOutputActivation() {
                String input = validModel().replace(
                                "output-activation sigmoid",
                                "output-activation softmax");

                assertErrorAtLine(
                                input,
                                6,
                                "expected 'output-activation sigmoid'");
        }

        @Test
        void rejectsOutputActivationWithAdditionalValues() {
                String input = validModel().replace(
                                "output-activation sigmoid",
                                "output-activation sigmoid extra");

                assertErrorAtLine(
                                input,
                                6,
                                "expected 'output-activation sigmoid'");
        }

        @Test
        void rejectsWrongLayerIndex() {
                String input = validModel().replaceFirst(
                                "(?m)^layer 0 48 16$",
                                "layer 1 48 16");

                assertErrorAtLine(input, 9, "expected layer index 0, got 1");
        }

        @Test
        void rejectsNonNumericLayerIndex() {
                String input = validModel().replaceFirst(
                                "(?m)^layer 0 48 16$",
                                "layer zero 48 16");

                assertErrorAtLine(input, 9, "invalid layer index 'zero'");
        }

        @Test
        void rejectsMalformedLayerHeaderWithTooFewTokens() {
                String input = validModel().replaceFirst(
                                "(?m)^layer 0 48 16$",
                                "layer 0 48");

                assertErrorAtLine(
                                input,
                                9,
                                "expected 'layer <index> <rows> <columns>'");
        }

        @Test
        void rejectsMalformedLayerHeaderWithTooManyTokens() {
                String input = validModel().replaceFirst(
                                "(?m)^layer 0 48 16$",
                                "layer 0 48 16 extra");

                assertErrorAtLine(
                                input,
                                9,
                                "expected 'layer <index> <rows> <columns>'");
        }

        @Test
        void rejectsWrongLayerDimensionsWithExpectedTopology() {
                String input = validModel().replaceFirst(
                                "(?m)^layer 0 48 16$",
                                "layer 0 48 15");

                assertErrorAtLine(
                                input,
                                9,
                                "model topology mismatch: expected " + EXPECTED_TOPOLOGY
                                                + ", but layer 0 must be 48x16, got 48x15");
        }

        @Test
        void rejectsWrongLayerRowCountWithExpectedTopology() {
                String input = validModel().replaceFirst(
                                "(?m)^layer 0 48 16$",
                                "layer 0 47 16");

                assertErrorAtLine(
                                input,
                                9,
                                "model topology mismatch: expected " + EXPECTED_TOPOLOGY
                                                + ", but layer 0 must be 48x16, got 47x16");
        }

        @Test
        void rejectsWeightRowWithTooFewValues() {
                String input = replaceLine(validModel(), 10, "0.0");

                assertErrorAtLine(
                                input,
                                10,
                                "layer 0 weight row 0 must contain 16 values, got 1");
        }

        @Test
        void rejectsWeightRowWithTooManyValues() {
                String input = replaceLine(
                                validModel(),
                                10,
                                "0.0 ".repeat(17).trim());

                assertErrorAtLine(
                                input,
                                10,
                                "layer 0 weight row 0 must contain 16 values, got 17");
        }

        @Test
        void rejectsInvalidNumericWeightAndPreservesCause() {
                String input = replaceLine(
                                validModel(),
                                10,
                                "not-a-number " + "0.0 ".repeat(15).trim());

                IllegalArgumentException exception = assertErrorAtLine(
                                input,
                                10,
                                "invalid weight value 'not-a-number'");

                assertNotNull(exception.getCause());
                assertTrue(exception.getCause() instanceof NumberFormatException);
        }

        @Test
        void rejectsNaNWeight() {
                String input = replaceLine(
                                validModel(),
                                10,
                                "NaN " + "0.0 ".repeat(15).trim());

                assertErrorAtLine(
                                input,
                                10,
                                "weight must be finite, got 'NaN'");
        }

        @Test
        void rejectsPositiveInfinityWeight() {
                String input = replaceLine(
                                validModel(),
                                10,
                                "Infinity " + "0.0 ".repeat(15).trim());

                assertErrorAtLine(
                                input,
                                10,
                                "weight must be finite, got 'Infinity'");
        }

        @Test
        void rejectsNegativeInfinityWeight() {
                String input = replaceLine(
                                validModel(),
                                10,
                                "-Infinity " + "0.0 ".repeat(15).trim());

                assertErrorAtLine(
                                input,
                                10,
                                "weight must be finite, got '-Infinity'");
        }

        @Test
        void rejectsBiasWithoutValues() {
                String input = replaceLine(validModel(), 58, "bias");

                assertErrorAtLine(
                                input,
                                58,
                                "expected 48 bias values, got 0");
        }

        @Test
        void rejectsBiasWithTooFewValues() {
                String input = replaceLine(validModel(), 58, "bias 0.0");

                assertErrorAtLine(
                                input,
                                58,
                                "expected 48 bias values, got 1");
        }

        @Test
        void rejectsBiasWithTooManyValues() {
                String input = replaceLine(
                                validModel(),
                                58,
                                "bias " + "0.0 ".repeat(49).trim());

                assertErrorAtLine(
                                input,
                                58,
                                "expected 48 bias values, got 49");
        }

        @Test
        void rejectsNonFiniteBias() {
                String input = replaceLine(
                                validModel(),
                                58,
                                "bias NaN " + "0.0 ".repeat(47).trim());

                assertErrorAtLine(
                                input,
                                58,
                                "bias must be finite, got 'NaN'");
        }

        @Test
        void rejectsInvalidNumericBiasAndPreservesCause() {
                String input = replaceLine(
                                validModel(),
                                58,
                                "bias invalid " + "0.0 ".repeat(47).trim());

                IllegalArgumentException exception = assertErrorAtLine(
                                input,
                                58,
                                "invalid bias value 'invalid'");

                assertNotNull(exception.getCause());
                assertTrue(exception.getCause() instanceof NumberFormatException);
        }

        @Test
        void rejectsMalformedBiasHeader() {
                String input = replaceLine(
                                validModel(),
                                58,
                                "weights " + "0.0 ".repeat(48).trim());

                assertErrorAtLine(
                                input,
                                58,
                                "expected 'bias <values...>'");
        }

        @Test
        void rejectsMissingWeightRowAndReportsFirstMissingLine() {
                String input = validModel()
                                .lines()
                                .limit(20)
                                .reduce((left, right) -> left + "\n" + right)
                                .orElseThrow();

                int expectedLine = input.lines().toList().size() + 1;

                assertErrorAtLine(input, expectedLine, "missing weight row");
        }

        @Test
        void rejectsMissingFinalLayerAndReportsFirstMissingLine() {
                List<String> lines = new ArrayList<>(validModel().lines().toList());

                int finalLayerStart = -1;

                for (int i = 0; i < lines.size(); i++) {
                        if (lines.get(i).startsWith("layer " + (FnnModel.LAYER_COUNT - 1) + " ")) {
                                finalLayerStart = i;
                                break;
                        }
                }

                assertTrue(finalLayerStart >= 0, "Fixture must contain the final layer.");

                lines.subList(finalLayerStart, lines.size()).clear();

                String input = String.join("\n", lines);
                int expectedLine = lines.size() + 1;

                assertErrorAtLine(
                                input,
                                expectedLine,
                                "missing layer " + (FnnModel.LAYER_COUNT - 1) + ".");
        }

        @Test
        void rejectsMissingFirstLayerHeader() {
                List<String> lines = new ArrayList<>(validModel().lines().toList());
                lines.remove(8);

                assertErrorAtLine(
                                String.join("\n", lines),
                                9,
                                "unknown header key '0.0'");
        }

        @Test
        void rejectsMissingBiasLineAndReportsFirstMissingLine() {
                List<String> lines = new ArrayList<>(validModel().lines().toList());

                int firstBias = -1;

                for (int i = 0; i < lines.size(); i++) {
                        if (lines.get(i).startsWith("bias ")) {
                                firstBias = i;
                                break;
                        }
                }

                assertTrue(firstBias >= 0, "Fixture must contain a bias line.");

                lines.subList(firstBias, lines.size()).clear();

                String input = String.join("\n", lines);
                int expectedLine = lines.size() + 1;

                assertErrorAtLine(
                                input,
                                expectedLine,
                                "missing bias line for layer 0.");
        }

        @Test
        void rejectsUnexpectedContentAfterFinalLayer() {
                String input = validModel() + "\nunexpected trailing content";

                assertErrorAtLine(
                                input,
                                validModel().lines().toList().size() + 1,
                                "unexpected content after final layer");
        }

        @Test
        void ignoresBlankLinesAndComments() throws IOException {
                String input = "# model file\n\n" + validModel()
                                .replace(
                                                "name test-model",
                                                "# header comment\n\nname test-model");

                FnnModel model = parse(input);

                assertEquals("test-model", model.name());
                assertEquals(SHA256, model.sourceSha256());
        }

        @Test
        void acceptsDifferentWhitespaceBetweenTokens() throws IOException {
                String input = validModel().replace(
                                "name test-model",
                                "name\t\t test-model");

                FnnModel model = parse(input);

                assertEquals("test-model", model.name());
        }

        @Test
        void rejectsFilesExceedingPhysicalLineLimit() {
                StringBuilder content = new StringBuilder();

                for (int i = 0; i < 2611; i++) {
                        content.append("# comment").append('\n');
                }

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> parse(content.toString()));

                assertEquals(
                                "RBA FNN: test-model.txt:2611: file exceeds maximum of 2610 lines.",
                                exception.getMessage());
        }

        @Test
        void rejectsNullReader() {
                NullPointerException exception = assertThrows(
                                NullPointerException.class,
                                () -> FnnModelLoader.parse(null, SOURCE));

                assertEquals(
                                "RBA FNN: reader must not be null.",
                                exception.getMessage());
        }

        @Test
        void rejectsNullSource() {
                NullPointerException exception = assertThrows(
                                NullPointerException.class,
                                () -> FnnModelLoader.parse(
                                                new BufferedReader(new StringReader(validModel())),
                                                null));

                assertEquals(
                                "RBA FNN: source must not be null.",
                                exception.getMessage());
        }

        @Test
        void loadRejectsNullPath() {
                NullPointerException exception = assertThrows(
                                NullPointerException.class,
                                () -> FnnModelLoader.load(null));

                assertEquals(
                                "Model path must not be null.",
                                exception.getMessage());
        }

        @Test
        void loadRejectsMissingOverrideFile() {
                Path path = tempDir.resolve("missing-model.txt");

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FnnModelLoader.load(path));

                assertTrue(exception.getMessage().contains(path.toString()));
                assertNotNull(exception.getCause());
        }

        @Test
        void loadReadsOverrideFileAsUtf8() throws IOException {
                Path path = tempDir.resolve("model.txt");
                Files.writeString(path, validModel(), StandardCharsets.UTF_8);

                FnnModel model = FnnModelLoader.load(path);

                assertEquals("test-model", model.name());
                assertEquals(SHA256, model.sourceSha256());
                assertEquals(INPUT_ORDER, model.inputOrder());
        }

        @Test
        void loadRejectsSemanticallyInvalidInputOrder() throws IOException {
                String differentOrder = INPUT_ORDER.replace(
                                "local:ip_address local:ip_asn",
                                "local:ip_asn local:ip_address");

                String input = validModel().replace(INPUT_ORDER, differentOrder);
                Path path = tempDir.resolve("invalid-order.txt");

                Files.writeString(path, input, StandardCharsets.UTF_8);

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FnnModelLoader.load(path));

                assertTrue(exception.getMessage().contains("incompatible model input definition"));
                assertTrue(exception.getMessage().contains(EXPECTED_TOPOLOGY));
        }

        @Test
        void parserDoesNotEnforceSemanticInputOrder() throws IOException {
                String differentOrder = INPUT_ORDER.replace(
                                "local:ip_address local:ip_asn",
                                "local:ip_asn local:ip_address");

                String input = validModel().replace(INPUT_ORDER, differentOrder);

                FnnModel model = parse(input);

                assertEquals(differentOrder, model.inputOrder());

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FnnInputs.requireMatches(model));

                assertTrue(exception.getMessage().contains("incompatible model input definition"));
                assertTrue(exception.getMessage().contains(EXPECTED_TOPOLOGY));
        }

        @Test
        void acceptsAlternativeSyntacticallyValidInputOrder() throws IOException {
                String differentOrder = INPUT_ORDER.replace(
                                "local:ip_address local:ip_asn",
                                "local:ip_asn local:ip_address");

                String input = validModel().replace(INPUT_ORDER, differentOrder);

                FnnModel model = parse(input);

                assertEquals(differentOrder, model.inputOrder());
        }

        @Test
        void loadsBundledModelAndVerifiesItsIdentityAndInputOrder() {
                FnnModel model = FnnModelLoader.loadDefault();

                assertEquals(EXPECTED_MODEL_NAME, model.name());
                assertEquals(EXPECTED_SOURCE_SHA256, model.sourceSha256());
                assertEquals(
                                String.join(" ", EXPECTED_INPUT_ORDER),
                                model.inputOrder());
        }

        @Test
        void missingFileDoesNotInventModelIdentity() {
                Path path = tempDir.resolve("missing-model.txt");

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> FnnModelLoader.load(path));

                assertTrue(exception.getMessage().contains(path.toString()));
                assertTrue(exception.getMessage().contains("failed to read model file"));
                assertFalse(exception.getMessage().contains("rejected "));
        }

        @Test
        void topologyErrorIncludesModelIdentity() {
                String content = validModel().replaceFirst(
                                "(?m)^inputs\\s+\\d+\\s*$",
                                "inputs 15");

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> parse(content));

                assertTrue(
                                exception.getMessage().contains("rejected test-model@" + SHA256),
                                () -> "Model identity missing from error: " + exception.getMessage());

                assertTrue(
                                exception.getMessage().contains(SOURCE + ":"),
                                () -> "Source missing from error: " + exception.getMessage());

                assertTrue(
                                exception.getMessage().contains("model topology mismatch"),
                                () -> "Topology error missing: " + exception.getMessage());
        }

        private static FnnModel parse(String input) throws IOException {
                try (BufferedReader reader = new BufferedReader(new StringReader(input))) {
                        return FnnModelLoader.parse(reader, SOURCE);
                }
        }

        private static IllegalArgumentException assertErrorAtLine(
                        String input,
                        int expectedLine,
                        String expectedMessage) {

                IllegalArgumentException exception = assertThrows(
                                IllegalArgumentException.class,
                                () -> parse(input));

                assertTrue(
                                exception.getMessage().contains(expectedMessage),
                                () -> "Expected message containing '" + expectedMessage
                                                + "' but got: " + exception.getMessage());

                assertTrue(
                                exception.getMessage().contains(SOURCE + ":" + expectedLine + ":"),
                                () -> "Expected source and line '" + SOURCE + ":" + expectedLine
                                                + ":' but got: " + exception.getMessage());

                return exception;
        }

        private static String replaceLine(
                        String input,
                        int lineNumber,
                        String replacement) {

                List<String> lines = new ArrayList<>(input.lines().toList());

                if (lineNumber < 1 || lineNumber > lines.size()) {
                        throw new IllegalArgumentException(
                                        "Invalid test line number: " + lineNumber);
                }

                lines.set(lineNumber - 1, replacement);

                return String.join("\n", lines);
        }

        private static String validModel() {
                List<String> lines = new ArrayList<>();

                lines.add("name test-model");
                lines.add("source-sha256 " + SHA256);
                lines.add("inputs 16");
                lines.add("parameters " + EXPECTED_PARAMETERS);
                lines.add("hidden-activation leaky-relu 0.3");
                lines.add("output-activation sigmoid");
                lines.add("input-order " + INPUT_ORDER);
                lines.add("layers " + FnnModel.LAYER_COUNT);

                for (int layer = 0; layer < FnnModel.LAYER_COUNT; layer++) {
                        int rows = layer < FnnModel.HIDDEN_LAYERS
                                        ? FnnModel.HIDDEN_UNITS
                                        : FnnModel.OUTPUTS;

                        int columns = layer == 0
                                        ? FnnModel.INPUTS
                                        : FnnModel.HIDDEN_UNITS;

                        lines.add("layer " + layer + " " + rows + " " + columns);

                        String weightRow = String.join(
                                        " ",
                                        Collections.nCopies(columns, "0.0"));

                        for (int row = 0; row < rows; row++) {
                                lines.add(weightRow);
                        }

                        String biasValues = String.join(
                                        " ",
                                        Collections.nCopies(rows, "0.0"));

                        lines.add("bias " + biasValues);
                }

                return String.join("\n", lines);
        }
}