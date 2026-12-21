package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.junit.jupiter.api.Test;

class RttScriptContractTest {

    private static final String SCRIPT_PATH = "theme-resources/resources/js/rba-rtt.js";

    @Test
    void scriptContainsExactProtocolNamesFromRttConstants() throws IOException {
        String js;
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(SCRIPT_PATH)) {
            assertNotNull(in, "Script not found on the classpath: " + SCRIPT_PATH);
            js = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }

        Map<String, String> protocolConstants = Map.of(
                "RttConstants.FINAL_HEADER", RttConstants.FINAL_HEADER,
                "RttConstants.NONCE_FIELD_NAME", RttConstants.NONCE_FIELD_NAME);

        for (Map.Entry<String, String> entry : protocolConstants.entrySet()) {
            String constantName = entry.getKey();
            String expectedLiteral = "'" + entry.getValue() + "'";

            assertTrue(
                    js.contains(expectedLiteral),
                    () -> "Protocol name is missing or differs in %s for %s (expected literal: %s)"
                            .formatted(SCRIPT_PATH, constantName, expectedLiteral));
        }
    }
}