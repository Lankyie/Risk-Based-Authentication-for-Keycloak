package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

class ModelPackageBoundaryTest {

    private static final Path MODEL_CLASSES_DIR = Paths.get("target", "classes", "de", "jlu", "rba", "model");
    private static final byte[] FORBIDDEN_PREFIX = "org/keycloak/".getBytes(StandardCharsets.UTF_8);

    @Test
    void modelPackageMustNotReferenceKeycloakClasses() throws IOException {
        assertTrue(Files.isDirectory(MODEL_CLASSES_DIR),
                "Compiled model classes directory not found: " + MODEL_CLASSES_DIR.toAbsolutePath());

        List<String> violations = new ArrayList<>();
        try (Stream<Path> files = Files.walk(MODEL_CLASSES_DIR)) {
            files.filter(p -> p.toString().endsWith(".class"))
                    .forEach(classFile -> {
                        if (containsForbiddenReference(classFile)) {
                            violations.add(MODEL_CLASSES_DIR.relativize(classFile).toString());
                        }
                    });
        }

        assertTrue(violations.isEmpty(),
                "Classes under de.jlu.rba.model must not depend on org.keycloak.*, but found references in: "
                        + violations);
    }

    private static boolean containsForbiddenReference(Path classFile) {
        try {
            byte[] bytes = Files.readAllBytes(classFile);
            outer: for (int i = 0; i <= bytes.length - FORBIDDEN_PREFIX.length; i++) {
                for (int j = 0; j < FORBIDDEN_PREFIX.length; j++) {
                    if (bytes[i + j] != FORBIDDEN_PREFIX[j]) {
                        continue outer;
                    }
                }
                return true;
            }
            return false;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read class file: " + classFile, e);
        }
    }
}