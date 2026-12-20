package de.jlu.rba;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RbaVersionTest {

    @Test
    void currentReadsFilteredResourceFromClasspath() {
        String version = RbaVersion.current();

        assertFalse(version.isBlank());
        assertNotEquals(RbaVersion.FALLBACK_VERSION, version);
        assertFalse(version.contains("${"));
    }

    @Test
    void nullStreamFallsBackToUnknown() {
        assertEquals(RbaVersion.FALLBACK_VERSION, RbaVersion.loadVersionFrom(null));
    }

    @Test
    void ioExceptionStreamFallsBackToUnknown() {
        InputStream failingStream = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("boom");
            }
        };

        assertEquals(RbaVersion.FALLBACK_VERSION, RbaVersion.loadVersionFrom(failingStream));
    }

    @ParameterizedTest
    @ValueSource(strings = { "other=value\n", "version=\n", "version=   \n" })
    void missingOrBlankVersionPropertyFallsBackToUnknown(String content) {
        InputStream input = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));

        assertEquals(RbaVersion.FALLBACK_VERSION, RbaVersion.loadVersionFrom(input));
    }
}