package de.jlu.rba.model.feature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

class ValueSurrogateTest {

    @Test
    void producesSixtyFourLowercaseHexCharacters() {
        String hash = ValueSurrogate.of("ua-1");

        assertEquals(64, hash.length());
        assertTrue(hash.matches("[0-9a-f]{64}"), "not lowercase hex: " + hash);
    }

    @Test
    void matchesReferenceSha256() throws Exception {
        String input = "Mozilla/5.0 (X11; Linux x86_64) Firefox/124.0";
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        String expected = HexFormat.of()
                .formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));

        assertEquals(expected, ValueSurrogate.of(input));
    }

    @Test
    void isDeterministicAcrossCalls() {
        assertEquals(ValueSurrogate.of("ua-1"), ValueSurrogate.of("ua-1"));
        assertEquals(ValueSurrogate.of(""), ValueSurrogate.of(""));
    }

    @Test
    void differentInputsProduceDifferentHashes() {
        assertNotEquals(ValueSurrogate.of("a"), ValueSurrogate.of("b"));
        assertNotEquals(ValueSurrogate.of("ua-1"), ValueSurrogate.of("ua-2"));
    }

    @Test
    void isCaseSensitive() {
        assertNotEquals(ValueSurrogate.of("Mozilla"), ValueSurrogate.of("mozilla"));
    }

    @Test
    void doesNotIgnoreWhitespace() {
        assertNotEquals(ValueSurrogate.of("ua-1"), ValueSurrogate.of(" ua-1"));
        assertNotEquals(ValueSurrogate.of("ua-1"), ValueSurrogate.of("ua-1 "));
    }

    @Test
    void separatesValuesDifferingOnlyAtTheEndOfLongStrings() {
        String prefix = "x".repeat(5_000);
        assertNotEquals(ValueSurrogate.of(prefix + "A"), ValueSurrogate.of(prefix + "B"));
    }

    @Test
    void handlesNonAsciiAndControlCharacters() {
        String nasty = "äöü \u0000 \n 日本語 \uD83D\uDE00";
        String hash = ValueSurrogate.of(nasty);

        assertEquals(64, hash.length());
        assertEquals(hash, ValueSurrogate.of(nasty));
    }

    @Test
    void usesUtf8NotPlatformEncoding() throws Exception {
        String input = "Müller";
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        String utf8 = HexFormat.of()
                .formatHex(digest.digest(input.getBytes(StandardCharsets.UTF_8)));
        String latin1 = HexFormat.of()
                .formatHex(digest.digest(input.getBytes(StandardCharsets.ISO_8859_1)));

        assertEquals(utf8, ValueSurrogate.of(input));
        assertNotEquals(latin1, ValueSurrogate.of(input));
    }

    @Test
    void passesSentinelThroughUnchanged() {
        assertEquals(FeatureValues.UNRESOLVED, ValueSurrogate.of(FeatureValues.UNRESOLVED));
    }

    @Test
    void sentinelIsNotHashedSoRebuildFiltersStillMatch() {
        assertNotEquals(64, ValueSurrogate.of(FeatureValues.UNRESOLVED).length());
    }

    @Test
    void hashesValuesThatMerelyResembleTheSentinel() {
        assertEquals(64, ValueSurrogate.of("__unresolved").length());
        assertEquals(64, ValueSurrogate.of("__unresolved__x").length());
        assertEquals(64, ValueSurrogate.of("__UNRESOLVED__").length());
    }

    @Test
    void hashesEmptyString() {
        assertEquals(64, ValueSurrogate.of("").length());
    }

    @Test
    void rejectsNull() {
        assertThrows(NullPointerException.class, () -> ValueSurrogate.of(null));
    }
}