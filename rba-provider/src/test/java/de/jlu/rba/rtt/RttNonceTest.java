package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

class RttNonceTest {

    @Test
    void generatedNonceHasExactly43Characters() {
        String nonce = RttNonce.generate(new SecureRandom());

        assertEquals(43, nonce.length());
    }

    @Test
    void generatedNonceContainsOnlyBase64UrlCharacters() {
        String nonce = RttNonce.generate(new SecureRandom());

        assertTrue(RttNonce.isWellFormed(nonce));
    }

    @Test
    void generatedNoncesAreUnique() {
        SecureRandom random = new SecureRandom();
        Set<String> nonces = new HashSet<>();

        for (int i = 0; i < 10_000; i++) {
            assertTrue(nonces.add(RttNonce.generate(random)));
        }
    }

    @Test
    void rejectsNull() {
        assertFalse(RttNonce.isWellFormed(null));
    }

    @Test
    void rejectsWrongLength() {
        assertFalse(RttNonce.isWellFormed("A".repeat(42)));
        assertFalse(RttNonce.isWellFormed("A".repeat(44)));
    }

    @Test
    void rejectsDots() {
        assertFalse(RttNonce.isWellFormed("A".repeat(42) + "."));
        assertFalse(RttNonce.isWellFormed("x.revoked"));
    }

    @Test
    void rejectsPadding() {
        assertFalse(RttNonce.isWellFormed("A".repeat(42) + "="));
    }

    @Test
    void rejectsNonBase64UrlCharacters() {
        assertFalse(RttNonce.isWellFormed("+".repeat(43)));
        assertFalse(RttNonce.isWellFormed("/".repeat(43)));
    }

    @Test
    void acceptsValidBase64UrlCharacters() {
        assertTrue(RttNonce.isWellFormed("A".repeat(43)));
        assertTrue(RttNonce.isWellFormed("a".repeat(43)));
        assertTrue(RttNonce.isWellFormed("0".repeat(43)));
        assertTrue(RttNonce.isWellFormed("-".repeat(43)));
        assertTrue(RttNonce.isWellFormed("_".repeat(43)));
    }
}