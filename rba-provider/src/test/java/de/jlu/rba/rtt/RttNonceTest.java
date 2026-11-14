package de.jlu.rba.rtt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

class RttNonceTest {

    private static final String VALID_NONCE_1 =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq";

    private static final String VALID_NONCE_2 =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

    private static final String VALID_NONCE_3 =
            "0123456789_-ABCDEFGHIJKLMNOPQRSTUVWXYZabcde";

    @Test
    void generateReturnsNonNullNonce() {
        assertNotNull(RttNonce.generate(new SecureRandom()));
    }

    @Test
    void generateReturnsExactly43Characters() {
        assertEquals(43, RttNonce.generate(new SecureRandom()).length());
    }

    @Test
    void generateUsesOnlyAllowedCharacters() {
        String nonce = RttNonce.generate(new SecureRandom());

        assertTrue(nonce.matches("[A-Za-z0-9_-]{43}"));
    }

    @Test
    void generateProducesUniqueNonces() {
        SecureRandom random = new SecureRandom();
        Set<String> nonces = new HashSet<>();

        for (int i = 0; i < 10_000; i++) {
            nonces.add(RttNonce.generate(random));
        }

        assertEquals(10_000, nonces.size());
    }

    @Test
    void acceptsValidNonce() {
        assertTrue(RttNonce.isWellFormed(VALID_NONCE_1));
        assertTrue(RttNonce.isWellFormed(VALID_NONCE_2));
        assertTrue(RttNonce.isWellFormed(VALID_NONCE_3));
    }

    @Test
    void acceptsEveryAllowedCharacter() {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                + "abcdefghijklmnopqrstuvwxyz"
                + "0123456789_-";

        for (char character : alphabet.toCharArray()) {
            assertTrue(
                    RttNonce.isWellFormed(String.valueOf(character).repeat(43)),
                    () -> "Rejected allowed character: " + character);
        }
    }

    @Test
    void rejectsNull() {
        assertFalse(RttNonce.isWellFormed(null));
    }

    @Test
    void rejectsIncorrectLengths() {
        assertFalse(RttNonce.isWellFormed(""));
        assertFalse(RttNonce.isWellFormed("A".repeat(42)));
        assertFalse(RttNonce.isWellFormed("A".repeat(44)));
    }

    @Test
    void rejectsInvalidCharacters() {
        assertFalse(RttNonce.isWellFormed(VALID_NONCE_1.substring(0, 42) + "="));
        assertFalse(RttNonce.isWellFormed(VALID_NONCE_1.substring(0, 42) + "."));
        assertFalse(RttNonce.isWellFormed(VALID_NONCE_1.substring(0, 42) + "+"));
        assertFalse(RttNonce.isWellFormed(VALID_NONCE_1.substring(0, 42) + "/"));
        assertFalse(RttNonce.isWellFormed(VALID_NONCE_1.substring(0, 42) + " "));
        assertFalse(RttNonce.isWellFormed(VALID_NONCE_1.substring(0, 42) + "ä"));
    }
}