package de.jlu.rba.rtt;

import java.security.SecureRandom;
import java.util.Base64;

public final class RttNonce {
    
    private static final int RANDOM_BYTES = 32;
    private static final int NONCE_LENGTH = 43;

    private RttNonce() {
    }

    public static String generate(SecureRandom random) {
        byte[] bytes = new byte[RANDOM_BYTES];
        random.nextBytes(bytes);

        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static boolean isWellFormed(String value) {
        if (value == null || value.length() != NONCE_LENGTH) {
            return false;
        }

        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);

            boolean valid = (c >= 'A' && c<= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-' || c == '_';

            if (!valid) {
                return false;
            }
        }

        return true;
    }
}
