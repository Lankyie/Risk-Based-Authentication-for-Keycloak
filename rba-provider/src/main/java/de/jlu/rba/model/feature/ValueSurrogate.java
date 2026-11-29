package de.jlu.rba.model.feature;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

public class ValueSurrogate {
    
    private static final HexFormat HEX = HexFormat.of();

    private ValueSurrogate() {
    }

    public static String of (String value) {
        Objects.requireNonNull(value, "Value must not be null.");

        if (FeatureValues.UNRESOLVED.equals(value)) {
            return FeatureValues.UNRESOLVED;
        }

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HEX.formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in this JVM.", e);
        }
    }
}
