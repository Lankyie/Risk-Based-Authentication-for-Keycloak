package de.jlu.rba.model.feature;

import java.time.Instant;
import java.util.Objects;

public record EventMetadata (String realmId, String userId, Instant timestamp, String rttRaw) {
    public EventMetadata {
        validateIdentifier(realmId, "realmId");
        validateIdentifier(userId, "userId");        
        Objects.requireNonNull(timestamp, "timestamp can not be null");
        Objects.requireNonNull(rttRaw, "rttRaw must not be null");
    }

    private static void validateIdentifier(String value, String paramName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(paramName + " can not be null or a blank String value.");
        }
    }
}