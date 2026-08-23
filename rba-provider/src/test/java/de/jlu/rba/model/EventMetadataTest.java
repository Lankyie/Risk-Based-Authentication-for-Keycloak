package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EventMetadataTest {

    private final Instant now = Instant.now();

    @Test
    void shouldCreateValidEventMetadata() {
        EventMetadata metadata = new EventMetadata("realm-1", "user-42", now);

        assertEquals("realm-1", metadata.realmId());
        assertEquals("user-42", metadata.userId());
        assertEquals(now, metadata.timestamp());
    }

    @Test
    void shouldThrowExceptionWhenTimestampIsNull() {
        assertThrows(NullPointerException.class, () -> new EventMetadata("realm-1", "user-42", null));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "\t\n"})
    void shouldThrowExceptionWhenRealmIdIsBlank(String invalidRealmId) {
        assertThrows(IllegalArgumentException.class, () -> 
            new EventMetadata(invalidRealmId, "user-42", now)
        );
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "\t\n"})
    void shouldThrowExceptionWhenUserIdIsBlank(String invalidUserId) {
        assertThrows(IllegalArgumentException.class, () -> 
            new EventMetadata("realm-1", invalidUserId, now)
        );
    }

    @Test
    void shouldThrowExceptionWhenIdentifierIsNull() {
        assertThrows(IllegalArgumentException.class, () -> new EventMetadata(null, "user-42", now));
        assertThrows(IllegalArgumentException.class, () -> new EventMetadata("realm-1", null, now));
    }
}