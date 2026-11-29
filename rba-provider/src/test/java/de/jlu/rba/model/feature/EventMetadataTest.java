package de.jlu.rba.model.feature;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EventMetadataTest {

    private static final String RTT_RAW = "42";

    private final Instant now = Instant.now();

    @Test
    void shouldCreateValidEventMetadata() {
        EventMetadata metadata = new EventMetadata("realm-1", "user-42", now, RTT_RAW);

        assertEquals("realm-1", metadata.realmId());
        assertEquals("user-42", metadata.userId());
        assertEquals(now, metadata.timestamp());
        assertEquals(RTT_RAW, metadata.rttRaw());
    }

    @Test
    void shouldThrowExceptionWhenTimestampIsNull() {
        assertThrows(
                NullPointerException.class,
                () -> new EventMetadata(
                        "realm-1",
                        "user-42",
                        null,
                        RTT_RAW));
    }

    @Test
    void shouldThrowExceptionWhenRttRawIsNull() {
        assertThrows(
                NullPointerException.class,
                () -> new EventMetadata(
                        "realm-1",
                        "user-42",
                        now,
                        null));
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "   ", "\t\n" })
    void shouldThrowExceptionWhenRealmIdIsBlank(
            String invalidRealmId) {
        assertThrows(
                IllegalArgumentException.class,
                () -> new EventMetadata(
                        invalidRealmId,
                        "user-42",
                        now,
                        RTT_RAW));
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "   ", "\t\n" })
    void shouldThrowExceptionWhenUserIdIsBlank(
            String invalidUserId) {
        assertThrows(
                IllegalArgumentException.class,
                () -> new EventMetadata(
                        "realm-1",
                        invalidUserId,
                        now,
                        RTT_RAW));
    }

    @Test
    void shouldThrowExceptionWhenIdentifierIsNull() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new EventMetadata(
                        null,
                        "user-42",
                        now,
                        RTT_RAW));

        assertThrows(
                IllegalArgumentException.class,
                () -> new EventMetadata(
                        "realm-1",
                        null,
                        now,
                        RTT_RAW));
    }

    @Test
    void shouldAcceptUnresolvedRtt() {
        EventMetadata metadata = new EventMetadata(
                "realm-1",
                "user-42",
                now,
                FeatureValues.UNRESOLVED);

        assertEquals(
                FeatureValues.UNRESOLVED,
                metadata.rttRaw());
    }

}