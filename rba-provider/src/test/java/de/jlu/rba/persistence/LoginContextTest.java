package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;

class LoginContextTest {

    @Test
    void shouldRoundTripAllValues() {
        LoginContext original = LoginContextFixtures.builder(
                "realm-a",
                "user-1")
                .ip("ip-1")
                .country("DE")
                .asn("asn-1")
                .userAgent("ua-1")
                .browser("Firefox")
                .os("Linux")
                .deviceType("Desktop")
                .rtt("42", "25")
                .timestamp(Instant.ofEpochMilli(1_700_000_000_000L))
                .build();

        LoginContext decoded = LoginContextCodec.decode(
                LoginContextCodec.encode(original),
                "realm-a",
                "user-1");

        for (FeatureKey key : FeatureKey.values()) {
            assertEquals(
                    original.features().getValue(key),
                    decoded.features().getValue(key));
        }

        assertEquals(
                original.metadata().rttRaw(),
                decoded.metadata().rttRaw());
        assertEquals(
                original.metadata().timestamp(),
                decoded.metadata().timestamp());
        assertEquals(
                "realm-a",
                decoded.metadata().realmId());
        assertEquals(
                "user-1",
                decoded.metadata().userId());
    }

    @Test
    void shouldSurviveSeparatorsAndNonAsciiInUserAgent() {
        String nasty = "Mozilla/5.0 | \"quoted\" | \n newline | äöü | 日本語";

        LoginContext original = LoginContextFixtures.builder(
                "realm-a",
                "user-1")
                .userAgent(nasty)
                .rtt("42", "25")
                .build();

        LoginContext decoded = LoginContextCodec.decode(
                LoginContextCodec.encode(original),
                "realm-a",
                "user-1");

        assertEquals(
                nasty,
                decoded.features().getValue(FeatureKey.UA_STRING));
        assertEquals(
                "42",
                decoded.metadata().rttRaw());
        assertEquals(
                "25",
                decoded.features().getValue(FeatureKey.RTT_BUCKET));
    }

    @Test
    void shouldRoundTripSentinelValues() {
        LoginContext original = LoginContextFixtures.allUnresolved(
                "realm-a",
                "user-1");

        LoginContext decoded = LoginContextCodec.decode(
                LoginContextCodec.encode(original),
                "realm-a",
                "user-1");

        assertEquals(
                FeatureValues.UNRESOLVED,
                decoded.features().getValue(
                        FeatureKey.IP_COUNTRY));
        assertEquals(
                FeatureValues.UNRESOLVED,
                decoded.features().getValue(
                        FeatureKey.RTT_BUCKET));
        assertEquals(
                FeatureValues.UNRESOLVED,
                decoded.metadata().rttRaw());
    }

    @Test
    void shouldRejectMalformedNote() {
        assertThrows(
                IllegalArgumentException.class,
                () -> LoginContextCodec.decode(
                        "nonsense",
                        "realm-a",
                        "user-1"));
    }
}