package de.jlu.rba.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.LoginContext;

class LoginContextCodecTest {

        private static final Instant TS = Instant.ofEpochMilli(1_700_000_000_000L);

        @Test
        void roundTripsAllFeatures() {
                LoginContext original = LoginContextFixtures.builder("realm-a", "user-1")
                                .ip("v-ip")
                                .country("v-country")
                                .asn("v-asn")
                                .userAgent("v-ua")
                                .browser("v-browser")
                                .os("v-os")
                                .deviceType("v-device")
                                .rtt("42", "25")
                                .timestamp(TS)
                                .build();

                LoginContext decoded = LoginContextCodec.decode(
                                LoginContextCodec.encode(original),
                                "realm-a",
                                "user-1");

                for (FeatureKey key : FeatureKey.values()) {
                        assertEquals(
                                        original.features().getValue(key),
                                        decoded.features().getValue(key),
                                        "value mismatch for " + key);
                }

                assertEquals("42", decoded.metadata().rttRaw());
                assertEquals(TS, decoded.metadata().timestamp());
                assertEquals("realm-a", decoded.metadata().realmId());
                assertEquals("user-1", decoded.metadata().userId());
        }

        @Test
        void roundTripsSentinelValues() {
                LoginContext decoded = LoginContextCodec.decode(
                                LoginContextCodec.encode(
                                                LoginContextFixtures.allUnresolved(
                                                                "realm-a",
                                                                "user-1")),
                                "realm-a",
                                "user-1");

                for (FeatureKey key : FeatureKey.values()) {
                        assertEquals(
                                        FeatureValues.UNRESOLVED,
                                        decoded.features().getValue(key));
                }

                assertEquals(
                                FeatureValues.UNRESOLVED,
                                decoded.metadata().rttRaw());
        }

        @Test
        void roundTripsSeparatorInsideUserAgent() {
                String nasty = "Mozilla/5.0 | fake | injected";

                LoginContext decoded = decodeOf(nasty);

                assertEquals(
                                nasty,
                                decoded.features().getValue(FeatureKey.UA_STRING));
                assertEquals(
                                "Firefox",
                                decoded.features().getValue(FeatureKey.UA_BROWSER));
        }

        @Test
        void separatorInjectionCannotOverwriteOtherFeatures() {
                String forged = "x|" + "AAAA|".repeat(6) + "9999999999999";

                LoginContext decoded = decodeOf(forged);

                assertEquals(
                                forged,
                                decoded.features().getValue(FeatureKey.UA_STRING));
                assertEquals(
                                "Linux",
                                decoded.features().getValue(FeatureKey.UA_OS));
                assertEquals(TS, decoded.metadata().timestamp());
        }

        @Test
        void roundTripsNonAsciiAndControlCharacters() {
                String nasty = "äöü \u0000 \n\r\t 日本語 \uD83D\uDE00 \\ \" '";

                assertEquals(
                                nasty,
                                decodeOf(nasty).features().getValue(FeatureKey.UA_STRING));
        }

        @Test
        void roundTripsEmptyValues() {
                LoginContext original = LoginContextFixtures.builder(
                                "realm-a",
                                "user-1")
                                .userAgent("")
                                .deviceType("")
                                .timestamp(TS)
                                .build();

                LoginContext decoded = LoginContextCodec.decode(
                                LoginContextCodec.encode(original),
                                "realm-a",
                                "user-1");

                assertEquals(
                                "",
                                decoded.features().getValue(FeatureKey.UA_STRING));
                assertEquals(
                                "",
                                decoded.features().getValue(FeatureKey.UA_DEVICE_TYPE));
        }

        @Test
        void roundTripsVeryLongUserAgent() {
                String huge = "A".repeat(64_000);

                assertEquals(
                                huge,
                                decodeOf(huge).features().getValue(FeatureKey.UA_STRING));
        }

        @Test
        void identityIsTakenFromArgumentsNotFromNote() {
                String encoded = LoginContextCodec.encode(
                                LoginContextFixtures.builder(
                                                "realm-a",
                                                "user-1")
                                                .timestamp(TS)
                                                .build());

                LoginContext decoded = LoginContextCodec.decode(
                                encoded,
                                "realm-b",
                                "victim");

                assertEquals("realm-b", decoded.metadata().realmId());
                assertEquals("victim", decoded.metadata().userId());
        }

        @Test
        void rejectsTruncatedNote() {
                String encoded = LoginContextCodec.encode(
                                LoginContextFixtures.builder(
                                                "realm-a",
                                                "user-1")
                                                .build());

                String truncated = encoded.substring(
                                0,
                                encoded.lastIndexOf('|'));

                assertThrows(
                                IllegalArgumentException.class,
                                () -> LoginContextCodec.decode(
                                                truncated,
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsNoteWithExtraParts() {
                String encoded = LoginContextCodec.encode(
                                LoginContextFixtures.builder(
                                                "realm-a",
                                                "user-1")
                                                .build());

                assertThrows(
                                IllegalArgumentException.class,
                                () -> LoginContextCodec.decode(
                                                encoded + "|AAAA",
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsNoteWithTrailingSeparator() {
                String encoded = LoginContextCodec.encode(
                                LoginContextFixtures.builder(
                                                "realm-a",
                                                "user-1")
                                                .build());

                assertThrows(
                                IllegalArgumentException.class,
                                () -> LoginContextCodec.decode(
                                                encoded + "|",
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsEmptyNote() {
                assertThrows(
                                IllegalArgumentException.class,
                                () -> LoginContextCodec.decode(
                                                "",
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsGarbageNote() {
                assertThrows(
                                IllegalArgumentException.class,
                                () -> LoginContextCodec.decode(
                                                "nonsense",
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsNonNumericTimestamp() {
                String encoded = LoginContextCodec.encode(
                                LoginContextFixtures.builder(
                                                "realm-a",
                                                "user-1")
                                                .build());

                String tampered = "not-a-number"
                                + encoded.substring(encoded.indexOf('|'));

                assertThrows(
                                NumberFormatException.class,
                                () -> LoginContextCodec.decode(
                                                tampered,
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsNonBase64RttValue() {
                String encoded = LoginContextCodec.encode(
                                LoginContextFixtures.builder(
                                                "realm-a",
                                                "user-1")
                                                .build());

                String[] parts = encoded.split("\\|", -1);
                parts[1] = "!!!not base64!!!";

                assertThrows(
                                IllegalArgumentException.class,
                                () -> LoginContextCodec.decode(
                                                String.join("|", parts),
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void rejectsNullNote() {
                assertThrows(
                                RuntimeException.class,
                                () -> LoginContextCodec.decode(
                                                null,
                                                "realm-a",
                                                "user-1"));
        }

        @Test
        void encodingIsDeterministic() {
                LoginContext context = LoginContextFixtures.builder(
                                "realm-a",
                                "user-1")
                                .userAgent("ua-1")
                                .timestamp(TS)
                                .rtt("42", "25")
                                .build();

                assertEquals(
                                LoginContextCodec.encode(context),
                                LoginContextCodec.encode(context));
        }

        @Test
        void differentUserAgentsProduceDifferentNotes() {
                assertNotEquals(
                                LoginContextCodec.encode(
                                                LoginContextFixtures.builder(
                                                                "realm-a",
                                                                "user-1")
                                                                .userAgent("a")
                                                                .build()),
                                LoginContextCodec.encode(
                                                LoginContextFixtures.builder(
                                                                "realm-a",
                                                                "user-1")
                                                                .userAgent("b")
                                                                .build()));
        }

        @Test
        void differentRttValuesProduceDifferentNotes() {
                assertNotEquals(
                                LoginContextCodec.encode(
                                                LoginContextFixtures.builder(
                                                                "realm-a",
                                                                "user-1")
                                                                .rtt("42", "25")
                                                                .build()),
                                LoginContextCodec.encode(
                                                LoginContextFixtures.builder(
                                                                "realm-a",
                                                                "user-1")
                                                                .rtt("75", "50")
                                                                .build()));
        }

        private static LoginContext decodeOf(String userAgent) {
                LoginContext original = LoginContextFixtures.builder(
                                "realm-a",
                                "user-1")
                                .userAgent(userAgent)
                                .browser("Firefox")
                                .os("Linux")
                                .rtt("42", "25")
                                .timestamp(TS)
                                .build();

                return LoginContextCodec.decode(
                                LoginContextCodec.encode(original),
                                "realm-a",
                                "user-1");
        }
}