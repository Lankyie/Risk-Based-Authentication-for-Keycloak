package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.EnumMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

class UserHistoryTest {

        @Test
        void observationsAreCalculatedPerFeatureFromMarginalCounts() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(row(
                                "ip-1", "asn-1", "DE", "ua-1",
                                "browser-1", "os-1", "desktop", "25"));

                builder.addRow(row(
                                "ip-1", "asn-1", FeatureValues.UNRESOLVED, "ua-1",
                                "browser-1", "os-1", "desktop", "25"));

                builder.addRow(row(
                                "ip-2", FeatureValues.UNRESOLVED, "AT", "ua-2",
                                "browser-2", "os-2", "mobile",
                                FeatureValues.UNRESOLVED));

                UserHistory history = builder.build(3);

                assertEquals(3, history.totalLogins());

                assertEquals(3, history.observations(FeatureKey.IP_ADDRESS));
                assertEquals(2, history.observations(FeatureKey.IP_ASN));
                assertEquals(2, history.observations(FeatureKey.IP_COUNTRY));
                assertEquals(3, history.observations(FeatureKey.UA_STRING));
                assertEquals(3, history.observations(FeatureKey.UA_BROWSER));
                assertEquals(3, history.observations(FeatureKey.UA_OS));
                assertEquals(3, history.observations(FeatureKey.UA_DEVICE_TYPE));
                assertEquals(2, history.observations(FeatureKey.RTT_BUCKET));
        }

        @Test
        void fullyResolvedFeatureHasOneObservationPerLogin() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow("ip-3"));

                UserHistory history = builder.build(3);

                assertEquals(3, history.totalLogins());
                assertEquals(3, history.observations(FeatureKey.IP_ADDRESS));
        }

        @Test
        void unresolvedFeatureHasFewerObservationsThanTotalLogins() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build(4);

                assertEquals(4, history.totalLogins());
                assertEquals(2, history.observations(FeatureKey.IP_ADDRESS));
                assertEquals(4, history.observations(FeatureKey.UA_STRING));
        }

        @Test
        void marginalCountsSumToFeatureObservations() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build(4);

                long marginalSum = history.countValueFrequencyInUserHistory(
                                FeatureKey.IP_ADDRESS, "ip-1")
                                + history.countValueFrequencyInUserHistory(
                                                FeatureKey.IP_ADDRESS, "ip-2");

                assertEquals(4, history.totalLogins());
                assertEquals(3, history.observations(FeatureKey.IP_ADDRESS));
                assertEquals(3, marginalSum);
                assertEquals(history.observations(FeatureKey.IP_ADDRESS), marginalSum);
        }

        @Test
        void allUnresolvedFeatureHasZeroObservations() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow(FeatureValues.UNRESOLVED));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build(2);

                assertEquals(2, history.totalLogins());
                assertEquals(0, history.observations(FeatureKey.IP_ADDRESS));
        }

        @Test
        void emptyHistoryHasZeroObservationsForEveryFeature() {
                UserHistory history = UserHistory.empty();

                for (FeatureKey key : FeatureKey.values()) {
                        assertEquals(0, history.observations(key));
                }
        }

        @Test
        void observationsAreIndependentForEachFeature() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(row(
                                "ip-1", "asn-1", "DE", "ua-1",
                                "browser-1", "os-1", "desktop", "25"));

                builder.addRow(row(
                                FeatureValues.UNRESOLVED, "asn-1",
                                FeatureValues.UNRESOLVED, "ua-2",
                                "browser-2", "os-2", "mobile",
                                FeatureValues.UNRESOLVED));

                UserHistory history = builder.build(2);

                assertEquals(1, history.observations(FeatureKey.IP_ADDRESS));
                assertEquals(2, history.observations(FeatureKey.IP_ASN));
                assertEquals(1, history.observations(FeatureKey.IP_COUNTRY));
                assertEquals(2, history.observations(FeatureKey.UA_STRING));
                assertEquals(2, history.observations(FeatureKey.UA_BROWSER));
                assertEquals(2, history.observations(FeatureKey.UA_OS));
                assertEquals(2, history.observations(FeatureKey.UA_DEVICE_TYPE));
                assertEquals(1, history.observations(FeatureKey.RTT_BUCKET));
        }

        @Test
        void observationsAreSnapshotOfBuilderState() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));

                UserHistory history = builder.build(1);

                builder.addRow(fullRow("ip-2"));

                assertEquals(1, history.totalLogins());
                assertEquals(1, history.observations(FeatureKey.IP_ADDRESS));
        }

        private static Map<FeatureKey, String> fullRow(String ip) {
                return row(
                                ip,
                                "asn-1",
                                "DE",
                                "ua-1",
                                "browser-1",
                                "os-1",
                                "desktop",
                                "25");
        }

        private static Map<FeatureKey, String> row(
                        String ip,
                        String asn,
                        String country,
                        String ua,
                        String browser,
                        String os,
                        String deviceType,
                        String rttBucket) {

                EnumMap<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

                values.put(FeatureKey.IP_ADDRESS, ip);
                values.put(FeatureKey.IP_ASN, asn);
                values.put(FeatureKey.IP_COUNTRY, country);
                values.put(FeatureKey.UA_STRING, ua);
                values.put(FeatureKey.UA_BROWSER, browser);
                values.put(FeatureKey.UA_OS, os);
                values.put(FeatureKey.UA_DEVICE_TYPE, deviceType);
                values.put(FeatureKey.RTT_BUCKET, rttBucket);

                return values;
        }
}