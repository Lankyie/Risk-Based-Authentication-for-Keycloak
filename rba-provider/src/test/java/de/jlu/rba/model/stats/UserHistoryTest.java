package de.jlu.rba.model.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;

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

                UserHistory history = builder.build();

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
        void fullyResolvedFeatureHasOneObservationPerLoadedRow() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow("ip-3"));

                UserHistory history = builder.build();

                assertEquals(3, history.loadedRows());
                assertFalse(history.isTruncated());
                assertEquals(3, history.observations(FeatureKey.IP_ADDRESS));
        }

        @Test
        void unresolvedFeatureHasFewerObservationsThanLoadedRows() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build();

                assertEquals(4, history.loadedRows());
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

                UserHistory history = builder.build();

                long marginalSum = history.countValueFrequencyInUserHistory(
                                FeatureKey.IP_ADDRESS, "ip-1")
                                + history.countValueFrequencyInUserHistory(
                                                FeatureKey.IP_ADDRESS, "ip-2");

                assertEquals(4, history.loadedRows());
                assertEquals(3, history.observations(FeatureKey.IP_ADDRESS));
                assertEquals(3, marginalSum);
                assertEquals(history.observations(FeatureKey.IP_ADDRESS), marginalSum);
        }

        @Test
        void allUnresolvedFeatureHasZeroObservations() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow(FeatureValues.UNRESOLVED));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build();

                assertEquals(2, history.loadedRows());
                assertEquals(0, history.observations(FeatureKey.IP_ADDRESS));
        }

        @Test
        void emptyHistoryHasZeroObservationsForEveryFeature() {
                UserHistory history = UserHistory.empty();

                assertEquals(0, history.loadedRows());
                assertFalse(history.isTruncated());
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

                UserHistory history = builder.build();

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

                UserHistory history = builder.build();

                builder.addRow(fullRow("ip-2"));

                assertEquals(1, history.loadedRows());
                assertEquals(1, history.observations(FeatureKey.IP_ADDRESS));
        }

        @Test
        void truncatedFlagIsPreservedOnHistory() {
                UserHistory.Builder builder = new UserHistory.Builder().setTruncated(true);
                builder.addRow(fullRow("ip-1"));

                UserHistory history = builder.build();

                assertEquals(1, history.loadedRows());
                assertTrue(history.isTruncated());
        }

        @Test
        void countryUnseenCountsDistinctAsnsWithinCountry() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-2", "asn-2", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-3", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-4", "asn-3", "AT", "ua-1", "browser-1", "os-1", "desktop", "25"));
                UserHistory history = builder.build();

                assertEquals(3, history.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
                assertEquals(2, history.conditionalUnseen(FeatureKey.IP_COUNTRY, "AT"));
                assertEquals(1, history.conditionalUnseen(FeatureKey.IP_COUNTRY, "FR"));
        }

        @Test
        void asnAndBrowserAreLeavesOfTheirHierarchies() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-2", "asn-1", "AT", "ua-2", "browser-1", "os-2", "mobile", "25"));
                UserHistory history = builder.build();

                assertEquals(1, history.conditionalUnseen(FeatureKey.IP_ASN, "asn-1"));
                assertEquals(1, history.conditionalUnseen(FeatureKey.UA_BROWSER, "browser-1"));
        }

        @Test
        void osUnseenCountsDistinctBrowsersWithinOs() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-2", "browser-2", "os-1", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-3", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-4", "browser-3", "os-2", "mobile", "25"));
                UserHistory history = builder.build();

                assertEquals(3, history.conditionalUnseen(FeatureKey.UA_OS, "os-1"));
                assertEquals(2, history.conditionalUnseen(FeatureKey.UA_OS, "os-2"));
        }

        @Test
        void deviceUnseenSumsDistinctOsAndBrowsersWithinDevice() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-2", "browser-2", "os-1", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-3", "browser-1", "os-2", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-4", "browser-3", "os-3", "mobile", "25"));
                UserHistory history = builder.build();

                assertEquals(5, history.conditionalUnseen(FeatureKey.UA_DEVICE_TYPE, "desktop"));
                assertEquals(3, history.conditionalUnseen(FeatureKey.UA_DEVICE_TYPE, "mobile"));
        }

        @Test
        void topLevelUnseenIsUnaffectedByNestingEdges() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-1", "asn-2", "AT", "ua-1", "browser-2", "os-2", "mobile", "25"));
                UserHistory history = builder.build();

                assertEquals(5, history.conditionalUnseen(FeatureKey.IP_ADDRESS, "ip-1"));
                assertEquals(7, history.conditionalUnseen(FeatureKey.UA_STRING, "ua-1"));
        }

        @Test
        void nestingEdgeCountsPairsPerGroup() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-2", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                builder.addRow(row("ip-3", "asn-2", "DE", "ua-1", "browser-2", "os-1", "desktop", "25"));
                UserHistory history = builder.build();

                assertEquals(2, history.countEdgeCountPerParentValue(StatEdge.ASN_GIVEN_COUNTRY, "DE", "asn-1"));
                assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.ASN_GIVEN_COUNTRY, "DE", "asn-2"));
                assertEquals(2, history.countEdgeCountPerParentValue(StatEdge.BROWSER_GIVEN_OS, "os-1", "browser-1"));
                assertEquals(3, history.countEdgeCountPerParentValue(StatEdge.OS_GIVEN_DEVICE, "desktop", "os-1"));
                assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.BROWSER_GIVEN_DEVICE, "desktop",
                                "browser-2"));
        }

        @Test
        void unresolvedAsnIsNotCountedWithinCountry() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", FeatureValues.UNRESOLVED, "DE", "ua-1", "browser-1", "os-1", "desktop",
                                "25"));
                builder.addRow(row("ip-2", "asn-1", "DE", "ua-1", "browser-1", "os-1", "desktop", "25"));
                UserHistory history = builder.build();

                assertEquals(2, history.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
                assertEquals(0, history.countEdgeCountPerParentValue(StatEdge.ASN_GIVEN_COUNTRY, "DE",
                                FeatureValues.UNRESOLVED));
        }

        @Test
        void unresolvedGroupingCollectsNoNestedChildren() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(row("ip-1", "asn-1", FeatureValues.UNRESOLVED, "ua-1", "browser-1",
                                FeatureValues.UNRESOLVED, "desktop", "25"));
                UserHistory history = builder.build();

                assertEquals(0, history.distinctChildrenPerParentValue(StatEdge.ASN_GIVEN_COUNTRY,
                                FeatureValues.UNRESOLVED));
                assertEquals(0, history.distinctChildrenPerParentValue(StatEdge.BROWSER_GIVEN_OS,
                                FeatureValues.UNRESOLVED));
                assertEquals(1, history.conditionalUnseen(FeatureKey.IP_COUNTRY, FeatureValues.UNRESOLVED));
                assertEquals(2, history.conditionalUnseen(FeatureKey.UA_DEVICE_TYPE, "desktop"));
        }

        @Test
        void pairCountNeverExceedsGroupCount() {
                UserHistory.Builder builder = new UserHistory.Builder();
                String[][] values = {
                                { "ip-1", "asn-1", "DE" }, { "ip-1", "asn-1", "DE" }, { "ip-2", "asn-1", "AT" },
                                { "ip-3", "asn-2", "DE" }, { "ip-1", FeatureValues.UNRESOLVED, "DE" },
                                { FeatureValues.UNRESOLVED, "asn-2", FeatureValues.UNRESOLVED } };
                for (String[] v : values) {
                        builder.addRow(row(v[0], v[1], v[2], "ua-1", "browser-1", "os-1", "desktop", "25"));
                }
                UserHistory history = builder.build();

                for (String ip : new String[] { "ip-1", "ip-2", "ip-3" }) {
                        for (String asn : new String[] { "asn-1", "asn-2" }) {
                                long pair = history.countEdgeCountPerParentValue(StatEdge.ASN_GIVEN_IP, ip, asn);
                                long group = history.countValueFrequencyInUserHistory(FeatureKey.IP_ASN, asn);
                                assertTrue(pair <= group, ip + "/" + asn + ": " + pair + " > " + group);
                        }
                        for (String country : new String[] { "DE", "AT" }) {
                                long pair = history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, ip,
                                                country);
                                long group = history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, country);
                                assertTrue(pair <= group, ip + "/" + country + ": " + pair + " > " + group);
                        }
                }
        }

        @Test
        void distinctIsZeroWhenFeatureHasNoResolvedValues() {
                UserHistory.Builder builder = new UserHistory.Builder();
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build();

                assertEquals(0L, history.distinct(FeatureKey.IP_ADDRESS));
        }

        @Test
        void distinctCountsUniqueValuesWithoutAddingOne() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow("ip-3"));

                UserHistory history = builder.build();

                assertEquals(3L, history.distinct(FeatureKey.IP_ADDRESS));
        }

        @Test
        void distinctDoesNotCountDuplicateObservations() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow("ip-2"));

                UserHistory history = builder.build();

                assertEquals(2L, history.distinct(FeatureKey.IP_ADDRESS));
        }

        @Test
        void distinctExcludesUnresolvedValues() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(fullRow("ip-1"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));
                builder.addRow(fullRow("ip-2"));
                builder.addRow(fullRow(FeatureValues.UNRESOLVED));

                UserHistory history = builder.build();

                assertEquals(2L, history.distinct(FeatureKey.IP_ADDRESS));
        }

        @Test
        void distinctIsIndependentForEachFeature() {
                UserHistory.Builder builder = new UserHistory.Builder();

                builder.addRow(row(
                                "ip-1", "asn-1", "DE", "ua-1",
                                "browser-1", "os-1", "desktop", "25"));

                builder.addRow(row(
                                "ip-2", "asn-1", "DE", "ua-2",
                                "browser-1", "os-1", "desktop", "25"));

                builder.addRow(row(
                                "ip-3", "asn-2", "AT", "ua-2",
                                "browser-2", "os-2", "mobile", "50"));

                UserHistory history = builder.build();

                assertEquals(3L, history.distinct(FeatureKey.IP_ADDRESS));
                assertEquals(2L, history.distinct(FeatureKey.IP_ASN));
                assertEquals(2L, history.distinct(FeatureKey.IP_COUNTRY));
                assertEquals(2L, history.distinct(FeatureKey.UA_STRING));
                assertEquals(2L, history.distinct(FeatureKey.UA_BROWSER));
                assertEquals(2L, history.distinct(FeatureKey.UA_OS));
                assertEquals(2L, history.distinct(FeatureKey.UA_DEVICE_TYPE));
                assertEquals(2L, history.distinct(FeatureKey.RTT_BUCKET));
        }

        @Test
        void emptyHistoryHasZeroDistinctValuesForEveryFeature() {
                UserHistory history = UserHistory.empty();

                for (FeatureKey key : FeatureKey.values()) {
                        assertEquals(0L, history.distinct(key), key.name());
                }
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