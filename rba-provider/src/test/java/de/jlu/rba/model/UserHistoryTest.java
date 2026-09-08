package de.jlu.rba.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

class UserHistoryTest {

    private static final String IP_1 = "ip-1";
    private static final String IP_2 = "ip-2";
    private static final String UA_1 = "ua-1";
    private static final String UA_2 = "ua-2";
    private static final String UNRESOLVED = FeatureValues.UNRESOLVED;

    @Test
    void emptyHistoryReportsZeroLoginsAndZeroCounts() {
        UserHistory history = UserHistory.empty();

        assertEquals(0, history.totalLogins());
        assertEquals(0, history.loadedRows());
        assertFalse(history.isTruncated());
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
        assertEquals(0, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, "DE"));
        assertEquals(0, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
        assertEquals(1, history.conditionalUnseen(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void totalLoginsIsIndependentOfTheLoadedRows() {
        UserHistory.Builder builder = new UserHistory.Builder();
        builder.addRow(row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));
        UserHistory history = builder.build(4_711);

        assertEquals(4_711, history.totalLogins());
        assertEquals(1, history.loadedRows());
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void reportsTruncationWhenExplicitlySet() {
        UserHistory.Builder builder = new UserHistory.Builder();
        builder.setTruncated(true);
        builder.addRow(row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));
        UserHistory history = builder.build(500);

        assertTrue(history.isTruncated());
        assertEquals(500, history.totalLogins());
        assertEquals(1, history.loadedRows());
    }

    @Test
    void reportsNoTruncationWhenNotExplicitlySet() {
        UserHistory.Builder builder = new UserHistory.Builder();
        builder.addRow(row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));
        builder.addRow(row(IP_2, "AT", "asn-2", UA_2, "Chrome", "Linux", "Mobile"));
        UserHistory history = builder.build(2);

        assertFalse(history.isTruncated());
        assertEquals(2, history.loadedRows());
        assertEquals(2, history.totalLogins());
    }

    @Test
    void marginalCountsAccumulatePerValue() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_2, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(2, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_2));
        assertEquals(3, history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, "DE"));
    }

    @Test
    void edgeCountsAreSeparatedByParentValue() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "AT", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_2, "DE", "asn-2", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, "DE"));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, "AT"));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_2, "DE"));
        assertEquals(0, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_2, "AT"));
    }

    @Test
    void edgeCountIsNotTheDistinctCount() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(3, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, "DE"));
        assertEquals(1, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
    }

    @Test
    void distinctChildrenGrowsWithNewValuesNotWithRepeats() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "AT", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "CH", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(3, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
        assertEquals(1, history.distinctChildrenPerParentValue(StatEdge.ASN_GIVEN_IP, IP_1));
    }

    @Test
    void marginalEdgeIsDroppedWhenChildIsUnresolved() {
        UserHistory history = build(
                row(UNRESOLVED, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, UNRESOLVED));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, "DE"));
    }

    @Test
    void onlyTheAffectedEdgeIsDroppedWhenChildIsUnresolved() {
        UserHistory history = build(
                row(IP_1, UNRESOLVED, "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(0, history.countEdgeCountPerParentValue(
                StatEdge.COUNTRY_GIVEN_IP, IP_1, UNRESOLVED));
        assertEquals(0, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.ASN_GIVEN_IP, IP_1, "asn-1"));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void ipEdgesAreDroppedButUaEdgesSurviveWhenIpIsUnresolved() {
        UserHistory history = build(
                row(UNRESOLVED, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(0, history.countEdgeCountPerParentValue(
                StatEdge.COUNTRY_GIVEN_IP, UNRESOLVED, "DE"));
        assertEquals(0, history.countEdgeCountPerParentValue(
                StatEdge.ASN_GIVEN_IP, UNRESOLVED, "asn-1"));
        assertEquals(1, history.countEdgeCountPerParentValue(
                StatEdge.OS_GIVEN_UA, UA_1, "Windows"));
        assertEquals(1, history.countEdgeCountPerParentValue(
                StatEdge.BROWSER_GIVEN_UA, UA_1, "Firefox"));
        assertEquals(1, history.countEdgeCountPerParentValue(
                StatEdge.DEVICE_GIVEN_UA, UA_1, "Desktop"));
    }

    @Test
    void allSentinelRowContributesNoCounters() {
        UserHistory history = build(
                row(UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED),
                row(UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED, UNRESOLVED));

        assertEquals(2, history.loadedRows());
        for (FeatureKey key : FeatureKey.values()) {
            assertEquals(0, history.countValueFrequencyInUserHistory(key, UNRESOLVED),
                    "sentinel counted for " + key);
        }
        assertEquals(1, history.conditionalUnseen(FeatureKey.IP_ADDRESS, UNRESOLVED));
    }

    @Test
    void conditionalUnseenSumsTwoIpEdges() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "AT", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(4, history.conditionalUnseen(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void conditionalUnseenSumsThreeUaEdges() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_1, "DE", "asn-1", UA_1, "Chrome", "Linux", "Desktop"));

        assertEquals(6, history.conditionalUnseen(FeatureKey.UA_STRING, UA_1));
    }

    @Test
    void conditionalUnseenIsOneForUnknownParentValue() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(1, history.conditionalUnseen(FeatureKey.IP_ADDRESS, "never-seen"));
        assertEquals(1, history.conditionalUnseen(FeatureKey.UA_STRING, "never-seen"));
    }

    @Test
    void conditionalUnseenIsOneForLeafFeaturesWithoutChildEdges() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(1, history.conditionalUnseen(FeatureKey.IP_COUNTRY, "DE"));
        assertEquals(1, history.conditionalUnseen(FeatureKey.UA_BROWSER, "Firefox"));
    }

    @Test
    void differentParentValuesDoNotShareChildCounts() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"),
                row(IP_2, "DE", "asn-1", UA_2, "Firefox", "Windows", "Desktop"));

        assertEquals(1, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
        assertEquals(1, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_2));
        assertEquals(2, history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, "DE"));
    }

    @Test
    void missingKeysAreTreatedAsUnresolvedInsteadOfThrowing() {
        Map<FeatureKey, String> partial = new EnumMap<>(FeatureKey.class);
        partial.put(FeatureKey.IP_ADDRESS, IP_1);
        partial.put(FeatureKey.IP_COUNTRY, "DE");

        UserHistory.Builder builder = new UserHistory.Builder();
        builder.addRow(partial);
        UserHistory history = builder.build(1);

        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, "DE"));
        assertEquals(0, history.countValueFrequencyInUserHistory(FeatureKey.UA_STRING, UA_1));
        assertEquals(0, history.countEdgeCountPerParentValue(StatEdge.OS_GIVEN_UA, UA_1, "Windows"));
    }

    @Test
    void emptyStringIsNotTreatedAsUnresolved() {
        UserHistory history = build(
                row(IP_1, "", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_COUNTRY, ""));
        assertEquals(1, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, ""));
    }

    @Test
    void sentinelAsParentValueNeverMatchesStoredEdges() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(0, history.countEdgeCountPerParentValue(
                StatEdge.COUNTRY_GIVEN_IP, UNRESOLVED, "DE"));
        assertEquals(0, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, UNRESOLVED));
    }

    @Test
    void marginalEdgeLookupIgnoresParentArgument() {
        UserHistory history = build(
                row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));

        assertEquals(0, history.countEdgeCountPerParentValue(
                StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, IP_1));
        assertEquals(1, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void handlesManyRowsWithoutLosingCounts() {
        UserHistory.Builder builder = new UserHistory.Builder();
        for (int i = 0; i < 5_000; i++) {
            builder.addRow(row(IP_1, "DE", "asn-1", UA_1, "Firefox", "Windows", "Desktop"));
        }
        UserHistory history = builder.build(5_000);

        assertEquals(5_000, history.totalLogins());
        assertEquals(5_000, history.loadedRows());
        assertEquals(5_000, history.countValueFrequencyInUserHistory(FeatureKey.IP_ADDRESS, IP_1));
        assertEquals(5_000, history.countEdgeCountPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1, "DE"));
        assertEquals(1, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
    }

    @Test
    void handlesManyDistinctValuesWithoutCollisions() {
        UserHistory.Builder builder = new UserHistory.Builder();
        for (int i = 0; i < 1_000; i++) {
            builder.addRow(row(IP_1, "country-" + i, "asn-1", UA_1, "Firefox", "Windows", "Desktop"));
        }
        UserHistory history = builder.build(1_000);

        assertEquals(1_000, history.distinctChildrenPerParentValue(StatEdge.COUNTRY_GIVEN_IP, IP_1));
        assertEquals(1_002, history.conditionalUnseen(FeatureKey.IP_ADDRESS, IP_1));
    }

    @Test
    void addRowRejectsNullRow() {
        UserHistory.Builder builder = new UserHistory.Builder();

        assertThrows(NullPointerException.class, () -> builder.addRow(null));
    }

    @SafeVarargs
    private static UserHistory build(Map<FeatureKey, String>... rows) {
        UserHistory.Builder builder = new UserHistory.Builder();
        for (Map<FeatureKey, String> row : rows) {
            builder.addRow(row);
        }
        return builder.build(rows.length);
    }

    private static Map<FeatureKey, String> row(String ip, String country, String asn,
            String ua, String browser, String os, String device) {
        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);
        values.put(FeatureKey.IP_ADDRESS, ip);
        values.put(FeatureKey.IP_COUNTRY, country);
        values.put(FeatureKey.IP_ASN, asn);
        values.put(FeatureKey.UA_STRING, ua);
        values.put(FeatureKey.UA_BROWSER, browser);
        values.put(FeatureKey.UA_OS, os);
        values.put(FeatureKey.UA_DEVICE_TYPE, device);
        return values;
    }
}