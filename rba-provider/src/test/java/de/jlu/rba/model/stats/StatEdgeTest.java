package de.jlu.rba.model.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.ValueSurrogate;

class StatEdgeTest {

    @Test
    void everyFeatureKeyHasExactlyOneMarginalEdge() {
        Set<FeatureKey> seen = EnumSet.noneOf(FeatureKey.class);

        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                assertTrue(
                        seen.add(edge.child()),
                        "duplicate marginal edge for "
                                + edge.child());
            }
        }

        assertEquals(
                EnumSet.allOf(FeatureKey.class),
                seen);
    }

    @Test
    void ipHasTwoChildEdgesAndUaHasThree() {
        Map<FeatureKey, Integer> counts = new EnumMap<>(FeatureKey.class);

        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()) {
                counts.merge(
                        edge.parent(),
                        1,
                        Integer::sum);
            }
        }

        assertEquals(
                2,
                counts.get(FeatureKey.IP_ADDRESS));

        assertEquals(
                3,
                counts.get(FeatureKey.UA_STRING));
    }

    @Test
    void ipConditionalEdgesHaveStableOrder() {
        List<StatEdge> edges = java.util.Arrays.stream(StatEdge.values())
                .filter(edge -> edge.parent() == FeatureKey.IP_ADDRESS)
                .toList();

        assertEquals(
                List.of(
                        StatEdge.COUNTRY_GIVEN_IP,
                        StatEdge.ASN_GIVEN_IP),
                edges);
    }

    @Test
    void uaConditionalEdgesHaveStableOrder() {
        List<StatEdge> edges = java.util.Arrays.stream(StatEdge.values())
                .filter(edge -> edge.parent() == FeatureKey.UA_STRING)
                .toList();

        assertEquals(
                List.of(
                        StatEdge.BROWSER_GIVEN_UA,
                        StatEdge.OS_GIVEN_UA,
                        StatEdge.DEVICE_GIVEN_UA),
                edges);
    }

    @Test
    void marginalEdgesAppearBeforeConditionalEdges() {
        boolean conditionalSeen = false;

        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()) {
                conditionalSeen = true;
            } else {
                assertFalse(conditionalSeen);
            }
        }
    }

    @Test
    void parentChildPairsAreUnique() {
        Set<String> pairs = new HashSet<>();

        for (StatEdge edge : StatEdge.values()) {
            String pair = (edge.isMarginal()
                    ? StatEdge.ROOT
                    : edge.parent().name())
                    + "->"
                    + edge.child().name();

            assertTrue(
                    pairs.add(pair),
                    "duplicate edge: " + pair);
        }
    }

    @Test
    void noEdgePointsToItsOwnParent() {
        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()) {
                assertNotEquals(
                        edge.parent(),
                        edge.child(),
                        edge + " is a self edge");
            }
        }
    }

    @Test
    void marginalEdgesHaveNoParent() {
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                assertNull(edge.parent());
            }
        }
    }

    @Test
    void marginalDiscriminatorIsTheRootSentinel() {
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                assertEquals(
                        StatEdge.ROOT,
                        edge.parentDiscriminator());
            }
        }
    }

    @Test
    void conditionalDiscriminatorIsTheParentKey() {
        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()) {
                assertEquals(
                        edge.parent().getKey(),
                        edge.parentDiscriminator());
            }
        }
    }

    @Test
    void rootSentinelIsNotAValidFeatureKey() {
        for (FeatureKey key : FeatureKey.values()) {
            assertNotEquals(
                    StatEdge.ROOT,
                    key.getKey());
        }
    }

    @Test
    void rootSentinelDiffersFromTheUnresolvedSentinel() {
        assertNotEquals(
                StatEdge.ROOT,
                FeatureValues.UNRESOLVED);
    }

    @Test
    void rootSentinelIsNotEmpty() {
        assertFalse(
                StatEdge.ROOT.isEmpty());
    }

    @Test
    void parentValueReturnsRootForMarginalEdges() {
        FeatureValues features = features("ip-1", "ua-1");

        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                assertEquals(
                        StatEdge.ROOT,
                        edge.parentValue(features));
            }
        }
    }

    @Test
    void parentValueUsesSurrogateForUserAgentParent() {
        FeatureValues features = features("ip-1", "ua-1");

        assertEquals(
                ValueSurrogate.of("ua-1"),
                StatEdge.OS_GIVEN_UA.parentValue(features));

        assertEquals(
                "ip-1",
                StatEdge.COUNTRY_GIVEN_IP.parentValue(features));
    }

    @Test
    void parentValuePassesSentinelThrough() {
        FeatureValues features = features(
                FeatureValues.UNRESOLVED,
                FeatureValues.UNRESOLVED);

        assertEquals(
                FeatureValues.UNRESOLVED,
                StatEdge.COUNTRY_GIVEN_IP.parentValue(features));

        assertEquals(
                FeatureValues.UNRESOLVED,
                StatEdge.OS_GIVEN_UA.parentValue(features));
    }

    @Test
    void conditionalEdgeParentsAreTopFeaturesOrGroupings() {
        Set<FeatureKey> parents = EnumSet.noneOf(FeatureKey.class);
        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()) {
                parents.add(edge.parent());
            }
        }
        assertEquals(EnumSet.of(FeatureKey.IP_ADDRESS, FeatureKey.IP_COUNTRY, FeatureKey.UA_STRING,
                FeatureKey.UA_OS, FeatureKey.UA_DEVICE_TYPE), parents);
    }

    @Test
    void nestingEdgesAreExactlyTheContainmentHierarchy() {
        Set<String> nesting = new HashSet<>();
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal() || edge.parent() == FeatureKey.IP_ADDRESS || edge.parent() == FeatureKey.UA_STRING) {
                continue;
            }
            nesting.add(edge.parent() + "->" + edge.child());
        }
        assertEquals(Set.of(
                "IP_COUNTRY->IP_ASN",
                "UA_OS->UA_BROWSER",
                "UA_DEVICE_TYPE->UA_OS",
                "UA_DEVICE_TYPE->UA_BROWSER"), nesting);
    }

    @Test
    void topLevelFeaturesAreNeverChildren() {
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                continue;
            }
            assertNotEquals(FeatureKey.IP_ADDRESS, edge.child(), edge.name());
            assertNotEquals(FeatureKey.UA_STRING, edge.child(), edge.name());
        }
    }

    @Test
    void everyNestedGroupingIsAlsoASubfeatureOfATopFeature() {
        Set<FeatureKey> topChildren = EnumSet.noneOf(FeatureKey.class);
        for (StatEdge edge : StatEdge.values()) {
            if (!edge.isMarginal()
                    && (edge.parent() == FeatureKey.IP_ADDRESS || edge.parent() == FeatureKey.UA_STRING)) {
                topChildren.add(edge.child());
            }
        }
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                continue;
            }
            assertTrue(topChildren.contains(edge.child()), edge.name() + " points to " + edge.child()
                    + ", which is not a subfeature of any top-level feature");
        }
    }

    @Test
    void conditionalEdgesAreAcyclic() {
        for (FeatureKey start : FeatureKey.values()) {
            assertFalse(reaches(start, start, EnumSet.noneOf(FeatureKey.class)), "cycle through " + start);
        }
    }

    @Test
    void everyConditionalEdgeIsReachableViaIndex() {
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal()) {
                assertEquals(edge, StatEdge.marginalEdge(edge.child()).orElseThrow());
            } else {
                assertEquals(edge, StatEdge.childrenOf(edge.parent()).get(edge.child()));
                assertEquals(edge, StatEdge.conditionalEdge(edge.parent(), edge.child()).orElseThrow());
            }
        }
    }

    @Test
    void duplicateConditionalEdgeThrowsIllegalStateException() {
        List<StatEdge> withDuplicate = List.of(StatEdge.COUNTRY_GIVEN_IP, StatEdge.COUNTRY_GIVEN_IP);
        assertThrows(IllegalStateException.class, () -> StatEdge.buildConditionalEdges(withDuplicate));
    }

    @Test
    void duplicateMarginalEdgeThrowsIllegalStateException() {
        List<StatEdge> withDuplicate = List.of(StatEdge.IP_COUNTRY_MARGINAL, StatEdge.IP_COUNTRY_MARGINAL);
        assertThrows(IllegalStateException.class, () -> StatEdge.buildMarginalEdges(withDuplicate));
    }

    @Test
    void edgeRoundTripsForEveryStatEdge() {
        for (StatEdge edge : StatEdge.values()) {
            String parentValue = edge.isMarginal() ? StatEdge.ROOT : "parent-val";
            NodeKey key = NodeKey.of(edge, parentValue, "child-val");
            assertEquals(edge, key.edge(), "Roundtrip mismatch for edge " + edge);
        }
    }

    private static boolean reaches(FeatureKey from, FeatureKey target, Set<FeatureKey> visited) {
        for (StatEdge edge : StatEdge.values()) {
            if (edge.isMarginal() || edge.parent() != from) {
                continue;
            }
            if (edge.child() == target) {
                return true;
            }
            if (visited.add(edge.child()) && reaches(edge.child(), target, visited)) {
                return true;
            }
        }
        return false;
    }

    private static FeatureValues features(
            String ip,
            String userAgent) {

        Map<FeatureKey, String> values = new EnumMap<>(FeatureKey.class);

        values.put(
                FeatureKey.IP_ADDRESS,
                ip);

        values.put(
                FeatureKey.IP_COUNTRY,
                "DE");

        values.put(
                FeatureKey.IP_ASN,
                "asn-1");

        values.put(
                FeatureKey.UA_STRING,
                userAgent);

        values.put(
                FeatureKey.UA_BROWSER,
                "Firefox");

        values.put(
                FeatureKey.UA_OS,
                "Linux");

        values.put(
                FeatureKey.UA_DEVICE_TYPE,
                "Desktop");

        values.put(
                FeatureKey.RTT_BUCKET,
                FeatureValues.UNRESOLVED);

        return new FeatureValues(values);
    }
}