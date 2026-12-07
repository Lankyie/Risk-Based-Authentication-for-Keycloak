package de.jlu.rba.model.stats;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumMap;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import de.jlu.rba.model.feature.FeatureKey;
import de.jlu.rba.model.feature.FeatureValues;
import de.jlu.rba.model.feature.ValueSurrogate;

class ReadSetTest {

        private static FeatureValues allResolved() {
                Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
                map.put(FeatureKey.IP_ADDRESS, "203.0.113.10");
                map.put(FeatureKey.IP_ASN, "64512");
                map.put(FeatureKey.IP_COUNTRY, "DE");
                map.put(FeatureKey.UA_STRING, "Mozilla/5.0 (Test)");
                map.put(FeatureKey.UA_BROWSER, "Firefox");
                map.put(FeatureKey.UA_OS, "Linux");
                map.put(FeatureKey.UA_DEVICE_TYPE, "desktop");
                map.put(FeatureKey.RTT_BUCKET, "fast");
                return new FeatureValues(map);
        }

        private static FeatureValues withOverrides(FeatureValues base, Map<FeatureKey, String> overrides) {
                Map<FeatureKey, String> map = new EnumMap<>(FeatureKey.class);
                for (FeatureKey key : FeatureKey.values()) {
                        map.put(key, overrides.getOrDefault(key, base.getValue(key)));
                }
                return new FeatureValues(map);
        }

        @Test
        void buildsSupersetWithinBoundWhenAllFeaturesAreResolved() {
                ReadSet readSet = ReadSet.forLogin(allResolved());

                assertEquals(17, readSet.nodeKeys().size());
                assertEquals(5, readSet.parentKeys().size());
                assertEquals(
                                Set.of(
                                                FeatureKey.IP_COUNTRY,
                                                FeatureKey.IP_ASN,
                                                FeatureKey.UA_BROWSER,
                                                FeatureKey.UA_OS,
                                                FeatureKey.UA_DEVICE_TYPE),
                                readSet.distinctFeatures());
        }

        @Test
        void usesAggregateHashForUaStringInKeys() {
                String rawUa = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64)";
                String expectedHash = ValueSurrogate.of(rawUa);

                FeatureValues values = withOverrides(allResolved(), Map.of(FeatureKey.UA_STRING, rawUa));
                ReadSet readSet = ReadSet.forLogin(values);

                NodeKey expectedMarginalUa = NodeKey.of(
                                StatEdge.UA_STRING_MARGINAL, StatEdge.ROOT, expectedHash);
                NodeKey expectedCondBrowser = NodeKey.of(
                                StatEdge.BROWSER_GIVEN_UA, expectedHash, "Firefox");

                assertTrue(readSet.nodeKeys().contains(expectedMarginalUa));
                assertTrue(readSet.nodeKeys().contains(expectedCondBrowser));
                assertFalse(readSet.nodeKeys().stream().anyMatch(k -> k.childAggregateValue().equals(rawUa)));
                assertFalse(readSet.nodeKeys().stream().anyMatch(k -> k.parentValue().equals(rawUa)));
        }

        @Test
        void omitsIpAddressEdgesWhenIpIsUnresolvedButKeepsAsnGivenCountry() {
                FeatureValues values = withOverrides(
                                allResolved(),
                                Map.of(FeatureKey.IP_ADDRESS, FeatureValues.UNRESOLVED));

                ReadSet readSet = ReadSet.forLogin(values);

                assertFalse(readSet.nodeKeys().contains(
                                NodeKey.of(StatEdge.IP_ADDRESS_MARGINAL, StatEdge.ROOT, FeatureValues.UNRESOLVED)));
                assertFalse(readSet.nodeKeys().contains(
                                NodeKey.of(StatEdge.COUNTRY_GIVEN_IP, FeatureValues.UNRESOLVED, "DE")));
                assertFalse(readSet.nodeKeys().contains(
                                NodeKey.of(StatEdge.ASN_GIVEN_IP, FeatureValues.UNRESOLVED, "64512")));

                NodeKey asnGivenCountry = NodeKey.of(StatEdge.ASN_GIVEN_COUNTRY, "DE", "64512");
                ParentKey asnParentKey = new ParentKey(FeatureKey.IP_ASN, "64512");

                assertTrue(readSet.nodeKeys().contains(asnGivenCountry));
                assertTrue(readSet.parentKeys().contains(asnParentKey));
        }
}